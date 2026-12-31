//! TLS connections whose sending direction the kernel encrypts.
//!
//! A file then goes to the client with `sendfile`, without a copy into this process. HTTP/2 does
//! not use this: it puts a header before every few kilobytes, so `sendfile` would need several
//! system calls for each, which made nginx slower
//! (<https://mailman.nginx.org/pipermail/nginx-devel/2021-December/014601.html>).
//!
//! rustls goes on to decrypt what arrives, and tells what it has to send itself: alerts, and the
//! messages that replace the keys. The kernel could decrypt too, but that saves no copy, because
//! Ferric has to read requests anyway. The files go out with `sendfile` also where Ferric uses
//! `io_uring`, which has no operation for that.

use ferric_core::{log_debug, log_warn};

use super::tcp::TcpListenerOptions;

/// Whether the connections of a listener can use this. If not, the log says why, with a warning only
/// if the configuration asks for it.
pub(super) fn is_usable(options: &TcpListenerOptions) -> bool {
    if options.kernel_tls == Some(false) {
        return false;
    }
    let address = options.address;
    let obstacle = if options.multipath {
        "it does not work with `multipath`".to_owned()
    } else if let Err(reason) = probe() {
        reason
    } else {
        return true;
    };
    if options.kernel_tls.is_some() {
        log_warn!(
            "`kernel_tls` has no effect on {address}, and Ferric encrypts itself: {obstacle}"
        );
    } else {
        log_debug!("The kernel does not encrypt for {address}, so Ferric does: {obstacle}");
    }
    false
}

#[cfg(not(target_os = "linux"))]
fn probe() -> Result<(), String> {
    Err("only Linux has it".to_owned())
}

#[cfg(target_os = "linux")]
fn probe() -> Result<(), String> {
    use std::io::ErrorKind;

    zincio::net::kernel_tls::probe().map_err(|error| {
        if error.kind() == ErrorKind::NotFound {
            "the kernel has no TLS, or its module is not loaded (`modprobe tls`)".to_owned()
        } else if error.kind() == ErrorKind::ResourceBusy {
            "the kernel cannot replace the keys of a connection, which needs Linux 6.14".to_owned()
        } else {
            error.to_string()
        }
    })
}

#[cfg(target_os = "linux")]
pub(super) use stream::KernelTlsStream;

#[cfg(target_os = "linux")]
mod stream {
    use std::error::Error;
    use std::io;
    use std::os::fd::BorrowedFd;
    use std::pin::Pin;
    use std::task::{Context, Poll, ready};
    use std::time::Duration;

    use ferric_tls::TlsInnerSocket;
    use rustls::{CipherSuite, EncryptionKeys, Outgoing, ServerConnection};
    use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
    use tokio_rustls::server::TlsStream;
    use zincio::io::AsyncWritePoll as _;
    use zincio::net::PollTcpStream;
    use zincio::net::kernel_tls::{
        self, RECORD_OVERHEAD, TlsCipher, TlsSendKeys, next_sequence, send_record, set_send_keys,
        tcp_bytes_queued,
    };

    use super::super::fair_io::{Direction, Socket};

    const CIPHERS: [(CipherSuite, TlsCipher); 3] = [
        (CipherSuite::TLS13_AES_128_GCM_SHA256, TlsCipher::Aes128Gcm),
        (CipherSuite::TLS13_AES_256_GCM_SHA384, TlsCipher::Aes256Gcm),
        (
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            TlsCipher::Chacha20Poly1305,
        ),
    ];
    /// The most content that a TLS record can have.
    const MAX_RECORD_CONTENT: usize = 1 << 14;
    /// New keys come when the old ones may encrypt only this many records more. One system call
    /// sends less than 2 GiB, which are 2^17 records.
    const KEY_RESERVE: u64 = 1 << 20;
    /// How often to look whether the kernel has let go of the last record.
    const QUEUE_CHECK: Duration = Duration::from_millis(1);

    /// A record that rustls wants to send.
    struct Record {
        typ: u8,
        payload: Vec<u8>,
        sent: usize,
    }

    /// The keys that the kernel uses, and what they have been used for.
    struct Keys {
        cipher: TlsCipher,
        first_sequence: u64,
        /// How many records they may still encrypt, or fewer.
        records_left: u64,
    }

    impl Keys {
        fn install(socket: &PollTcpStream, keys: &EncryptionKeys) -> io::Result<Self> {
            let (_, cipher) = CIPHERS
                .into_iter()
                .find(|(suite, _)| *suite == keys.cipher_suite)
                .ok_or(io::ErrorKind::Unsupported)?;
            let iv = keys.iv.as_ref().try_into().map_err(io::Error::other)?;
            let send_keys = TlsSendKeys {
                cipher,
                key: keys.key.as_ref(),
                iv,
                sequence: keys.sequence,
            };
            set_send_keys(socket, &send_keys)?;
            Ok(Self {
                cipher,
                first_sequence: keys.sequence,
                records_left: keys.max_records.saturating_sub(keys.sequence),
            })
        }

        fn records(&self, socket: &PollTcpStream) -> io::Result<u64> {
            Ok(next_sequence(socket, self.cipher)?.saturating_sub(self.first_sequence))
        }
    }

    /// An established TLS connection over TCP that has the kernel encrypt.
    pub(in super::super) struct KernelTlsStream {
        socket: PollTcpStream,
        connection: ServerConnection,
        keys: Keys,
        record: Option<Record>,
        /// [`tcp_bytes_queued`] before the kernel encrypted anything.
        queued_before: u64,
        /// How many records earlier keys have encrypted.
        records_before: u64,
        /// How many bytes of content the kernel has taken.
        content: u64,
        queue_check: Option<Pin<Box<zincio::time::Sleep>>>,
    }

    impl KernelTlsStream {
        /// Has the kernel encrypt for `stream`.
        ///
        /// If that is not possible, `stream` comes back and works as before.
        #[expect(
            clippy::future_not_send,
            reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
        )]
        #[expect(
            clippy::result_large_err,
            reason = "the caller goes on with the stream, and moves it either way"
        )]
        #[expect(
            clippy::unreachable,
            reason = "`hand_over` has looked at the same socket"
        )]
        pub(in super::super) async fn new(
            mut stream: TlsStream<TlsInnerSocket>,
        ) -> Result<Self, (TlsStream<TlsInnerSocket>, Box<dyn Error>)> {
            // The kernel starts after the last record that rustls has encrypted.
            if let Err(error) = stream.flush().await {
                return Err((stream, error.into()));
            }
            let (socket, connection) = stream.get_mut();
            let handed_over = hand_over(socket, connection);
            let (queued_before, keys) = match handed_over {
                Ok(started) => started,
                Err(error) => return Err((stream, error)),
            };
            match stream.into_inner() {
                (TlsInnerSocket::Tcp(socket), connection) => Ok(Self {
                    socket,
                    connection,
                    keys,
                    record: None,
                    queued_before,
                    records_before: 0,
                    content: 0,
                    queue_check: None,
                }),
                (TlsInnerSocket::Unix(_), _) => {
                    unreachable!("`hand_over` refuses Unix sockets")
                }
            }
        }

        /// As if the keys had encrypted nearly as much as they may.
        #[cfg(test)]
        pub(in super::super) const fn wear_out_keys(&mut self) {
            self.keys.records_left = KEY_RESERVE - 1;
        }

        /// Counts `content` bytes that one call has sent.
        const fn count(&mut self, content: usize) {
            self.content += content as u64;
            // The call can have added to one record and begun another.
            let records = content / MAX_RECORD_CONTENT + 2;
            self.keys.records_left = self.keys.records_left.saturating_sub(records as u64);
        }

        /// Sends everything that rustls wants to send.
        fn poll_outgoing(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            loop {
                if let Some(record) = &mut self.record {
                    ready!(self.socket.poll_writable(cx))?;
                    let rest = record.payload.get(record.sent..).unwrap_or_default();
                    let sent = self
                        .socket
                        .try_io_writable(|| send_record(&self.socket, record.typ, rest));
                    let sent = match sent {
                        Err(error) if is_temporary(&error) => continue,
                        sent => sent?,
                    };
                    record.sent += sent;
                    if record.sent >= record.payload.len() {
                        self.record = None;
                    }
                    self.count(sent);
                    continue;
                }
                match self.connection.next_outgoing() {
                    None => return Poll::Ready(Ok(())),
                    Some(Outgoing::Record { typ, payload }) => {
                        self.record = Some(Record {
                            typ: typ.into(),
                            payload,
                            sent: 0,
                        });
                    }
                    Some(Outgoing::Keys(keys)) => {
                        self.records_before += self.keys.records(&self.socket)?;
                        self.keys = Keys::install(&self.socket, &keys)?;
                    }
                }
            }
        }

        /// Prepares for sending content.
        fn poll_ready_for_content(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            ready!(self.poll_outgoing(cx))?;
            if self.keys.records_left < KEY_RESERVE {
                self.connection
                    .refresh_traffic_keys()
                    .map_err(invalid_data)?;
                ready!(self.poll_outgoing(cx))?;
            }
            Poll::Ready(Ok(()))
        }

        /// Whether TCP has every record, or needs none any more. The end of the connection loses
        /// a record that the kernel still holds back.
        fn is_all_queued(&self) -> io::Result<bool> {
            let Some(queued) = tcp_bytes_queued(&self.socket)? else {
                return Ok(true);
            };
            let records = self.records_before + self.keys.records(&self.socket)?;
            Ok(queued - self.queued_before >= self.content + records * RECORD_OVERHEAD)
        }
    }

    /// Gives the keys of `connection` to the kernel. Returns what [`tcp_bytes_queued`] was then.
    fn hand_over(
        socket: &TlsInnerSocket,
        connection: &mut ServerConnection,
    ) -> Result<(u64, Keys), Box<dyn Error>> {
        let TlsInnerSocket::Tcp(socket) = socket else {
            return Err("the kernel only encrypts for TCP".into());
        };
        kernel_tls::attach(socket)?;
        let queued = tcp_bytes_queued(socket)?.ok_or("the connection is over")?;
        let mut installed = None;
        connection.hand_over_encryption::<Box<dyn Error>>(|keys| {
            installed = Some(Keys::install(socket, keys)?);
            Ok(())
        })?;
        let keys = installed.ok_or("rustls gave no keys")?;
        Ok((queued, keys))
    }

    fn is_temporary(error: &io::Error) -> bool {
        matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        )
    }

    fn invalid_data(error: rustls::Error) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, error)
    }

    /// Reads from a socket for rustls, which takes a blocking stream.
    struct Incoming<'a, 'b> {
        socket: &'a mut PollTcpStream,
        cx: &'a mut Context<'b>,
    }

    impl io::Read for Incoming<'_, '_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let mut buffer = ReadBuf::new(buffer);
            match Pin::new(&mut *self.socket).poll_read(self.cx, &mut buffer) {
                Poll::Ready(result) => result.map(|()| buffer.filled().len()),
                Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
            }
        }
    }

    impl AsyncRead for KernelTlsStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            loop {
                // A client that has no room for this can still send. It goes out before the next
                // content at the latest.
                if let Poll::Ready(sent) = this.poll_outgoing(cx) {
                    sent?;
                }
                let read = io::Read::read(&mut this.connection.reader(), buf.initialize_unfilled());
                match read {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    read => {
                        buf.advance(read?);
                        return Poll::Ready(Ok(()));
                    }
                }
                let mut incoming = Incoming {
                    socket: &mut this.socket,
                    cx,
                };
                match this.connection.read_tls(&mut incoming) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        return Poll::Pending;
                    }
                    read => read?,
                };
                if let Err(error) = this.connection.process_new_packets() {
                    // The error says more than a failure to send the alert would.
                    let _alert_sent = this.poll_outgoing(cx);
                    return Poll::Ready(Err(invalid_data(error)));
                }
            }
        }
    }

    impl AsyncWrite for KernelTlsStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_write_vectored(cx, &[io::IoSlice::new(buf)])
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            ready!(this.poll_ready_for_content(cx))?;
            // The kernel would send a record without content.
            if bufs.iter().all(|buf| buf.is_empty()) {
                return Poll::Ready(Ok(0));
            }
            let sent = ready!(Pin::new(&mut this.socket).poll_write_vectored(cx, bufs))?;
            this.count(sent);
            Poll::Ready(Ok(sent))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.get_mut().poll_outgoing(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            // Only the first call has an effect.
            this.connection.send_close_notify();
            ready!(this.poll_outgoing(cx))?;
            while !this.is_all_queued()? {
                let check = this
                    .queue_check
                    .get_or_insert_with(|| Box::pin(zincio::time::sleep(QUEUE_CHECK)));
                ready!(check.as_mut().poll(cx));
                this.queue_check = None;
            }
            Pin::new(&mut this.socket).poll_shutdown(cx)
        }

        fn is_write_vectored(&self) -> bool {
            true
        }
    }

    impl zincio_http::ZerocopyWrite for KernelTlsStream {
        fn poll_send_file(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            file: BorrowedFd<'_>,
            offset: u64,
            len: usize,
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            ready!(this.poll_ready_for_content(cx))?;
            let sent = ready!(Pin::new(&mut this.socket).poll_send_file(cx, file, offset, len))?;
            this.count(sent);
            Poll::Ready(Ok(sent))
        }
    }

    impl Socket for KernelTlsStream {
        fn watch(&self, cx: &mut Context<'_>, direction: Direction) {
            self.socket.watch(cx, direction);
        }

        fn reset_on_drop(&self) {
            self.socket.reset_on_drop();
        }

        fn has_unsent_data(&self) -> bool {
            self.socket.has_unsent_data()
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::sync::Arc;
    use std::time::Duration;

    use ferric_tls::TlsInnerSocket;
    use ferric_tls::builder::{client_config_builder, server_config_builder};
    use rustls::pki_types::{PrivateKeyDer, ServerName};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    /// How often the kernel replaced the keys of a sending direction.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn replaced_keys() -> u64 {
        std::fs::read_to_string("/proc/net/tls_stat")
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("TlsTxRekeyOk"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    // Requirement: new keys come before the old ones have encrypted too much, and the client gets
    // everything.
    #[test]
    #[ignore = "needs a kernel with TLS, as `cargo xtask kernel-tls` has"]
    fn worn_out_keys_are_replaced() {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let key = PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();
        let server_config = server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
        let client_config = client_config_builder()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let name = ServerName::try_from("localhost").unwrap();
            let connection = rustls::ClientConnection::new(Arc::new(client_config), name).unwrap();
            let socket = std::net::TcpStream::connect(address).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(60)))
                .unwrap();
            let mut stream = rustls::StreamOwned::new(connection, socket);
            stream.write_all(b"ready").unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).unwrap();
            received
        });

        let (socket, _) = listener.accept().unwrap();
        socket.set_nonblocking(true).unwrap();
        let runtime = zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let socket = zincio::net::TcpStream::from_std(socket).unwrap();
            let socket = TlsInnerSocket::Tcp(socket.into_poll().unwrap());
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
            let stream = acceptor.accept(socket).await.unwrap();
            let Ok(mut stream) = KernelTlsStream::new(stream).await else {
                panic!("the kernel does not encrypt");
            };
            let mut ready = [0; 5];
            stream.read_exact(&mut ready).await.unwrap();
            let before = replaced_keys();
            for part in 1..=3 {
                stream.wear_out_keys();
                stream.write_all(&vec![part; 100_000]).await.unwrap();
                assert_eq!(replaced_keys(), before + u64::from(part));
            }
            stream.shutdown().await.unwrap();
        });
        let expected: Vec<u8> = (1..=3).flat_map(|part| vec![part; 100_000]).collect();
        assert!(client.join().unwrap() == expected);
    }
}
