//! Reads and writes that let the other connections of a thread run.
//!
//! The runtime switches to another task only when a task waits. A connection
//! whose client always has more to send never waits for its socket: without a
//! limit, its thread would accept and serve nobody else, and the connection
//! would not notice a reload or shutdown.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use ferron_tls::TlsInnerSocket;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::server::TlsStream;
use zincio::io::{AsyncReadPoll as _, AsyncWritePoll as _};

/// How many reads and writes a connection may do without waiting. HTTP/1 does
/// at least one for each request.
const TURN: u8 = 16;

/// The most bytes that `sendfile` may send as one of the operations of a
/// [`TURN`]. A turn is then 4 MiB, so that a fast client leaves the thread to
/// others within milliseconds, and a large download is hardly slower.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
const SENDFILE_OPERATION: u64 = 256 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Direction {
    Read,
    Write,
}

/// A socket of the runtime, or a stream on top of one.
pub(super) trait Socket {
    /// Has the runtime report when the socket is ready for `direction`.
    ///
    /// `io_uring` looks for finished I/O only after a new operation or when no
    /// task is ready. A task that just wakes itself is always ready, so that
    /// alone would leave the other connections waiting.
    fn watch(&self, cx: &mut Context<'_>, direction: Direction);
}

macro_rules! impl_socket {
    ($socket:ty) => {
        impl Socket for $socket {
            fn watch(&self, cx: &mut Context<'_>, direction: Direction) {
                let not_ready = || Err::<(), _>(io::ErrorKind::WouldBlock.into());
                // The first call makes the socket forget that it was ready. The
                // caller wakes its task itself, so the results do not matter.
                match direction {
                    Direction::Read => {
                        let _forgotten = self.try_io_readable(not_ready);
                        let _watched = self.poll_readable(cx);
                    }
                    Direction::Write => {
                        let _forgotten = self.try_io_writable(not_ready);
                        let _watched = self.poll_writable(cx);
                    }
                }
            }
        }
    };
}

impl_socket!(zincio::net::PollTcpStream);
#[cfg(unix)]
impl_socket!(zincio::net::PollUnixStream);

impl Socket for TlsStream<TlsInnerSocket> {
    fn watch(&self, cx: &mut Context<'_>, direction: Direction) {
        match self.get_ref().0 {
            TlsInnerSocket::Tcp(socket) => socket.watch(cx, direction),
            #[cfg(unix)]
            TlsInnerSocket::Unix(socket) => socket.watch(cx, direction),
        }
    }
}

/// A stream whose task waits after [`TURN`] reads and writes in a row.
pub(super) struct FairIo<S> {
    stream: S,
    /// What is left of [`TURN`] since the task last waited.
    remaining: u8,
}

impl<S: Socket + Unpin> FairIo<S> {
    pub(super) const fn new(stream: S) -> Self {
        Self {
            stream,
            remaining: TURN,
        }
    }

    /// Takes one operation from the turn, or gives way if none is left.
    fn poll_turn(&mut self, cx: &mut Context<'_>, direction: Direction) -> Poll<()> {
        if let Some(remaining) = self.remaining.checked_sub(1) {
            self.remaining = remaining;
            return Poll::Ready(());
        }
        self.remaining = TURN;
        self.stream.watch(cx, direction);
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Sends `len` bytes with `send`, which gets the number of bytes to send and
    /// returns how many there were.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    async fn send_in_turns(
        &mut self,
        len: u64,
        send: impl AsyncFn(&S, u64) -> io::Result<u64>,
    ) -> io::Result<()> {
        let mut left = len;
        while left > 0 {
            std::future::poll_fn(|cx| self.poll_turn(cx, Direction::Write)).await;
            let wanted = left.min(SENDFILE_OPERATION);
            let written = send(&self.stream, wanted).await?;
            if written < wanted {
                // The file is shorter now than when the response began. The
                // next response would count as the rest of this one.
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            left -= written;
        }
        Ok(())
    }

    fn poll_io<T>(
        &mut self,
        cx: &mut Context<'_>,
        direction: Direction,
        io: impl FnOnce(Pin<&mut S>, &mut Context<'_>) -> Poll<T>,
    ) -> Poll<T> {
        ready!(self.poll_turn(cx, direction));
        let result = io(Pin::new(&mut self.stream), cx);
        if result.is_pending() {
            self.remaining = TURN;
        }
        result
    }
}

impl<S: Socket + AsyncRead + Unpin> AsyncRead for FairIo<S> {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut()
            .poll_io(cx, Direction::Read, |stream, cx| stream.poll_read(cx, buf))
    }
}

impl<S: Socket + AsyncWrite + Unpin> AsyncWrite for FairIo<S> {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_io(cx, Direction::Write, |stream, cx| {
            stream.poll_write(cx, buf)
        })
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_io(cx, Direction::Write, |stream, cx| {
            stream.poll_write_vectored(cx, bufs)
        })
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
impl<S> zincio_http::ZerocopyWrite for FairIo<S>
where
    for<'a> S: Socket + Unpin + zincio::io::AsInnerRawHandle<'a>,
{
    #[expect(
        clippy::future_not_send,
        reason = "sockets of the thread-per-core runtime never move between threads"
    )]
    async fn send_zerocopy(
        &mut self,
        from: std::os::fd::BorrowedFd<'_>,
        len: u64,
    ) -> io::Result<()> {
        self.send_in_turns(len, async |socket, wanted| {
            zincio::io::sendfile_exact(&from, socket, wanted).await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::task::Waker;

    use super::*;

    /// A stream that is always ready, or never.
    struct Fixed {
        is_ready: bool,
        watched: RefCell<Vec<Direction>>,
    }

    impl Fixed {
        const fn ready() -> Self {
            Self {
                is_ready: true,
                watched: RefCell::new(Vec::new()),
            }
        }

        const fn poll<T>(&self, value: T) -> Poll<io::Result<T>>
        where
            T: Copy,
        {
            if self.is_ready {
                Poll::Ready(Ok(value))
            } else {
                Poll::Pending
            }
        }
    }

    impl Socket for Fixed {
        fn watch(&self, _: &mut Context<'_>, direction: Direction) {
            self.watched.borrow_mut().push(direction);
        }
    }

    impl AsyncRead for Fixed {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.poll(())
        }
    }

    impl AsyncWrite for Fixed {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll(buf.len())
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.poll(bufs.iter().map(|buf| buf.len()).sum())
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll(())
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll(())
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Operation {
        Read,
        Write,
        WriteVectored,
    }

    impl Operation {
        const ALL: [Self; 3] = [Self::Read, Self::Write, Self::WriteVectored];

        const fn direction(self) -> Direction {
            match self {
                Self::Read => Direction::Read,
                Self::Write | Self::WriteVectored => Direction::Write,
            }
        }

        fn is_ready(self, stream: &mut FairIo<Fixed>) -> bool {
            let mut cx = Context::from_waker(Waker::noop());
            let stream = Pin::new(stream);
            match self {
                Self::Read => stream
                    .poll_read(&mut cx, &mut ReadBuf::new(&mut []))
                    .is_ready(),
                Self::Write => stream.poll_write(&mut cx, b"x").is_ready(),
                Self::WriteVectored => stream
                    .poll_write_vectored(&mut cx, &[io::IoSlice::new(b"x")])
                    .is_ready(),
            }
        }
    }

    // Requirement: a connection waits after a number of reads or writes in a
    // row, and can then go on. Waiting for the client counts too. The runtime
    // has to look for finished I/O each time that the connection gives way.
    #[test]
    fn a_stream_that_is_always_ready_waits_after_each_turn() {
        for operation in Operation::ALL {
            let mut stream = FairIo::new(Fixed::ready());
            for _ in 0..3 {
                assert!(
                    (0..TURN).all(|_| operation.is_ready(&mut stream)),
                    "{operation:?}"
                );
                assert!(!operation.is_ready(&mut stream), "{operation:?}");
            }
            assert_eq!(
                *stream.stream.watched.borrow(),
                [operation.direction(); 3],
                "{operation:?}"
            );

            assert!(operation.is_ready(&mut stream), "{operation:?}");
            stream.stream.is_ready = false;
            assert!(!operation.is_ready(&mut stream), "{operation:?}");
            stream.stream.is_ready = true;
            assert!(
                (0..TURN).all(|_| operation.is_ready(&mut stream)),
                "{operation:?}"
            );
            assert!(!operation.is_ready(&mut stream), "{operation:?}");
            assert_eq!(
                *stream.stream.watched.borrow(),
                [operation.direction(); 4],
                "{operation:?}"
            );
        }
    }

    // Requirement: a client cannot keep the thread longer by making the
    // connection read and write by turns.
    #[test]
    fn reads_and_writes_share_one_turn() {
        let mut stream = FairIo::new(Fixed::ready());
        let mut operations = Operation::ALL.into_iter().cycle();
        let mut turns = Vec::new();
        for _ in 0..3 {
            let ready = operations
                .by_ref()
                .take_while(|operation| operation.is_ready(&mut stream))
                .count();
            turns.push(ready);
        }
        assert_eq!(turns, [usize::from(TURN); 3]);
        // The 17th, 34th and 51st operation of the cycle.
        assert_eq!(
            *stream.stream.watched.borrow(),
            [Direction::Write, Direction::Read, Direction::Write]
        );
    }

    // Requirement: a download that the client takes as fast as Ferron sends it
    // lets the other connections of the thread run in between.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[test]
    fn a_large_file_is_sent_in_turns() {
        let turn = u64::from(TURN) * SENDFILE_OPERATION;
        for (len, turns) in [(0, 1), (1, 1), (turn, 1), (turn + 1, 2), (3 * turn, 3)] {
            let mut stream = FairIo::new(Fixed::ready());
            let sent_in_turn = std::cell::Cell::new(0);
            let mut sent = Vec::new();
            {
                let mut sending = std::pin::pin!(stream.send_in_turns(len, async |_, wanted| {
                    sent_in_turn.set(sent_in_turn.get() + wanted);
                    Ok(wanted)
                }));
                let mut cx = Context::from_waker(Waker::noop());
                loop {
                    let result = sending.as_mut().poll(&mut cx);
                    sent.push(sent_in_turn.take());
                    if let Poll::Ready(result) = result {
                        result.unwrap();
                        break;
                    }
                }
            }
            assert!(sent.iter().all(|sent| *sent <= turn), "{sent:?}");
            assert_eq!((sent.len(), sent.iter().sum::<u64>()), (turns, len));
            // The runtime has to look for finished I/O each time.
            assert_eq!(stream.stream.watched.borrow().len(), turns - 1);
        }
    }

    // Requirement: the client gets exactly the bytes that were announced. The
    // connection ends if a file became shorter, as the client would take the
    // next response for the rest of the file.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[test]
    fn a_file_is_sent_whole_or_the_connection_ends() {
        use std::os::fd::AsFd as _;
        use zincio_http::ZerocopyWrite as _;

        let whole = 2 * u64::from(TURN) * SENDFILE_OPERATION + 1;
        for (size, len, error) in [
            (whole, whole, None),
            (whole + 10, whole, None),
            (1000, 2000, Some(io::ErrorKind::UnexpectedEof)),
        ] {
            let file = tempfile::tempfile().unwrap();
            file.set_len(size).unwrap();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let client = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                io::copy(&mut socket, &mut io::sink()).unwrap()
            });
            let result = zincio::RuntimeBuilder::new()
                .build()
                .unwrap()
                .block_on(async move {
                    let socket = zincio::net::PollTcpStream::connect(address).await.unwrap();
                    FairIo::new(socket).send_zerocopy(file.as_fd(), len).await
                });
            assert_eq!(result.err().map(|error| error.kind()), error);
            assert_eq!(client.join().unwrap(), len.min(size));
        }
    }
}
