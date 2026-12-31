use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};

use ferric_core::shutdown::is_client_work_aborted;
use ferric_core::tcp::reset_on_close;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zincio::net::PollTcpStream;
#[cfg(unix)]
use zincio::net::PollUnixStream;
use zincio::util::ThreadBound;

/// A socket to a backend.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) trait BackendSocket: AsyncRead + AsyncWrite + Unpin {
    /// Makes the close of the socket a reset.
    fn reset_on_close(&self);
}

impl BackendSocket for PollTcpStream {
    fn reset_on_close(&self) {
        reset_on_close(self);
    }
}

#[cfg(unix)]
impl BackendSocket for PollUnixStream {
    fn reset_on_close(&self) {
        reset_on_close(self);
    }
}

/// A connection to a backend, for `hyper`, which wants a `Send` type.
///
/// The connection, its pool and its tunnels stay on the thread that opened it. On another one,
/// each use is an error.
///
/// Once the server breaks off its work, nothing can be written, and the close is a reset. The end
/// of the data, or a `close_notify`, would look like an orderly end to the backend.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct BackendStream<S: BackendSocket> {
    socket: ThreadBound<S>,
}

impl<S: BackendSocket> BackendStream<S> {
    #[inline]
    pub(crate) fn new(socket: S) -> Self {
        Self {
            socket: ThreadBound::new(socket),
        }
    }

    fn socket(&mut self) -> io::Result<Pin<&mut S>> {
        self.socket
            .get_mut()
            .map(Pin::new)
            .ok_or_else(|| io::Error::other("the connection belongs to another thread"))
    }

    /// Like [`socket`](Self::socket), for everything that the backend sees.
    fn writable_socket(&mut self) -> io::Result<Pin<&mut S>> {
        if is_client_work_aborted() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        self.socket()
    }
}

impl<S: BackendSocket> AsyncRead for BackendStream<S> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.socket()?.poll_read(cx, buf)
    }
}

impl<S: BackendSocket> AsyncWrite for BackendStream<S> {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writable_socket()?.poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket()?.poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writable_socket()?.poll_shutdown(cx)
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.writable_socket()?.poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.socket.get().is_some_and(S::is_write_vectored)
    }
}

impl<S: BackendSocket> Drop for BackendStream<S> {
    #[inline]
    fn drop(&mut self) {
        // The backend may not take a tunnel or an upload that was broken off for a complete one.
        if is_client_work_aborted()
            && let Some(socket) = self.socket.get()
        {
            socket.reset_on_close();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    // Requirement: only the thread that opened a connection uses it, and its socket is closed
    // with it.
    #[test]
    fn a_stream_works_on_its_own_thread_only() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let runtime = zincio::RuntimeBuilder::new().build().unwrap();
        runtime.block_on(async move {
            let mut stream = BackendStream::new(PollTcpStream::connect(address).await.unwrap());
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

            let stream = std::thread::spawn(move || {
                let mut cx = Context::from_waker(std::task::Waker::noop());
                let written = Pin::new(&mut stream).poll_write(&mut cx, b"other");
                assert!(matches!(written, Poll::Ready(Err(_))));
                assert!(!stream.is_write_vectored());
                stream
            });
            let mut stream = stream.join().unwrap();
            stream.write_all(b"ping").await.unwrap();
            let mut message = [0; 4];
            peer.read_exact(&mut message).unwrap();
            assert_eq!(&message, b"ping");
            std::io::Write::write_all(&mut peer, b"pong").unwrap();
            stream.read_exact(&mut message).await.unwrap();
            assert_eq!(&message, b"pong");

            drop(stream);
            // A socket that stays open ends in a timeout.
            assert_eq!(peer.read(&mut message).unwrap(), 0);
        });
    }
}
