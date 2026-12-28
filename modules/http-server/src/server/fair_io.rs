//! Reads and writes that let the other connections of a thread run.
//!
//! The runtime switches to another task only when a task waits. A connection
//! whose client always has more to send never waits for its socket: without a
//! limit, its thread would accept and serve nobody else, and the connection
//! would not notice a reload or shutdown.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use ferron_tls::TlsInnerSocket;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::server::TlsStream;
use zincio::io::{AsyncReadPoll as _, AsyncWritePoll as _};

/// How many reads and writes a connection may do without waiting. HTTP/1 does
/// at least one for each request.
const TURN: u8 = 16;

#[derive(Clone, Copy, Debug)]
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

    fn poll_io<T>(
        &mut self,
        cx: &mut Context<'_>,
        direction: Direction,
        io: impl FnOnce(Pin<&mut S>, &mut Context<'_>) -> Poll<T>,
    ) -> Poll<T> {
        let Some(remaining) = self.remaining.checked_sub(1) else {
            self.remaining = TURN;
            self.stream.watch(cx, direction);
            cx.waker().wake_by_ref();
            return Poll::Pending;
        };
        let result = io(Pin::new(&mut self.stream), cx);
        self.remaining = if result.is_pending() { TURN } else { remaining };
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
    for<'a> S: zincio::io::AsInnerRawHandle<'a>,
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
        zincio::io::sendfile_exact(&from, &self.stream, len).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::task::Waker;

    use super::*;

    /// A stream that is always ready, or never.
    struct Fixed {
        is_ready: bool,
    }

    impl Socket for Fixed {
        fn watch(&self, _: &mut Context<'_>, _: Direction) {}
    }

    impl AsyncRead for Fixed {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.is_ready {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }

    // Requirement: a connection waits after a number of reads in a row, and can
    // then go on. Waiting for the client counts too.
    #[test]
    fn a_stream_that_is_always_ready_waits_after_each_turn() {
        let mut cx = Context::from_waker(Waker::noop());
        let mut stream = FairIo::new(Fixed { is_ready: true });
        let mut read = |stream: &mut FairIo<Fixed>| {
            Pin::new(stream)
                .poll_read(&mut cx, &mut ReadBuf::new(&mut []))
                .is_ready()
        };
        for _ in 0..3 {
            assert!((0..TURN).all(|_| read(&mut stream)));
            assert!(!read(&mut stream));
        }

        assert!(read(&mut stream));
        stream.stream.is_ready = false;
        assert!(!read(&mut stream));
        stream.stream.is_ready = true;
        assert!((0..TURN).all(|_| read(&mut stream)));
        assert!(!read(&mut stream));
    }
}
