//! Reads and writes that let the other connections of a thread run.
//!
//! The runtime switches to another task only when a task waits. A connection
//! whose client always has more to send never waits for its socket: without a
//! limit, its thread would accept and serve nobody else, and the connection
//! would not notice a reload or shutdown.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use ferric_tls::TlsInnerSocket;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::server::TlsStream;
use zincio::io::{AsyncReadPoll as _, AsyncWritePoll as _};

/// How many reads and writes a connection may do without waiting. HTTP/1 does
/// at least one for each request. Each wait costs the runtime a round, so fewer
/// slow down a large transfer, and more did not make one faster in a test.
const TURN: u8 = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Direction {
    Read,
    Write,
}

/// A socket of the runtime, or a stream on top of one.
pub(super) trait Socket {
    /// Has the runtime report when the socket is ready for `direction`.
    ///
    /// The caller wakes its task itself, so the task does not depend on this.
    fn watch(&self, cx: &mut Context<'_>, direction: Direction);

    /// Makes the socket send a reset when it is closed.
    fn reset_on_drop(&self);

    /// Whether the system still holds data that the client has not confirmed.
    fn has_unsent_data(&self) -> bool;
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

            fn reset_on_drop(&self) {
                ferric_core::tcp::reset_on_close(self);
            }

            fn has_unsent_data(&self) -> bool {
                // An unknown amount is no reason to wait.
                self.unsent_bytes().is_ok_and(|unsent| unsent > 0)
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

    fn reset_on_drop(&self) {
        match self.get_ref().0 {
            TlsInnerSocket::Tcp(socket) => socket.reset_on_drop(),
            #[cfg(unix)]
            TlsInnerSocket::Unix(socket) => socket.reset_on_drop(),
        }
    }

    fn has_unsent_data(&self) -> bool {
        match self.get_ref().0 {
            TlsInnerSocket::Tcp(socket) => socket.has_unsent_data(),
            #[cfg(unix)]
            TlsInnerSocket::Unix(socket) => socket.has_unsent_data(),
        }
    }
}

/// A stream whose task waits after [`TURN`] reads and writes in a row.
///
/// If the server drops it to abort what is in progress, the client gets a reset. Over
/// HTTP/1, a response without a length and a tunnel would otherwise look complete.
pub(super) struct FairIo<S: Socket> {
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

    /// What HTTP/1 needs to end the connection properly.
    pub(super) fn control() -> zincio_http::StreamControl<Self> {
        zincio_http::StreamControl {
            reset_on_drop: |io| io.stream.reset_on_drop(),
            has_unsent_data: |io| io.stream.has_unsent_data(),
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

impl<S: Socket> Drop for FairIo<S> {
    fn drop(&mut self) {
        if ferric_core::shutdown::is_client_work_aborted() {
            self.stream.reset_on_drop();
        }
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

#[cfg(target_os = "linux")]
impl<S: Socket + zincio_http::ZerocopyWrite + Unpin> zincio_http::ZerocopyWrite for FairIo<S> {
    #[inline]
    fn poll_send_file(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        file: std::os::fd::BorrowedFd<'_>,
        offset: u64,
        len: usize,
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_io(cx, Direction::Write, |stream, cx| {
            stream.poll_send_file(cx, file, offset, len)
        })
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

        fn reset_on_drop(&self) {}

        fn has_unsent_data(&self) -> bool {
            false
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
}
