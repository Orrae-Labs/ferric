use std::mem::ManuallyDrop;
#[cfg(unix)]
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
#[cfg(windows)]
use std::os::windows::io::{
    AsRawSocket, BorrowedSocket, FromRawSocket, IntoRawSocket, OwnedSocket, RawSocket,
};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::thread::ThreadId;

use ferric_core::shutdown::is_client_work_aborted;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zincio::net::PollTcpStream;
#[cfg(unix)]
use zincio::net::PollUnixStream;

/// A wrapper around a `PollTcpStream` that supports cross-thread safety.
pub type SendTcpStreamPoll = SendStreamPoll<PollTcpStream>;
/// A guard that ensures the inner stream is properly marked as dropped when dropped.
pub type SendTcpStreamPollDropGuard = SendStreamPollDropGuard<PollTcpStream>;

/// A wrapper around a `PollUnixStream` that supports cross-thread safety.
#[cfg(unix)]
pub type SendUnixStreamPoll = SendStreamPoll<PollUnixStream>;

#[cfg(unix)]
trait SendableStreamPoll: Sized + AsyncRead + AsyncWrite + IntoRawFd + AsRawFd + Unpin {
    /// Creates a `SendableStreamPoll` from a raw file descriptor.
    ///
    /// # Safety
    ///
    /// `fd` must be an open socket of the stream's type, and no other live
    /// owner may close it or use it for I/O while the returned stream exists.
    #[expect(
        unsafe_code,
        reason = "rebuilding a stream from a raw fd has no safe form; callers uphold the ownership contract"
    )]
    unsafe fn from_raw_fd(fd: RawFd) -> std::io::Result<Self>;
}

#[cfg(windows)]
trait SendableStreamPoll: Sized + AsyncRead + AsyncWrite + IntoRawSocket + AsRawSocket + Unpin {
    /// Creates a `SendableStreamPoll` from a raw socket.
    ///
    /// # Safety
    ///
    /// `fd` must be an open socket of the stream's type, and no other live
    /// owner may close it or use it for I/O while the returned stream exists.
    #[expect(
        unsafe_code,
        reason = "rebuilding a stream from a raw socket has no safe form; callers uphold the ownership contract"
    )]
    unsafe fn from_raw_socket(fd: RawSocket) -> std::io::Result<Self>;
}

impl SendableStreamPoll for PollTcpStream {
    #[cfg(unix)]
    #[expect(
        unsafe_code,
        reason = "forwards the trait's raw-fd contract to std's `FromRawFd`"
    )]
    unsafe fn from_raw_fd(fd: RawFd) -> std::io::Result<Self> {
        // SAFETY: the caller guarantees `fd` is an open TCP socket with no
        // other live owner, which is what `TcpStream::from_raw_fd` requires.
        let std_tcp_stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
        // The fd comes from a zincio stream, which is already non-blocking;
        // this only re-asserts it, so a failure changes nothing.
        let _nonblocking_reasserted = std_tcp_stream.set_nonblocking(true);
        Self::from_std(std_tcp_stream)
    }
    #[cfg(windows)]
    #[expect(
        unsafe_code,
        reason = "forwards the trait's raw-socket contract to std's `FromRawSocket`"
    )]
    unsafe fn from_raw_socket(fd: RawSocket) -> std::io::Result<Self> {
        // SAFETY: the caller guarantees `fd` is an open TCP socket with no
        // other live owner, which is what `TcpStream::from_raw_socket` requires.
        let std_tcp_stream = unsafe { std::net::TcpStream::from_raw_socket(fd) };
        // The socket comes from a zincio stream, which is already non-blocking;
        // this only re-asserts it, so a failure changes nothing.
        let _nonblocking_reasserted = std_tcp_stream.set_nonblocking(true);
        Self::from_std(std_tcp_stream)
    }
}

#[cfg(unix)]
impl SendableStreamPoll for PollUnixStream {
    #[expect(
        unsafe_code,
        reason = "forwards the trait's raw-fd contract to std's `FromRawFd`"
    )]
    unsafe fn from_raw_fd(fd: RawFd) -> std::io::Result<Self> {
        // SAFETY: the caller guarantees `fd` is an open Unix stream socket
        // with no other live owner, which is what `UnixStream::from_raw_fd` requires.
        let std_unix_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
        // The fd comes from a zincio stream, which is already non-blocking;
        // this only re-asserts it, so a failure changes nothing.
        let _nonblocking_reasserted = std_unix_stream.set_nonblocking(true);
        Self::from_std(std_unix_stream)
    }
}

/// The id of this thread. Every poll needs it, and `std::thread::current()`
/// also counts a reference to the thread.
fn current_thread_id() -> ThreadId {
    thread_local! {
        static THREAD_ID: ThreadId = std::thread::current().id();
    }
    THREAD_ID.with(|id| *id)
}

/// The error a `SendStreamPoll` returns once its stream could not be rebuilt.
fn stream_gone_error() -> std::io::Error {
    std::io::Error::other("SendStreamPoll inner stream is not present")
}

/// A wrapper around zincio's poll-based stream that implements
/// `tokio::io::AsyncRead + AsyncWrite + Send` for use with hyper's client API.
///
/// This wrapper handles cross-thread safety by reconstructing the stream
/// from a raw file descriptor when moved between threads.
#[expect(
    private_bounds,
    reason = "`SendableStreamPoll` is internal: making it public would expose its unsafe raw-fd constructor"
)]
pub struct SendStreamPoll<S: SendableStreamPoll> {
    /// The thread that created `inner`, the only one that may use it.
    thread_id: ThreadId,
    inner: Option<S>,
    prev_inner: Option<ManuallyDrop<S>>,
    is_write_vectored: bool,
    #[cfg(unix)]
    inner_fd: RawFd,
    #[cfg(windows)]
    inner_fd: RawSocket,
    obtained_dropped: bool,
    marked_dropped: Arc<AtomicBool>,
}

#[expect(
    private_bounds,
    reason = "`SendableStreamPoll` is internal: making it public would expose its unsafe raw-fd constructor"
)]
impl<S: SendableStreamPoll> SendStreamPoll<S> {
    #[inline]
    pub fn new(inner: S) -> Self {
        #[cfg(unix)]
        let inner_fd = inner.as_raw_fd();
        #[cfg(not(unix))]
        let inner_fd = inner.as_raw_socket();
        let is_write_vectored = inner.is_write_vectored();
        Self {
            thread_id: current_thread_id(),
            inner: Some(inner),
            prev_inner: None,
            is_write_vectored,
            inner_fd,
            obtained_dropped: false,
            marked_dropped: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Obtains a drop guard for the inner stream.
    ///
    /// The guard holds a bitwise copy of the inner stream. Whichever of the
    /// guard and this wrapper drops first releases the stream; the other
    /// sees `marked_dropped` and leaves it alone. The guard keeps the socket
    /// open, and this wrapper closes it.
    ///
    /// # Safety
    ///
    /// At most one guard may exist per wrapper (an assert checks this). The
    /// guard's copy shares the stream's thread-local state, so it must be
    /// dropped on the thread that created the wrapper. zincio streams are
    /// `!Send`, which makes the guard `!Send` and keeps it on that thread.
    ///
    /// # Panics
    ///
    /// Panics if a drop guard was already obtained for this wrapper.
    #[inline]
    #[expect(
        unsafe_code,
        reason = "the guard is a bitwise copy of the stream; only the caller can keep the copy and the original from both being dropped"
    )]
    pub unsafe fn get_drop_guard(&mut self) -> SendStreamPollDropGuard<S> {
        assert!(
            !self.obtained_dropped,
            "the SendStreamPoll's get_drop_guard method can be used only once"
        );
        self.obtained_dropped = true;
        let inner = self.inner.as_ref().map(|inner| {
            let mut inner_data = std::mem::MaybeUninit::uninit();
            // SAFETY: `inner` is a valid, aligned `S` and `inner_data` is a
            // separate allocation of the same type, so the regions do not
            // overlap. The copy is fully initialised by `copy_nonoverlapping`,
            // and it is wrapped in `ManuallyDrop` so it is never dropped
            // implicitly; the `marked_dropped` flag lets only one side release it.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    std::ptr::from_ref(inner),
                    inner_data.as_mut_ptr(),
                    1,
                );
                ManuallyDrop::new(inner_data.assume_init())
            }
        });
        SendStreamPollDropGuard {
            inner,
            marked_dropped: self.marked_dropped.clone(),
        }
    }

    /// Rebuilds the inner stream from the raw fd when the wrapper moved to
    /// another thread or its drop guard fired.
    ///
    /// # Errors
    ///
    /// Returns an error when an earlier rebuild failed (the stream is gone)
    /// or when registering the rebuilt stream with zincio fails. After a
    /// failure the wrapper has no stream and every later call errors.
    ///
    /// # Panics
    ///
    /// Panics if a rebuild is needed but no drop guard was obtained, or if
    /// the stream was already rebuilt once.
    fn populate_if_different_thread_or_marked_dropped(
        &mut self,
        dropped: bool,
    ) -> std::io::Result<()> {
        if self.inner.is_none() {
            return Err(stream_gone_error());
        }

        let current_thread_id = current_thread_id();
        let marked_dropped = !dropped
            && self.prev_inner.is_none()
            && self.marked_dropped.load(Ordering::Relaxed)
            && self.marked_dropped.swap(false, Ordering::Relaxed);

        if marked_dropped || current_thread_id != self.thread_id {
            assert!(
                self.obtained_dropped,
                "the SendStreamPoll can be used only once if drop guard is not obtained"
            );
            assert!(
                self.prev_inner.is_none(),
                "the SendStreamPoll can be moved only once across threads or if it is marked as dropped"
            );

            // Keep the old stream undropped: it belongs to another thread (or
            // its copy in the drop guard was already released), so only the
            // fd it wraps is reused.
            self.prev_inner = self.inner.take().map(ManuallyDrop::new);
            #[cfg(unix)]
            #[expect(
                unsafe_code,
                reason = "moving a zincio stream across threads requires rebuilding it from its raw fd"
            )]
            // SAFETY: `inner_fd` is the fd of the stream now held undropped in
            // `prev_inner`. That stream is never used or dropped again, and the
            // drop guard's copy only ever releases it with `into_raw_fd`, which
            // does not close it. So the fd is open and the rebuilt stream is
            // its only user.
            let send_stream_poll = unsafe { S::from_raw_fd(self.inner_fd) }?;
            #[cfg(windows)]
            #[expect(
                unsafe_code,
                reason = "moving a zincio stream across threads requires rebuilding it from its raw socket"
            )]
            // SAFETY: `inner_fd` is the socket of the stream now held undropped
            // in `prev_inner`. That stream is never used or dropped again, and
            // the drop guard's copy only ever releases it with
            // `into_raw_socket`, which does not close it. So the socket is open
            // and the rebuilt stream is its only user.
            let send_stream_poll = unsafe { S::from_raw_socket(self.inner_fd) }?;
            self.is_write_vectored = send_stream_poll.is_write_vectored();
            self.inner = Some(send_stream_poll);
            self.thread_id = current_thread_id;
        }
        Ok(())
    }

    /// Makes the close of the socket a reset. Only for [`Drop`], which closes it.
    fn reset_on_close(&self) {
        // Without a stream, an earlier rebuild failed, and has closed the socket.
        if self.inner.is_none() {
            return;
        }
        #[cfg(unix)]
        #[expect(
            unsafe_code,
            reason = "the stream can belong to another thread, so only its raw fd is usable"
        )]
        // SAFETY: `inner_fd` is the fd of the stream in `inner`. The drop guard only ever releases
        // its copy with `into_raw_fd`, so the fd is open until `drop` closes it after this.
        let socket = unsafe { BorrowedFd::borrow_raw(self.inner_fd) };
        #[cfg(windows)]
        #[expect(
            unsafe_code,
            reason = "the stream can belong to another thread, so only its raw socket is usable"
        )]
        // SAFETY: `inner_fd` is the socket of the stream in `inner`. The drop guard only ever
        // releases its copy with `into_raw_socket`, so the socket is open until `drop` closes it
        // after this.
        let socket = unsafe { BorrowedSocket::borrow_raw(self.inner_fd) };
        ferric_core::tcp::reset_on_close(&socket);
    }

    /// Makes the inner stream usable on this thread and returns it pinned.
    fn ready_inner(&mut self) -> std::io::Result<Pin<&mut S>> {
        self.populate_if_different_thread_or_marked_dropped(false)?;
        self.inner
            .as_mut()
            .map(Pin::new)
            .ok_or_else(stream_gone_error)
    }

    /// Like [`ready_inner`](Self::ready_inner), for everything that the backend sees.
    ///
    /// # Errors
    ///
    /// Also returns an error once the server breaks off its work. The end of the data, or a
    /// `close_notify`, would look like an orderly end to the backend.
    fn writable_inner(&mut self) -> std::io::Result<Pin<&mut S>> {
        if is_client_work_aborted() {
            return Err(std::io::ErrorKind::ConnectionAborted.into());
        }
        self.ready_inner()
    }
}

impl<S: SendableStreamPoll> AsyncRead for SendStreamPoll<S> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.ready_inner() {
            Ok(inner) => inner.poll_read(cx, buf),
            Err(error) => Poll::Ready(Err(error)),
        }
    }
}

impl<S: SendableStreamPoll> AsyncWrite for SendStreamPoll<S> {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.writable_inner() {
            Ok(inner) => inner.poll_write(cx, buf),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.ready_inner() {
            Ok(inner) => inner.poll_flush(cx),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.writable_inner() {
            Ok(inner) => inner.poll_shutdown(cx),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<Result<usize, std::io::Error>> {
        match self.writable_inner() {
            Ok(inner) => inner.poll_write_vectored(cx, bufs),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        // The inner stream may only be asked on its own thread; elsewhere
        // (or once the stream is gone) use the value cached at the last rebuild.
        let on_inner_thread = current_thread_id() == self.thread_id;
        match &self.inner {
            Some(inner) if on_inner_thread => inner.is_write_vectored(),
            Some(_) | None => self.is_write_vectored,
        }
    }
}

impl<S: SendableStreamPoll> Drop for SendStreamPoll<S> {
    #[inline]
    fn drop(&mut self) {
        // The backend may not take a tunnel or an upload that was broken off for a complete one.
        if is_client_work_aborted() {
            self.reset_on_close();
        }
        if self.marked_dropped.swap(true, Ordering::Relaxed) {
            if self.prev_inner.is_some() {
                // The guard only released the stream in `prev_inner`. `inner`
                // was rebuilt since then, and closes the socket.
                if current_thread_id() != self.thread_id {
                    // It must not drop on another thread.
                    let _left_open = ManuallyDrop::new(self.inner.take());
                }
                return;
            }
            // The drop guard already released the stream; dropping `inner`
            // too would release it twice, so leave it undropped.
            let released_by_guard = ManuallyDrop::new(self.inner.take());
            if released_by_guard.is_none() {
                return;
            }
            #[cfg(unix)]
            #[expect(
                unsafe_code,
                reason = "the released stream is unusable, so only its raw fd can close the socket"
            )]
            // SAFETY: `inner_fd` is the fd of the released stream. The guard
            // took it out with `into_raw_fd`, which leaves it open, and nothing
            // rebuilt a stream from it, as `prev_inner` is `None`. So the fd is
            // open and has no other owner.
            let socket = unsafe { OwnedFd::from_raw_fd(self.inner_fd) };
            #[cfg(windows)]
            #[expect(
                unsafe_code,
                reason = "the released stream is unusable, so only its raw socket can close it"
            )]
            // SAFETY: `inner_fd` is the socket of the released stream. The guard
            // took it out with `into_raw_socket`, which leaves it open, and
            // nothing rebuilt a stream from it, as `prev_inner` is `None`. So
            // the socket is open and has no other owner.
            let socket = unsafe { OwnedSocket::from_raw_socket(self.inner_fd) };
            drop(socket);
        } else {
            // Rebuild on this thread (if needed) so `inner` drops where it
            // belongs. If that fails, `inner` is already gone and nothing is
            // left to drop.
            let _rebuild_result = self.populate_if_different_thread_or_marked_dropped(true);
        }
    }
}

// SAFETY: the inner zincio stream holds thread-local state (`Rc`), so only the
// thread that created it, `thread_id`, may use or drop it. Ferric polls a
// connection on the thread that opened it, but this type is public and hyper
// may move it, so nothing here relies on that. Every use compares the current
// thread with `thread_id` first: `ready_inner` and `Drop` rebuild the stream
// from the raw fd on another thread and leave the old one untouched and
// undropped in `prev_inner`, and `is_write_vectored` uses a cached value there.
// The drop guard, which has a copy of the stream, is `!Send`.
#[expect(
    unsafe_code,
    clippy::non_send_fields_in_send_ty,
    reason = "the wrapper rebuilds its !Send stream on each new thread instead of using it across threads; the compiler cannot see that"
)]
unsafe impl<S: SendableStreamPoll> Send for SendStreamPoll<S> {}

/// Drop guard for `SendStreamPoll`.
///
/// Ensures the inner stream is properly marked as dropped to prevent double-free
/// when the stream is returned to the connection pool.
#[expect(
    private_bounds,
    reason = "`SendableStreamPoll` is internal: making it public would expose its unsafe raw-fd constructor"
)]
pub struct SendStreamPollDropGuard<S: SendableStreamPoll> {
    inner: Option<ManuallyDrop<S>>,
    marked_dropped: Arc<AtomicBool>,
}

impl<S: SendableStreamPoll> Drop for SendStreamPollDropGuard<S> {
    #[inline]
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take()
            && !self.marked_dropped.swap(true, Ordering::Relaxed)
        {
            // Release the copy without closing the fd: the wrapper may
            // still rebuild a stream from it.
            #[cfg(unix)]
            let _fd_left_open = ManuallyDrop::into_inner(inner).into_raw_fd();
            #[cfg(not(unix))]
            let _socket_left_open = ManuallyDrop::into_inner(inner).into_raw_socket();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    fn block_on(future: impl Future<Output = ()> + 'static) {
        zincio::RuntimeBuilder::new()
            .build()
            .unwrap()
            .block_on(future);
    }

    // Requirement: a stream is used only on the thread that created it, so one
    // that moves is rebuilt before its first use, and works there.
    #[test]
    fn a_stream_that_moves_to_another_thread_is_rebuilt_there() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let backend = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            for _ in 0..2 {
                let mut message = [0; 4];
                socket.read_exact(&mut message).unwrap();
                socket.write_all(&message).unwrap();
            }
        });

        block_on(async move {
            let mut stream = SendTcpStreamPoll::new(PollTcpStream::connect(address).await.unwrap());
            #[expect(unsafe_code, reason = "a stream can move only if it has a drop guard")]
            // SAFETY: this is the only guard, and it stays on this thread.
            let guard = unsafe { stream.get_drop_guard() };
            let first_thread = current_thread_id();
            let echo = async |stream: &mut SendTcpStreamPoll| {
                let mut echo = [0; 4];
                stream.write_all(b"ping").await.unwrap();
                stream.read_exact(&mut echo).await.unwrap();
                assert_eq!(&echo, b"ping");
            };
            echo(&mut stream).await;
            assert_eq!(stream.thread_id, first_thread);
            assert!(stream.prev_inner.is_none());

            std::thread::spawn(move || {
                block_on(async move {
                    let _cached = stream.is_write_vectored();
                    std::future::poll_fn(|cx| Pin::new(&mut stream).poll_flush(cx))
                        .await
                        .unwrap();
                    assert_eq!(stream.thread_id, std::thread::current().id());
                    assert!(stream.prev_inner.is_some());
                    echo(&mut stream).await;
                    drop(stream);
                });
            })
            .join()
            .unwrap();
            drop(guard);
        });
        backend.join().unwrap();
    }

    // Requirement: the socket is closed when both the stream and its guard are
    // gone, in any order, also if the stream was not used in between. An
    // upgraded connection that nobody wants ends like that.
    #[test]
    fn the_socket_is_closed_after_the_stream_and_the_guard() {
        for (is_guard_first, uses) in [(false, 0), (true, 0), (true, 1)] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            block_on(async move {
                let mut stream =
                    SendTcpStreamPoll::new(PollTcpStream::connect(address).await.unwrap());
                let (mut peer, _) = listener.accept().unwrap();
                peer.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                #[expect(unsafe_code, reason = "the drop guard API is unsafe")]
                // SAFETY: this is the only guard, and it stays on this thread.
                let guard = unsafe { stream.get_drop_guard() };
                if is_guard_first {
                    drop(guard);
                    for _ in 0..uses {
                        stream.write_all(b"ping").await.unwrap();
                    }
                    peer.set_nonblocking(true).unwrap();
                    let still_open = (0..=uses).map(|_| peer.read(&mut [0; 4])).last().unwrap();
                    assert_eq!(
                        still_open.unwrap_err().kind(),
                        std::io::ErrorKind::WouldBlock
                    );
                    peer.set_nonblocking(false).unwrap();
                    drop(stream);
                } else {
                    drop(stream);
                    drop(guard);
                }
                // A socket that stays open ends in a timeout.
                assert_eq!(
                    peer.read_to_end(&mut Vec::new()).unwrap(),
                    0,
                    "{is_guard_first} {uses}"
                );
            });
        }
    }
}
