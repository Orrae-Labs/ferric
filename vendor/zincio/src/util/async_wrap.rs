//! Async I/O wrapper for interoperability with tokio traits.
//!
//! This module provides `AsyncWrap`, a type that adapts `zincio`'s `AsyncRead`
//! and `AsyncWrite` traits to the `tokio::io` traits. This enables using
//! `zincio` types with tokio-based libraries that expect the tokio I/O traits.
//!
//! The wrapper buffers read operations and ensures write operations complete
//! fully (like `write_all`), making it suitable for bridging async runtimes.
//!
//! # Implementation notes
//! - Read operations are buffered with a 4KB buffer size.
//! - Write operations are completed fully before returning, splitting the
//!   buffer if necessary.
//! - Concurrent operations are rejected with an error.
//! - The wrapper is `Unpin` regardless of the inner type.

use std::{
    future::Future,
    io,
    ops::Range,
    pin::Pin,
    task::{Context, Poll},
};

use futures_util::FutureExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

type Buffer = Box<[u8]>;
/// A running operation, which gives the inner value back.
type Operation<O> = Pin<Box<dyn Future<Output = O>>>;
const BUFFER_SIZE: usize = 4096;

/// A wrapper that adapts `zincio`'s `AsyncRead`/`AsyncWrite` to `tokio::io` traits.
///
/// This type bridges the gap between `zincio`'s async I/O traits and tokio's
/// `AsyncRead`/`AsyncWrite` traits, allowing `zincio` types to be used with
/// tokio-based libraries.
///
/// # Examples
/// ```ignore
/// use tokio::io::{AsyncReadExt, AsyncWriteExt};
/// use zincio::util::AsyncWrap;
///
/// // Wrap a zincio async reader
/// let mut reader = some_zincio_reader();
/// let mut wrap = AsyncWrap::new(reader);
///
/// let mut buf = Vec::new();
/// wrap.read_to_end(&mut buf).await?;  // tokio method
/// ```
pub struct AsyncWrap<T> {
    inner: Option<T>,
    /// What has been read but not taken yet, as a part of the buffer.
    read_buf: Option<(Buffer, Range<usize>)>,
    read_fut: Option<Operation<(io::Result<usize>, Buffer, T)>>,
    write_fut: Option<Operation<(io::Result<usize>, T)>>,
    flush_fut: Option<Operation<(io::Result<()>, T)>>,
}

impl<T> AsyncWrap<T> {
    /// Create a new `AsyncWrap` wrapping the given inner value.
    #[inline]
    pub fn new(inner: T) -> Self {
        Self {
            inner: Some(inner),
            read_buf: None,
            read_fut: None,
            write_fut: None,
            flush_fut: None,
        }
    }

    /// Moves as much of `unread` as fits to `buf`, and keeps the rest for the next read.
    fn deliver(
        &mut self,
        buffer: Buffer,
        unread: Range<usize>,
        buf: &mut ReadBuf<'_>,
    ) -> io::Result<()> {
        let bytes = buffer
            .get(unread.clone())
            .ok_or_else(|| io::Error::other("the reader returned more than the buffer holds"))?;
        let (now, later) = bytes.split_at(bytes.len().min(buf.remaining()));
        buf.put_slice(now);
        if !later.is_empty() {
            let start = unread.start + now.len();
            self.read_buf = Some((buffer, start..unread.end));
        }
        Ok(())
    }
}

fn operation_in_progress() -> io::Error {
    io::Error::other("another operation is already in progress")
}

impl<T> AsyncRead for AsyncWrap<T>
where
    T: crate::io::AsyncRead + 'static,
{
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let this = self.get_mut();

        let read_fut = if let Some(read_fut) = &mut this.read_fut {
            read_fut
        } else {
            if let Some((buffer, unread)) = this.read_buf.take() {
                return Poll::Ready(this.deliver(buffer, unread, buf));
            }
            // Zeroed: a `u8` must be initialized even before it is read.
            let buffer: Buffer = vec![0; BUFFER_SIZE].into_boxed_slice();
            let Some(mut inner) = this.inner.take() else {
                return Poll::Ready(Err(operation_in_progress()));
            };
            this.read_fut.insert(Box::pin(async move {
                let (read, buffer) = crate::io::AsyncRead::read(&mut inner, buffer).await;
                (read, buffer, inner)
            }))
        };
        let (read, buffer, inner) = futures_util::ready!(read_fut.poll_unpin(cx));
        this.read_fut = None;
        this.inner = Some(inner);
        Poll::Ready(read.and_then(|read| this.deliver(buffer, 0..read, buf)))
    }
}

impl<T> AsyncWrite for AsyncWrap<T>
where
    T: crate::io::AsyncWrite + 'static,
{
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let this = self.get_mut();

        let write_fut = if let Some(write_fut) = &mut this.write_fut {
            write_fut
        } else {
            let buf: Vec<u8> = buf.into();
            let Some(mut inner) = this.inner.take() else {
                return Poll::Ready(Err(operation_in_progress()));
            };
            this.write_fut.insert(Box::pin(async move {
                // Equivalent to write_all (since we don't have a way to return the
                // remaining bytes)
                let mut buf = buf;
                let mut total_written = 0;
                while !buf.is_empty() {
                    let (written, mut buf_written) =
                        crate::io::AsyncWrite::write(&mut inner, buf).await;
                    match written {
                        Ok(0) => {
                            return (Err(io::ErrorKind::WriteZero.into()), inner);
                        }
                        Ok(n) => {
                            total_written += n;
                            buf = buf_written.split_off(n);
                        }
                        Err(e) => {
                            return (Err(e), inner);
                        }
                    }
                }
                (Ok(total_written), inner)
            }))
        };
        let (written, inner) = futures_util::ready!(write_fut.poll_unpin(cx));
        this.write_fut = None;
        this.inner = Some(inner);
        Poll::Ready(written)
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        let flush_fut = if let Some(flush_fut) = &mut this.flush_fut {
            flush_fut
        } else {
            let Some(mut inner) = this.inner.take() else {
                return Poll::Ready(Err(operation_in_progress()));
            };
            this.flush_fut.insert(Box::pin(async move {
                let flush = crate::io::AsyncWrite::flush(&mut inner).await;
                (flush, inner)
            }))
        };
        let (flush, inner) = futures_util::ready!(flush_fut.poll_unpin(cx));
        this.flush_fut = None;
        this.inner = Some(inner);
        Poll::Ready(flush)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // `zincio::io::AsyncWrite` doesn't have an equivalent `shutdown` method...
        Poll::Ready(Ok(()))
    }
}

impl<T> Unpin for AsyncWrap<T> {}

#[cfg(test)]
mod tests {
    use parking_lot::Mutex;
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use futures_util::task::noop_waker;
    use tokio::io::{
        AsyncRead as TokioAsyncRead, AsyncReadExt, AsyncWrite as TokioAsyncWrite, AsyncWriteExt,
        ReadBuf,
    };

    use super::AsyncWrap;
    use crate::io::{AsyncRead, AsyncWrite, IoBuf, IoBufMut};

    struct CountingReader {
        data: Vec<u8>,
        offset: usize,
        reads: Arc<AtomicUsize>,
    }

    impl CountingReader {
        fn new(data: &[u8], reads: Arc<AtomicUsize>) -> Self {
            Self {
                data: data.to_vec(),
                offset: 0,
                reads,
            }
        }
    }

    impl AsyncRead for CountingReader {
        fn read<B: IoBufMut>(
            &mut self,
            mut buf: B,
        ) -> impl Future<Output = (Result<usize, io::Error>, B)> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if self.offset >= self.data.len() {
                return std::future::ready((Ok(0), buf));
            }

            let remaining = self.data.len() - self.offset;
            let cap = buf.buf_capacity();
            let read_len = remaining.min(cap);

            let unread = &self.data[self.offset..];
            #[expect(unsafe_code, reason = "a reader fills the buffer through its pointer")]
            // SAFETY: `read_len` is at most the capacity and the length of `unread`, which the
            // buffer does not overlap.
            unsafe {
                std::ptr::copy_nonoverlapping(unread.as_ptr(), buf.as_buf_mut_ptr(), read_len);
            };
            #[expect(unsafe_code, reason = "a reader tells the buffer how much it wrote")]
            // SAFETY: the copy above initialized `read_len` bytes.
            unsafe {
                buf.set_buf_init(read_len);
            };

            self.offset += read_len;
            std::future::ready((Ok(read_len), buf))
        }
    }

    struct WriterState {
        data: Vec<u8>,
        writes: usize,
        flushed: bool,
    }

    struct ChunkedWriter {
        state: Arc<Mutex<WriterState>>,
        chunk_size: usize,
    }

    impl ChunkedWriter {
        fn new(state: Arc<Mutex<WriterState>>, chunk_size: usize) -> Self {
            Self { state, chunk_size }
        }
    }

    impl AsyncWrite for ChunkedWriter {
        fn write<B: IoBuf>(
            &mut self,
            buf: B,
        ) -> impl Future<Output = (Result<usize, io::Error>, B)> {
            let len = buf.buf_len();
            if len == 0 {
                return std::future::ready((Ok(0), buf));
            }

            let write_len = len.min(self.chunk_size.max(1));
            #[expect(unsafe_code, reason = "a writer reads the buffer through its pointer")]
            // SAFETY: an `IoBuf` is valid for reads of its length, and `write_len` is not more.
            let slice = unsafe { std::slice::from_raw_parts(buf.as_buf_ptr(), write_len) };

            {
                let mut state = self.state.lock();
                state.writes += 1;
                state.data.extend_from_slice(slice);
            }

            std::future::ready((Ok(write_len), buf))
        }

        fn flush(&mut self) -> impl Future<Output = Result<(), io::Error>> {
            self.state.lock().flushed = true;
            std::future::ready(Ok(()))
        }
    }

    struct PendingIo {
        /// How many writes, which all take nothing, are allowed.
        writes_left: usize,
    }

    impl AsyncRead for PendingIo {
        async fn read<B: IoBufMut>(&mut self, buf: B) -> (Result<usize, io::Error>, B) {
            futures_util::future::pending::<()>().await;
            (Ok(0), buf)
        }
    }

    impl AsyncWrite for PendingIo {
        fn write<B: IoBuf>(
            &mut self,
            buf: B,
        ) -> impl Future<Output = (Result<usize, io::Error>, B)> {
            self.writes_left = self
                .writes_left
                .checked_sub(1)
                .expect("the write should have ended");
            std::future::ready((Ok(0), buf))
        }

        fn flush(&mut self) -> impl Future<Output = Result<(), io::Error>> {
            std::future::ready(Ok(()))
        }
    }

    #[test]
    fn async_wrap_read_buffers_leftover() {
        let runtime = crate::executor::Runtime::new(crate::driver::AnyDriver::new_mock());
        runtime.block_on(async {
            let reads = Arc::new(AtomicUsize::new(0));
            let reader = CountingReader::new(b"abcdefghij", reads.clone());
            let mut wrap = AsyncWrap::new(reader);

            let mut buf1 = [0u8; 3];
            let n1 = wrap.read(&mut buf1).await.expect("read should succeed");
            assert_eq!(n1, 3);
            assert_eq!(&buf1[..n1], b"abc");

            let mut buf2 = [0u8; 4];
            let n2 = wrap.read(&mut buf2).await.expect("read should succeed");
            assert_eq!(n2, 4);
            assert_eq!(&buf2[..n2], b"defg");

            let mut buf3 = [0u8; 4];
            let n3 = wrap.read(&mut buf3).await.expect("read should succeed");
            assert_eq!(n3, 3);
            assert_eq!(&buf3[..n3], b"hij");

            assert_eq!(reads.load(Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn async_wrap_write_writes_all_and_flushes() {
        let runtime = crate::executor::Runtime::new(crate::driver::AnyDriver::new_mock());
        runtime.block_on(async {
            let state = Arc::new(Mutex::new(WriterState {
                data: Vec::new(),
                writes: 0,
                flushed: false,
            }));
            let writer = ChunkedWriter::new(state.clone(), 2);
            let mut wrap = AsyncWrap::new(writer);

            let payload = b"hello world";
            let n = wrap.write(payload).await.expect("write should succeed");
            assert_eq!(n, payload.len());
            wrap.flush().await.expect("flush should succeed");

            let state = state.lock();
            assert_eq!(state.data, payload);
            assert!(state.flushed);
            assert!(state.writes > 1);
            drop(state);
        });
    }

    // Requirement: a writer that takes nothing cannot finish the write, which is
    // `ErrorKind::WriteZero` as in `write_all`.
    #[test]
    fn a_writer_that_takes_nothing_is_an_error() {
        let mut wrap = AsyncWrap::new(PendingIo { writes_left: 3 });
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let Poll::Ready(Err(error)) = Pin::new(&mut wrap).poll_write(&mut cx, b"hi") else {
            panic!("the write should fail");
        };
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
    }

    #[test]
    fn async_wrap_rejects_concurrent_operations() {
        let mut wrap = AsyncWrap::new(PendingIo { writes_left: 0 });
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let mut buf = [0u8; 8];
        let mut read_buf = ReadBuf::new(&mut buf);
        let poll = Pin::new(&mut wrap).poll_read(&mut cx, &mut read_buf);
        assert!(matches!(poll, Poll::Pending));

        let poll_write: Poll<io::Result<usize>> = Pin::new(&mut wrap).poll_write(&mut cx, b"hi");
        let Poll::Ready(Err(err)) = poll_write else {
            panic!("expected concurrent write to return an error");
        };
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }
}
