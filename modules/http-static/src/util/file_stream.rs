//! Async file streaming utilities.
//!
//! Provides `FileStream` which wraps a `zincio::fs::File` and implements
//! `futures_core::Stream` for position-based async reads without spawning blocking threads.

use std::cell::Cell;
use std::io;
use std::mem;
use std::rc::Rc;

use bytes::Bytes;
use ferric_http::file_descriptor::ReusedFile;
use futures_core::Stream;
use send_wrapper::SendWrapper;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio_util::sync::ReusableBoxFuture;

const MAX_BUFFER_SIZE: usize = 65536;
/// `MAX_BUFFER_SIZE` as a file offset; 65536 fits in every `u64`.
const MAX_BUFFER_SIZE_U64: u64 = 65536;

type ReadChunkResult = Option<Result<Bytes, io::Error>>;
type ReadChunkFuture = ReusableBoxFuture<'static, ReadChunkResult>;

/// A file shared by a stream and its clones (multipart byteranges read one
/// file through several streams).
struct SharedFile {
    file: ReusedFile,
    /// Set once any stream over the file has started reading.
    read_started: Cell<bool>,
}

impl Drop for SharedFile {
    #[inline]
    fn drop(&mut self) {
        // Streams read with `read_at` (pread), which does not move the file
        // cursor, so a handle that was read from needs no rewind. A handle
        // that was never read from keeps its rewind: the response may have
        // sent the file with zero-copy `splice`, which does move the cursor.
        if self.read_started.get() {
            self.file.dont_rewind();
        }
    }
}

/// A wrapper over `zincio::fs::File` that implements `futures_core::Stream`.
///
/// Uses `read_at` for position-based async reads without spawning blocking threads.
/// `SendWrapper` ensures the non-`Send` `zincio::fs::File` can safely cross thread boundaries
/// as long as it's only polled on the same thread (guaranteed by the single-threaded runtime).
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FileStream {
    file: SendWrapper<Rc<SharedFile>>,
    current_pos: u64,
    remaining: Option<u64>,
    phase: ReadPhase,
}

enum ReadPhase {
    /// No read is in progress: none has started, or the last one failed and
    /// the next poll retries it.
    Idle,
    Reading(ReadChunkFuture),
    /// The end of the range or of the file was reached.
    Done,
}

impl FileStream {
    /// Create a new `FileStream` reading from `start` to `end` (exclusive).
    /// If `end` is `None`, reads until EOF. A file that ends before `end` is an
    /// error.
    #[inline]
    pub(crate) fn new(file: ReusedFile, start: u64, end: Option<u64>) -> Self {
        Self::over(
            SendWrapper::new(Rc::new(SharedFile {
                file,
                read_started: Cell::new(false),
            })),
            start,
            end,
        )
    }

    /// Clones the stream from `start` to `end`, sharing the file.
    #[inline]
    pub(super) fn clone_stream(&self, start: u64, end: Option<u64>) -> Self {
        Self::over(self.file.clone(), start, end)
    }

    fn over(file: SendWrapper<Rc<SharedFile>>, start: u64, end: Option<u64>) -> Self {
        let remaining = end.map(|end| end.saturating_sub(start));
        Self {
            file,
            current_pos: start,
            remaining,
            phase: if remaining == Some(0) {
                ReadPhase::Done
            } else {
                ReadPhase::Idle
            },
        }
    }
}

/// A future that reads the chunk at `pos`.
fn chunk_read(
    file: &SendWrapper<Rc<SharedFile>>,
    pos: u64,
    remaining: Option<u64>,
) -> SendWrapper<impl Future<Output = ReadChunkResult> + use<>> {
    SendWrapper::new(read_chunk(file.clone(), pos, remaining))
}

impl Stream for FileStream {
    type Item = Result<Bytes, io::Error>;

    #[inline]
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        // `Done` unless an arm below puts another phase back.
        let mut read_future = match mem::replace(&mut this.phase, ReadPhase::Done) {
            ReadPhase::Done => return Poll::Ready(None),
            ReadPhase::Idle => {
                ReusableBoxFuture::new(chunk_read(&this.file, this.current_pos, this.remaining))
            }
            ReadPhase::Reading(read_future) => read_future,
        };

        this.file.read_started.set(true);

        match read_future.poll(cx) {
            Poll::Pending => {
                this.phase = ReadPhase::Reading(read_future);
                Poll::Pending
            }
            Poll::Ready(Some(Ok(chunk))) => {
                let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                this.current_pos = this.current_pos.saturating_add(chunk_len);
                this.remaining = this
                    .remaining
                    .map(|remaining| remaining.saturating_sub(chunk_len));
                if this.remaining != Some(0) {
                    read_future.set(chunk_read(&this.file, this.current_pos, this.remaining));
                    this.phase = ReadPhase::Reading(read_future);
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(error))) => {
                this.phase = ReadPhase::Idle;
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) => Poll::Ready(None),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self.phase {
            ReadPhase::Done => return (0, Some(0)),
            ReadPhase::Idle | ReadPhase::Reading(_) => {}
        }
        let chunks = self
            .remaining
            .map_or(0, |remaining| remaining.div_ceil(MAX_BUFFER_SIZE_U64));
        // A lower bound may be smaller than the truth, so saturate.
        (usize::try_from(chunks).unwrap_or(usize::MAX), None)
    }
}

#[inline]
fn buffer_size_for_read(remaining: Option<u64>) -> usize {
    remaining.map_or(MAX_BUFFER_SIZE, |remaining| {
        // At most `MAX_BUFFER_SIZE`, so it always fits.
        usize::try_from(remaining.min(MAX_BUFFER_SIZE_U64)).unwrap_or(MAX_BUFFER_SIZE)
    })
}

/// Reads the whole file with positional reads, so the file cursor does not
/// move.
///
/// # Errors
///
/// Returns the first read error.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[expect(
    clippy::future_not_send,
    reason = "zincio files belong to one thread-per-core runtime and never move between threads"
)]
pub(crate) async fn read_whole(file: &ReusedFile) -> io::Result<Vec<u8>> {
    let mut content = Vec::new();
    loop {
        let offset = u64::try_from(content.len()).map_err(io::Error::other)?;
        let (read, mut buffer) = file.read_at(vec![0_u8; MAX_BUFFER_SIZE], offset).await;
        let read = read?;
        if read == 0 {
            return Ok(content);
        }
        buffer.truncate(read);
        content.append(&mut buffer);
    }
}

/// Reads a single chunk from a zincio file at the given position.
#[expect(
    clippy::future_not_send,
    reason = "zincio files belong to one thread-per-core runtime; `SendWrapper` keeps the future on the thread that made it"
)]
async fn read_chunk(
    file: SendWrapper<Rc<SharedFile>>,
    pos: u64,
    remaining: Option<u64>,
) -> ReadChunkResult {
    let buffer_sz = buffer_size_for_read(remaining);
    if buffer_sz == 0 {
        return None;
    }
    let buffer = vec![0_u8; buffer_sz].into_boxed_slice();
    let result = file.file.read_at(buffer, pos).await;
    match result {
        (Ok(n), buffer) => {
            if n == 0 {
                // The file is shorter now than when the response began. A body
                // that just ends would look whole to whoever reads it.
                remaining.map(|_| Err(io::ErrorKind::UnexpectedEof.into()))
            } else {
                let mut bytes = Bytes::from_owner(buffer);
                bytes.truncate(n);
                Some(Ok(bytes))
            }
        }
        (Err(e), _) => Some(Err(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::{FileStream, MAX_BUFFER_SIZE};
    use ferric_http::file_descriptor::{ReusedFile, SymlinkMode};
    use futures_core::Stream;
    use futures_util::TryStreamExt;

    type SizeHint = (usize, Option<usize>);

    /// Streams `start..end` of a file of `file_len` bytes. Returns the size
    /// hint before the first read, the chunk lengths and the hint after the
    /// last read, once every byte was checked against its position.
    fn read_range(
        file_len: usize,
        start: usize,
        end: Option<usize>,
    ) -> (SizeHint, Vec<usize>, SizeHint) {
        let content: Vec<u8> = (0..=250_u8).cycle().take(file_len).collect();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, &content).unwrap();
        let runtime = zincio::RuntimeBuilder::new().build().unwrap();
        runtime.block_on(async move {
            let file = ReusedFile::open_with_symlink_mode(&path, dir.path(), SymlinkMode::Off)
                .await
                .unwrap();
            let offset = |position: usize| u64::try_from(position).unwrap();
            let mut stream = FileStream::new(file, offset(start), end.map(offset));
            let first_hint = stream.size_hint();
            let mut lengths = Vec::new();
            let mut position = start;
            while let Some(chunk) = stream.try_next().await.unwrap() {
                assert_eq!(chunk, content[position..position + chunk.len()]);
                position += chunk.len();
                lengths.push(chunk.len());
            }
            assert!(stream.try_next().await.unwrap().is_none());
            (first_hint, lengths, stream.size_hint())
        })
    }

    // Requirement: a bounded stream yields exactly its range, in chunks of
    // at most `MAX_BUFFER_SIZE`, and announces at least one chunk per full or
    // partial buffer.
    #[test]
    fn a_bounded_stream_yields_its_range_in_chunks() {
        let done = (0, Some(0));
        assert_eq!(
            read_range(MAX_BUFFER_SIZE * 2, 5, Some(MAX_BUFFER_SIZE + 6)),
            ((2, None), vec![MAX_BUFFER_SIZE, 1], done)
        );
        assert_eq!(
            read_range(MAX_BUFFER_SIZE, 0, Some(MAX_BUFFER_SIZE)),
            ((1, None), vec![MAX_BUFFER_SIZE], done)
        );
    }

    // Requirement: a stream ends at the end of the file, and an empty range
    // yields nothing.
    #[test]
    fn a_stream_ends_at_the_end_of_the_file_or_range() {
        let done = (0, Some(0));
        assert_eq!(read_range(10, 4, None), ((0, None), vec![6], done));
        assert_eq!(read_range(10, 4, Some(4)), (done, vec![], done));
    }

    // Requirement: a file that became shorter is an error, so that nobody takes
    // what there is for the whole range.
    #[test]
    fn a_file_that_ends_too_early_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, [7; 10]).unwrap();
        let runtime = zincio::RuntimeBuilder::new().build().unwrap();
        runtime.block_on(async move {
            let file = ReusedFile::open_with_symlink_mode(&path, dir.path(), SymlinkMode::Off)
                .await
                .unwrap();
            let mut stream = FileStream::new(file, 4, Some(20));
            assert_eq!(stream.try_next().await.unwrap().unwrap(), [7; 6][..]);
            let error = stream.try_next().await.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        });
    }
}
