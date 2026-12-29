use std::{collections::VecDeque, io::IoSlice, ops::Range, pin::Pin};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::{Http1Options, h1::io::within};

const COPIED_CAPACITY: usize = 1024;
const FLATTEN_WRITE_LIMIT: usize = 16384;
/// How many segments one vectored write takes. The rest goes out with the next one.
const VECTORED_WRITE_SEGMENTS: usize = 64;

enum Segment {
    Static(&'static [u8]),
    Shared(Bytes),
    /// A part of [`WriteBuf::copied`].
    Copied(Range<usize>),
}

impl Segment {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Static(bytes) => bytes.len(),
            Self::Shared(bytes) => bytes.len(),
            Self::Copied(range) => range.len(),
        }
    }

    #[inline]
    #[expect(
        clippy::indexing_slicing,
        reason = "`copied` only shrinks when no segment is left; for a range outside of it, \
                  sending nothing would corrupt the response silently"
    )]
    fn as_slice<'a>(&'a self, copied: &'a [u8]) -> &'a [u8] {
        match self {
            Self::Static(bytes) => bytes,
            Self::Shared(bytes) => bytes,
            Self::Copied(range) => &copied[range.clone()],
        }
    }

    /// Removes the first `count` bytes, of which there are more in the segment.
    #[inline]
    fn advance(&mut self, count: usize) {
        match self {
            Self::Static(bytes) => bytes.advance(count),
            Self::Shared(bytes) => bytes.advance(count),
            Self::Copied(range) => range.start += count,
        }
    }
}

pub(super) struct WriteBuf {
    segments: VecDeque<Segment>,
    copied: Vec<u8>,
    flattened: BytesMut,
    queued_bytes: usize,
}

impl WriteBuf {
    #[inline]
    pub(super) fn new() -> Self {
        Self {
            segments: VecDeque::new(),
            copied: Vec::with_capacity(COPIED_CAPACITY),
            flattened: BytesMut::new(),
            queued_bytes: 0,
        }
    }

    #[inline]
    fn push(&mut self, segment: Segment) {
        let len = segment.len();
        if len > 0 {
            self.queued_bytes += len;
            self.segments.push_back(segment);
        }
    }

    #[inline]
    pub(super) fn push_static(&mut self, bytes: &'static [u8]) {
        self.push(Segment::Static(bytes));
    }

    #[inline]
    pub(super) fn push_bytes(&mut self, bytes: Bytes) {
        self.push(Segment::Shared(bytes));
    }

    #[inline]
    pub(super) fn push_copy(&mut self, bytes: &[u8]) {
        self.push_written(bytes.len(), |buffer| buffer.extend_from_slice(bytes));
    }

    /// Queues what `write` appends to the buffer, about `expected_len` bytes.
    #[inline]
    pub(super) fn push_written(&mut self, expected_len: usize, write: impl FnOnce(&mut Vec<u8>)) {
        let start = self.copied.len();
        self.copied.reserve(expected_len);
        write(&mut self.copied);
        self.push(Segment::Copied(start..self.copied.len()));
    }

    #[inline]
    pub(super) const fn len(&self) -> usize {
        self.queued_bytes
    }

    #[inline]
    fn fill_flattened(&mut self) {
        self.flattened.clear();
        let mut remaining = FLATTEN_WRITE_LIMIT.min(self.queued_bytes);
        self.flattened.reserve(remaining);
        for segment in &self.segments {
            let bytes = segment.as_slice(&self.copied);
            let Some((part, _)) = bytes.split_at_checked(remaining) else {
                self.flattened.extend_from_slice(bytes);
                remaining -= bytes.len();
                continue;
            };
            self.flattened.extend_from_slice(part);
            break;
        }
    }

    #[inline]
    fn consume_written(&mut self, written: usize) {
        self.queued_bytes = self.queued_bytes.saturating_sub(written);
        let mut remaining = written;
        while let Some(segment) = self.segments.front_mut() {
            let len = segment.len();
            if remaining < len {
                segment.advance(remaining);
                return;
            }
            remaining -= len;
            self.segments.pop_front();
        }
        self.queued_bytes = 0;
        self.copied.clear();
        self.flattened.clear();
    }

    #[inline]
    async fn write_vectored(
        &self,
        stream: &mut (impl AsyncWrite + Unpin),
    ) -> std::io::Result<usize> {
        // The slices live only during a poll, so they add nothing to the size of the future.
        std::future::poll_fn(|cx| {
            let mut slices = [IoSlice::new(&[]); VECTORED_WRITE_SEGMENTS];
            for (slice, segment) in slices.iter_mut().zip(&self.segments) {
                *slice = IoSlice::new(segment.as_slice(&self.copied));
            }
            let used = self.segments.len().min(VECTORED_WRITE_SEGMENTS);
            let slices = slices.get(..used).unwrap_or(&slices);
            Pin::new(&mut *stream).poll_write_vectored(cx, slices)
        })
        .await
    }

    /// Writes a part of the queued bytes, and returns how many.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
    )]
    pub(super) async fn write(
        &mut self,
        stream: &mut (impl AsyncWrite + Unpin),
        options: &Http1Options,
    ) -> std::io::Result<usize> {
        if self.segments.is_empty() {
            return Ok(0);
        }
        let written = if options.enable_vectored_write && stream.is_write_vectored() {
            within(options.write_timeout, self.write_vectored(stream)).await?
        } else {
            self.fill_flattened();
            within(options.write_timeout, stream.write(&self.flattened)).await?
        };
        if written == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        self.consume_written(written);
        Ok(written)
    }

    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "a connection stays on the thread that accepted it, so its stream and handler need not be `Send`"
    )]
    pub(super) async fn flush(
        &mut self,
        stream: &mut (impl AsyncWrite + Unpin),
        options: &Http1Options,
    ) -> std::io::Result<()> {
        while !self.segments.is_empty() {
            self.write(stream, options).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::IoSlice,
        pin::Pin,
        task::{Context, Poll},
    };

    use bytes::Bytes;
    use tokio::io::AsyncWrite;

    use super::{Http1Options, VECTORED_WRITE_SEGMENTS, WriteBuf};

    /// Takes at most `limit` bytes with each write.
    struct ShortWrites {
        written: Vec<u8>,
        limit: usize,
        vectored: bool,
    }

    impl AsyncWrite for ShortWrites {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let count = buf.len().min(self.limit);
            self.written.extend_from_slice(&buf[..count]);
            Poll::Ready(Ok(count))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<std::io::Result<usize>> {
            let bytes = bufs
                .iter()
                .flat_map(|buf| buf.iter().copied())
                .take(self.limit)
                .collect::<Vec<_>>();
            self.written.extend_from_slice(&bytes);
            Poll::Ready(Ok(bytes.len()))
        }

        fn is_write_vectored(&self) -> bool {
            self.vectored
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn every_byte_goes_out_once_and_in_order() {
        let options = Http1Options::new().without_timeouts();
        for vectored in [true, false] {
            for limit in [1, 2, 3, 7, 1000, usize::MAX] {
                let mut stream = ShortWrites {
                    written: Vec::new(),
                    limit,
                    vectored,
                };
                let mut write_buf = WriteBuf::new();
                let mut expected = Vec::new();
                for round in 0..2 * VECTORED_WRITE_SEGMENTS {
                    let copied = format!("{round:x}\r\n");
                    let shared = "s".repeat(round);
                    write_buf.push_copy(copied.as_bytes());
                    write_buf.push_bytes(Bytes::from(shared.clone()));
                    write_buf.push_static(b"\r\n");
                    expected.extend_from_slice(copied.as_bytes());
                    expected.extend_from_slice(shared.as_bytes());
                    expected.extend_from_slice(b"\r\n");
                    if round % 5 == 0 {
                        write_buf.write(&mut stream, &options).await.unwrap();
                    }
                    assert_eq!(write_buf.len(), expected.len() - stream.written.len());
                }
                write_buf.flush(&mut stream, &options).await.unwrap();
                assert_eq!(write_buf.len(), 0);
                assert_eq!(stream.written, expected);

                write_buf.push_written(4, |buffer| buffer.extend_from_slice(b"next"));
                write_buf
                    .flush(&mut stream, &options.clone().enable_vectored_write(false))
                    .await
                    .unwrap();
                expected.extend_from_slice(b"next");
                assert_eq!(stream.written, expected);
            }
        }
    }

    #[tokio::test]
    async fn a_stream_that_takes_nothing_is_an_error() {
        let options = Http1Options::new().without_timeouts();
        for vectored in [true, false] {
            let mut stream = ShortWrites {
                written: Vec::new(),
                limit: 0,
                vectored,
            };
            let mut write_buf = WriteBuf::new();
            write_buf.push_static(b"head");
            let error = write_buf.flush(&mut stream, &options).await.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::WriteZero);
        }
    }
}
