use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::Bytes;

use super::{ReadToEndError, RecvStream};

/// Future produced by [`RecvStream::read_to_end()`].
///
/// [`RecvStream::read_to_end()`]: crate::RecvStream::read_to_end
pub(super) struct ReadToEnd<'a> {
    stream: &'a mut RecvStream,
    size_limit: usize,
    read: Vec<Bytes>,
    len: usize,
}

impl<'a> ReadToEnd<'a> {
    pub(super) const fn new(stream: &'a mut RecvStream, size_limit: usize) -> Self {
        Self {
            stream,
            size_limit,
            read: Vec::new(),
            len: 0,
        }
    }
}

impl Future for ReadToEnd<'_> {
    type Output = Result<Vec<u8>, ReadToEndError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        while let Some(chunk) = ready!(self.stream.poll_read_chunk(cx, usize::MAX))? {
            self.len = self.len.saturating_add(chunk.bytes.len());
            if self.len > self.size_limit {
                return Poll::Ready(Err(ReadToEndError::TooLong));
            }
            self.read.push(chunk.bytes);
        }
        Poll::Ready(Ok(self.read.concat()))
    }
}
