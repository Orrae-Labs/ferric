use bytes::Bytes;
use thiserror::Error;

use crate::{VarInt, cast::to_usize, connection::send_buffer::SendBuffer, frame};

#[derive(Debug)]
pub(super) struct Send {
    pub(super) max_data: u64,
    pub(super) state: SendState,
    pub(super) pending: SendBuffer,
    pub(super) priority: i32,
    /// Whether a frame containing a FIN bit must be transmitted, even if we don't have any new data
    pub(super) fin_pending: bool,
    /// Whether this stream is in the `connection_blocked` list of `Streams`
    pub(super) connection_blocked: bool,
    /// Whether a write failed because too much data is unsent
    pub(super) unsent_blocked: bool,
    /// Value of `max_data` for which a `STREAM_DATA_BLOCKED` frame was most recently queued
    ///
    /// A new frame is only queued once the peer has raised the limit.
    pub(super) data_blocked_limit: Option<u64>,
    /// The reason the peer wants us to stop, if `STOP_SENDING` was received
    pub(super) stop_reason: Option<VarInt>,
}

impl Send {
    pub(super) fn new(max_data: VarInt) -> Box<Self> {
        Box::new(Self {
            max_data: max_data.into(),
            state: SendState::Ready,
            pending: SendBuffer::new(),
            priority: 0,
            fin_pending: false,
            connection_blocked: false,
            unsent_blocked: false,
            data_blocked_limit: None,
            stop_reason: None,
        })
    }

    /// Whether the stream has been reset, and none of its data is delivered any more
    pub(super) const fn is_reset(&self) -> bool {
        matches!(self.state, SendState::ResetSent { .. })
    }

    pub(super) fn finish(&mut self) -> Result<(), FinishError> {
        if let Some(error_code) = self.stop_reason {
            Err(FinishError::Stopped(error_code))
        } else if self.state == SendState::Ready {
            self.state = SendState::DataSent {
                finish_acked: false,
            };
            self.fin_pending = true;
            Ok(())
        } else {
            Err(FinishError::ClosedStream)
        }
    }

    pub(super) fn write<S: BytesSource>(
        &mut self,
        source: &mut S,
        limit: u64,
    ) -> Result<Written, WriteError> {
        if !self.is_writable() {
            return Err(WriteError::ClosedStream);
        }
        if let Some(error_code) = self.stop_reason {
            return Err(WriteError::Stopped(error_code));
        }
        let budget = self.max_data - self.pending.offset();
        if budget == 0 {
            return Err(WriteError::Blocked);
        }
        let mut limit = to_usize(limit.min(budget));

        let mut result = Written::default();
        loop {
            let (chunk, chunks_consumed) = source.pop_chunk(limit);
            result.chunks += chunks_consumed;
            result.bytes += chunk.len();

            if chunk.is_empty() {
                break;
            }

            limit -= chunk.len();
            self.pending.write(chunk);
        }

        Ok(result)
    }

    /// Abandon all data of the stream
    ///
    /// Returns the error code for the `RESET_STREAM` frame, or `None` if the stream was reset
    /// before. The code of a reset can't change any more, also if that delivers some data.
    pub(super) fn reset(&mut self, error_code: VarInt) -> Option<VarInt> {
        let error_code = match self.state {
            SendState::Ready | SendState::DataSent { .. } => error_code,
            SendState::ResetAtSent { error_code, .. } => error_code,
            SendState::ResetSent { .. } => return None,
        };
        self.state = SendState::ResetSent {
            final_size: self.offset(),
        };
        self.pending = SendBuffer::new();
        self.fin_pending = false;
        Some(error_code)
    }

    /// How many bytes from the start of the stream are to be delivered, unless it was reset
    pub(super) const fn reliable_size(&self) -> Option<u64> {
        match self.state {
            SendState::Ready | SendState::DataSent { .. } => Some(self.pending.offset()),
            SendState::ResetAtSent { reliable_size, .. } => Some(reliable_size),
            SendState::ResetSent { .. } => None,
        }
    }

    /// Abandon the data of the stream beyond `reliable_size`
    ///
    /// The size must not exceed the previous one. Returns whether the peer has to hear of it.
    pub(super) fn reset_at(&mut self, error_code: VarInt, reliable_size: u64) -> bool {
        let (error_code, final_size) = match self.state {
            SendState::Ready | SendState::DataSent { .. } => (error_code, self.pending.offset()),
            SendState::ResetAtSent {
                error_code,
                final_size,
                reliable_size: previous,
                ..
            } if reliable_size < previous => (error_code, final_size),
            SendState::ResetAtSent { .. } | SendState::ResetSent { .. } => return false,
        };
        self.state = SendState::ResetAtSent {
            error_code,
            final_size,
            reliable_size,
            frame_acked: false,
        };
        self.pending.truncate(reliable_size);
        self.fin_pending = false;
        true
    }

    /// Process the acknowledgment of a `RESET_STREAM_AT` frame that had `size` as reliable size
    ///
    /// Returns whether the peer has all that it is to get. It does not have to know the current
    /// size if it only acknowledged a larger one.
    pub(super) const fn ack_reset_at(&mut self, size: u64) -> bool {
        if let SendState::ResetAtSent {
            reliable_size,
            frame_acked,
            ..
        } = &mut self.state
        {
            *frame_acked |= size == *reliable_size;
        }
        self.is_delivered()
    }

    /// Handle `STOP_SENDING`
    ///
    /// Returns true if the stream was stopped due to this frame, and false
    /// if it was stopped before
    pub(super) const fn try_stop(&mut self, error_code: VarInt) -> bool {
        if self.stop_reason.is_none() {
            self.stop_reason = Some(error_code);
            true
        } else {
            false
        }
    }

    /// Returns whether the stream has been finished and all data has been acknowledged by the peer
    pub(super) fn ack(&mut self, frame: frame::StreamMeta) -> bool {
        self.pending.ack(frame.offsets);
        if let SendState::DataSent { finish_acked } = &mut self.state {
            *finish_acked |= frame.fin;
        }
        self.is_delivered()
    }

    /// Whether the peer has acknowledged the end of the stream and all data that it is to get
    const fn is_delivered(&self) -> bool {
        match self.state {
            SendState::DataSent {
                finish_acked: is_end_acked,
            }
            | SendState::ResetAtSent {
                frame_acked: is_end_acked,
                ..
            } => is_end_acked && self.pending.is_fully_acked(),
            SendState::Ready | SendState::ResetSent { .. } => false,
        }
    }

    /// Handle increase to stream-level flow control limit
    ///
    /// Returns whether the stream was unblocked
    pub(super) fn increase_max_data(&mut self, offset: u64) -> bool {
        if offset <= self.max_data || self.state != SendState::Ready {
            return false;
        }
        let was_blocked = self.pending.offset() == self.max_data;
        self.max_data = offset;
        was_blocked
    }

    /// How many bytes the application has written, which is the final size once it is done
    pub(super) const fn offset(&self) -> u64 {
        match self.state {
            SendState::Ready | SendState::DataSent { .. } => self.pending.offset(),
            SendState::ResetAtSent { final_size, .. } | SendState::ResetSent { final_size } => {
                final_size
            }
        }
    }

    pub(super) fn is_pending(&self) -> bool {
        self.pending.has_unsent_data() || self.fin_pending
    }

    pub(super) const fn is_writable(&self) -> bool {
        matches!(self.state, SendState::Ready)
    }
}

/// A [`BytesSource`] implementation for `&'a mut [Bytes]`
///
/// The type allows to dequeue [`Bytes`] chunks from an array of chunks, up to
/// a configured limit.
pub(in crate::connection) struct BytesArray<'a> {
    /// The wrapped slice of `Bytes`
    chunks: &'a mut [Bytes],
    /// The amount of chunks consumed from this source
    consumed: usize,
}

impl<'a> BytesArray<'a> {
    pub(crate) const fn from_chunks(chunks: &'a mut [Bytes]) -> Self {
        Self {
            chunks,
            consumed: 0,
        }
    }
}

impl BytesSource for BytesArray<'_> {
    fn pop_chunk(&mut self, limit: usize) -> (Bytes, usize) {
        // The loop exists to skip empty chunks while still marking them as
        // consumed
        let mut chunks_consumed = 0;

        while let Some(chunk) = self.chunks.get_mut(self.consumed) {
            if chunk.len() <= limit {
                let chunk = std::mem::take(chunk);
                self.consumed += 1;
                chunks_consumed += 1;
                if chunk.is_empty() {
                    continue;
                }
                return (chunk, chunks_consumed);
            } else if limit > 0 {
                let chunk = chunk.split_to(limit);
                return (chunk, chunks_consumed);
            }
            break;
        }

        (Bytes::new(), chunks_consumed)
    }
}

/// A [`BytesSource`] implementation for `&[u8]`
///
/// The type allows to dequeue a single [`Bytes`] chunk, which will be lazily
/// created from a reference. This allows to defer the allocation until it is
/// known how much data needs to be copied.
pub(in crate::connection) struct ByteSlice<'a> {
    /// The wrapped byte slice
    data: &'a [u8],
}

impl<'a> ByteSlice<'a> {
    pub(crate) const fn from_slice(data: &'a [u8]) -> Self {
        Self { data }
    }
}

impl BytesSource for ByteSlice<'_> {
    fn pop_chunk(&mut self, limit: usize) -> (Bytes, usize) {
        let limit = limit.min(self.data.len());
        if limit == 0 {
            return (Bytes::new(), 0);
        }

        let (chunk, rest) = self.data.split_at(limit);
        let chunk = Bytes::copy_from_slice(chunk);
        self.data = rest;

        let chunks_consumed = usize::from(self.data.is_empty());
        (chunk, chunks_consumed)
    }
}

/// A source of one or more buffers which can be converted into `Bytes` buffers on demand
///
/// The purpose of this data type is to defer conversion as long as possible,
/// so that no heap allocation is required in case no data is writable.
pub(super) trait BytesSource {
    /// Returns the next chunk from the source of owned chunks.
    ///
    /// This method will consume parts of the source.
    /// Calling it will yield `Bytes` elements up to the configured `limit`.
    ///
    /// The method returns a tuple:
    /// - The first item is the yielded `Bytes` element. The element will be
    ///   empty if the limit is zero or no more data is available.
    /// - The second item returns how many complete chunks inside the source had
    ///   were consumed. This can be less than 1, if a chunk inside the
    ///   source was truncated in order to adhere to the limit. It can also
    ///   be more than 1, if zero-length chunks were skipped.
    fn pop_chunk(&mut self, limit: usize) -> (Bytes, usize);
}

/// Indicates how many bytes and chunks were transferred in a write operation
#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
pub struct Written {
    /// The amount of bytes which were written
    pub bytes: usize,
    /// The amount of full chunks which were written
    ///
    /// If a chunk was only partially written, it will not be counted by this field.
    pub chunks: usize,
}

/// Errors triggered while writing to a send stream
#[derive(Debug, Error, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WriteError {
    /// The peer is not able to accept additional data, or the connection is congested.
    ///
    /// If the peer issues additional flow control credit, a [`StreamEvent::Writable`] event will
    /// be generated, indicating that retrying the write might succeed.
    ///
    /// [`StreamEvent::Writable`]: crate::StreamEvent::Writable
    #[error("unable to accept further writes")]
    Blocked,
    /// The peer is no longer accepting data on this stream, and it has been implicitly reset. The
    /// stream cannot be finished or further written to.
    ///
    /// Carries an application-defined error code.
    ///
    /// [`StreamEvent::Finished`]: crate::StreamEvent::Finished
    #[error("stopped by peer: code {0}")]
    Stopped(VarInt),
    /// The stream has not been opened or has already been finished or reset
    #[error("closed stream")]
    ClosedStream,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(super) enum SendState {
    /// Sending new data
    Ready,
    /// Stream was finished; now sending retransmits only
    DataSent { finish_acked: bool },
    /// Stream was reset, but the data below `reliable_size` is still delivered
    ///
    /// The peer has not stopped the stream then, and `reliable_size` is not 0.
    ResetAtSent {
        error_code: VarInt,
        final_size: u64,
        reliable_size: u64,
        /// Whether a frame with the current `reliable_size` was acknowledged
        frame_acked: bool,
    },
    /// Stream was reset; now sending `RESET_STREAM` only
    ResetSent { final_size: u64 },
}

/// Reasons why attempting to finish a stream might fail
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FinishError {
    /// The peer is no longer accepting data on this stream. No
    /// [`StreamEvent::Finished`] event will be emitted for this stream.
    ///
    /// Carries an application-defined error code.
    ///
    /// [`StreamEvent::Finished`]: crate::StreamEvent::Finished
    #[error("stopped by peer: code {0}")]
    Stopped(VarInt),
    /// The stream has not been opened or was already finished or reset
    #[error("closed stream")]
    ClosedStream,
}

/// Reasons why a stream can't be reset with a part of its data delivered
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ResetAtError {
    /// The stream has not been opened, was already reset, or all of its data has arrived
    #[error("closed stream")]
    ClosedStream,
    /// The peer does not support it. Nothing was changed, so a normal reset is possible.
    #[error("the peer does not support resets with a reliable size")]
    Unsupported,
    /// More was to be delivered than was written, or than an earlier call has left
    #[error("only {limit} bytes can still be delivered")]
    TooLarge {
        /// The largest size that is possible now
        limit: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_array() {
        let full = b"Hello World 123456789 ABCDEFGHJIJKLMNOPQRSTUVWXYZ".to_owned();
        for limit in 0..full.len() {
            let mut chunks = [
                Bytes::from_static(b""),
                Bytes::from_static(b"Hello "),
                Bytes::from_static(b"Wo"),
                Bytes::from_static(b""),
                Bytes::from_static(b"r"),
                Bytes::from_static(b"ld"),
                Bytes::from_static(b""),
                Bytes::from_static(b" 12345678"),
                Bytes::from_static(b"9 ABCDE"),
                Bytes::from_static(b"F"),
                Bytes::from_static(b"GHJIJKLMNOPQRSTUVWXYZ"),
            ];
            let num_chunks = chunks.len();
            let last_chunk_len = chunks[chunks.len() - 1].len();

            let mut array = BytesArray::from_chunks(&mut chunks);

            let mut buf = Vec::new();
            let mut chunks_popped = 0;
            let mut chunks_consumed = 0;
            let mut remaining = limit;
            loop {
                let (chunk, consumed) = array.pop_chunk(remaining);
                chunks_consumed += consumed;

                if chunk.is_empty() {
                    break;
                }
                buf.extend_from_slice(&chunk);
                remaining -= chunk.len();
                chunks_popped += 1;
            }

            assert_eq!(&buf[..], &full[..limit]);

            if limit == full.len() {
                // Full consumption of the last chunk
                assert_eq!(chunks_consumed, num_chunks);
                // Since there are empty chunks, we consume more than there are popped
                assert_eq!(chunks_consumed, chunks_popped + 3);
            } else if limit > full.len() - last_chunk_len {
                // Partial consumption of the last chunk
                assert_eq!(chunks_consumed, num_chunks - 1);
                assert_eq!(chunks_consumed, chunks_popped + 2);
            }
        }
    }

    #[test]
    fn byte_slice() {
        let full = b"Hello World 123456789 ABCDEFGHJIJKLMNOPQRSTUVWXYZ".to_owned();
        for limit in 0..full.len() {
            let mut array = ByteSlice::from_slice(&full[..]);

            let mut buf = Vec::new();
            let mut chunks_popped = 0;
            let mut chunks_consumed = 0;
            let mut remaining = limit;
            loop {
                let (chunk, consumed) = array.pop_chunk(remaining);
                chunks_consumed += consumed;

                if chunk.is_empty() {
                    break;
                }
                buf.extend_from_slice(&chunk);
                remaining -= chunk.len();
                chunks_popped += 1;
            }

            assert_eq!(&buf[..], &full[..limit]);
            if limit != 0 {
                assert_eq!(chunks_popped, 1);
            } else {
                assert_eq!(chunks_popped, 0);
            }

            if limit == full.len() {
                assert_eq!(chunks_consumed, 1);
            } else {
                assert_eq!(chunks_consumed, 0);
            }
        }
    }
}
