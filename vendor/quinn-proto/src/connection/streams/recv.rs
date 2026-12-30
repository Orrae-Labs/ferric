use std::collections::hash_map::Entry;
use std::mem;

use thiserror::Error;
use tracing::debug;

use super::state::get_or_insert_recv;
use super::{
    ClosedStream, Retransmits, ShouldTransmit, StreamId, StreamsState, WINDOW_UPDATE_FRACTION,
};
use crate::connection::assembler::{Assembler, Chunk};
use crate::connection::streams::state::StreamRecv;
use crate::{TransportError, VarInt, cast::to_usize, frame};

/// What a STREAM frame changed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Ingested {
    /// How far the frame moved the highest offset of the stream, which counts for flow control
    pub(super) new_bytes: u64,
    /// Whether nothing more can come on this stream, which the application has stopped
    pub(super) is_closed: bool,
}

/// What a frame that resets the stream changed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ResetEffect {
    /// How far the frame moved the highest offset of the stream, which counts for flow control
    pub(super) new_bytes: u64,
    /// Flow control credit of the connection for bytes that nobody will read
    pub(super) read_credits: u64,
    /// Whether the application gets less than it could expect before
    pub(super) is_new: bool,
}

#[derive(Debug, Default)]
pub(super) struct Recv {
    // NB: when adding or removing fields, remember to update `reinit`.
    state: RecvState,
    pub(super) assembler: Assembler,
    sent_max_stream_data: u64,
    pub(super) end: u64,
    pub(super) stopped: bool,
}

impl Recv {
    #[expect(
        clippy::unnecessary_box_returns,
        reason = "the map of streams holds many without data, which need only the size of a pointer"
    )]
    pub(super) fn new(initial_max_data: u64) -> Box<Self> {
        Box::new(Self {
            state: RecvState::default(),
            assembler: Assembler::new(),
            sent_max_stream_data: initial_max_data,
            end: 0,
            stopped: false,
        })
    }

    /// Reset to the initial state
    pub(super) fn reinit(&mut self, initial_max_data: u64) {
        self.state = RecvState::default();
        self.assembler.reinit();
        self.sent_max_stream_data = initial_max_data;
        self.end = 0;
        self.stopped = false;
    }

    /// Process a STREAM frame
    ///
    /// Returns what it means for the connection
    pub(super) fn ingest(
        &mut self,
        mut frame: frame::Stream,
        payload_len: usize,
        received: u64,
        max_data: u64,
    ) -> Result<Ingested, TransportError> {
        let end = frame.offset + frame.data.len() as u64;
        if end > VarInt::MAX.into_inner() {
            return Err(TransportError::FLOW_CONTROL_ERROR(
                "maximum stream offset too large",
            ));
        }

        if let Some(final_offset) = self.final_offset()
            && (end > final_offset || (frame.fin && end != final_offset))
        {
            debug!(end, final_offset, "final size error");
            return Err(TransportError::FINAL_SIZE_ERROR(""));
        }

        if frame.fin && end < self.end {
            debug!(end, received = self.end, "final size error");
            return Err(TransportError::FINAL_SIZE_ERROR(
                "lower than high water mark",
            ));
        }

        let new_bytes = self.credit_consumed_by(end, received, max_data)?;

        // Stopped streams don't need to wait for the actual data, they just need to know
        // how much there was.
        if frame.fin
            && !self.stopped
            && let RecvState::Recv { ref mut size } = self.state
        {
            *size = Some(end);
        }

        self.end = self.end.max(end);
        // Nobody reads the data of a stream that was stopped, or beyond the reliable size of one
        // that was reset
        let limit = match self.state {
            RecvState::Recv { .. } => u64::MAX,
            RecvState::ResetRecvd { limit, .. } => limit,
        };
        if !self.stopped && frame.offset <= limit {
            frame.data.truncate(to_usize(limit - frame.offset));
            self.assembler
                .insert(frame.offset, frame.data, payload_len)
                .map_err(|_| TransportError::INTERNAL_ERROR("too many gaps in stream buffer"))?;
        }

        Ok(Ingested {
            new_bytes,
            is_closed: frame.fin && self.stopped,
        })
    }

    pub(super) fn stop(&mut self) -> Result<(u64, ShouldTransmit), ClosedStream> {
        if self.stopped {
            return Err(ClosedStream { _private: () });
        }

        self.stopped = true;
        self.assembler.clear();
        // Issue flow control credit for unread data, unless a reset already did
        let bytes_read = self.assembler.bytes_read();
        let (read_credits, is_incomplete) = match self.state {
            RecvState::Recv { .. } => (self.end - bytes_read, true),
            RecvState::ResetRecvd { limit, .. } => (limit - bytes_read, bytes_read < limit),
        };
        // This may send a spurious STOP_SENDING if we've already received all data, but it's a bit
        // fiddly to distinguish that from the case where we've received a FIN but are missing some
        // data that the peer might still be trying to retransmit, in which case a STOP_SENDING is
        // still useful.
        Ok((read_credits, ShouldTransmit(is_incomplete)))
    }

    /// Returns the window that should be advertised in a `MAX_STREAM_DATA` frame
    ///
    /// The method returns a tuple which consists of the window that should be
    /// announced, as well as a boolean parameter which indicates if a new
    /// transmission of the value is recommended. If the boolean value is
    /// `false` the new window should only be transmitted if a previous transmission
    /// had failed.
    pub(super) const fn max_stream_data(
        &self,
        stream_receive_window: u64,
    ) -> (u64, ShouldTransmit) {
        let max_stream_data = self.assembler.bytes_read() + stream_receive_window;

        let diff = max_stream_data - self.sent_max_stream_data;
        let transmit =
            self.can_send_flow_control() && diff >= stream_receive_window / WINDOW_UPDATE_FRACTION;
        (max_stream_data, ShouldTransmit(transmit))
    }

    /// Records that a `MAX_STREAM_DATA` announcing a certain window was sent
    ///
    /// This will suppress enqueuing further `MAX_STREAM_DATA` frames unless
    /// either the previous transmission was not acknowledged or the window
    /// further increased.
    pub(super) const fn record_sent_max_stream_data(&mut self, sent_value: u64) {
        if sent_value > self.sent_max_stream_data {
            self.sent_max_stream_data = sent_value;
        }
    }

    /// Whether the total amount of data that the peer will send on this stream is unknown
    ///
    /// True until we've received either a reset or the final frame.
    ///
    /// Implies that the sender might benefit from stream-level flow control updates, and we might
    /// need to issue connection-level flow control updates due to flow control budget use by this
    /// stream in the future, even if it's been stopped.
    pub(super) const fn final_offset_unknown(&self) -> bool {
        matches!(self.state, RecvState::Recv { size: None })
    }

    /// Whether stream-level flow control updates should be sent for this stream
    pub(super) const fn can_send_flow_control(&self) -> bool {
        // Stream-level flow control is redundant if the sender has already sent the whole stream,
        // and moot if we no longer want data on this stream.
        self.final_offset_unknown() && !self.stopped
    }

    const fn final_offset(&self) -> Option<u64> {
        match self.state {
            RecvState::Recv { size } => size,
            RecvState::ResetRecvd { size, .. } => Some(size),
        }
    }

    /// Process a `RESET_STREAM_AT` frame, or a `RESET_STREAM` frame, whose reliable size is 0
    ///
    /// The application still gets the data below the reliable size. The peer can lower that size
    /// later, and an increase is ignored (draft-ietf-quic-reliable-stream-reset section 5.2).
    pub(super) fn reset(
        &mut self,
        frame: &frame::ResetStreamAt,
        received: u64,
        max_data: u64,
    ) -> Result<ResetEffect, TransportError> {
        let size = frame.final_offset.into_inner();
        if let Some(final_offset) = self.final_offset() {
            if final_offset != size {
                return Err(TransportError::FINAL_SIZE_ERROR("inconsistent value"));
            }
        } else if self.end > size {
            return Err(TransportError::FINAL_SIZE_ERROR(
                "lower than high water mark",
            ));
        }
        let (previous_limit, new_bytes) = match self.state {
            RecvState::Recv { .. } => (None, self.credit_consumed_by(size, received, max_data)?),
            RecvState::ResetRecvd {
                error_code, limit, ..
            } => {
                if error_code != frame.error_code {
                    return Err(TransportError::STREAM_STATE_ERROR(
                        "reset again with another error code",
                    ));
                }
                (Some(limit), 0)
            }
        };

        // Everything below the previous limit still needed credit
        let needed = previous_limit.unwrap_or(size);
        let bytes_read = self.assembler.bytes_read();
        let limit = needed.min(frame.reliable_size.into_inner().max(bytes_read));
        // A stopped stream has returned the credit for what it received
        let read_credits = if self.stopped {
            new_bytes
        } else {
            needed - limit
        };
        self.end = size;
        self.state = RecvState::ResetRecvd {
            size,
            error_code: frame.error_code,
            limit,
        };
        self.assembler.truncate(limit);
        Ok(ResetEffect {
            new_bytes,
            read_credits,
            is_new: previous_limit != Some(limit),
        })
    }

    /// The error code of a reset, once the application has read all data that comes before it
    pub(super) fn reset_code(&self) -> Option<VarInt> {
        match self.state {
            RecvState::ResetRecvd {
                error_code, limit, ..
            } => (self.assembler.bytes_read() == limit).then_some(error_code),
            RecvState::Recv { .. } => None,
        }
    }

    /// Compute the amount of flow control credit consumed, or return an error if more was consumed
    /// than issued
    fn credit_consumed_by(
        &self,
        offset: u64,
        received: u64,
        max_data: u64,
    ) -> Result<u64, TransportError> {
        let prev_end = self.end;
        let new_bytes = offset.saturating_sub(prev_end);
        if offset > self.sent_max_stream_data || received + new_bytes > max_data {
            debug!(
                received,
                new_bytes,
                max_data,
                offset,
                stream_max_data = self.sent_max_stream_data,
                "flow control error"
            );
            return Err(TransportError::FLOW_CONTROL_ERROR(""));
        }

        Ok(new_bytes)
    }
}

/// Chunks returned from [`RecvStream::read()`][crate::RecvStream::read].
///
/// ### Note: Finalization Needed
/// Bytes read from the stream do not raise the flow control limits until
/// either [`Self::finalize()`] is called, or this type is dropped.
///
/// It is recommended that you call [`Self::finalize()`] because it returns a flag
/// telling you whether reading from the stream has resulted in the need to transmit a packet.
///
/// If this type is leaked, the stream will remain blocked on the remote peer until
/// another read from the stream is done.
pub struct Chunks<'a> {
    id: StreamId,
    streams: &'a mut StreamsState,
    pending: &'a mut Retransmits,
    state: ChunksState,
    read: u64,
}

impl<'a> Chunks<'a> {
    pub(super) fn new(
        id: StreamId,
        streams: &'a mut StreamsState,
        pending: &'a mut Retransmits,
    ) -> Result<Self, ClosedStream> {
        let mut entry = match streams.recv.entry(id) {
            Entry::Occupied(entry) => entry,
            Entry::Vacant(_) => return Err(ClosedStream { _private: () }),
        };

        let window = streams.stream_receive_window;
        let recv = if get_or_insert_recv(window)(entry.get_mut()).stopped {
            return Err(ClosedStream { _private: () });
        } else {
            entry
                .remove()
                .map_or_else(|| Recv::new(window), StreamRecv::into_inner)
        };

        Ok(Self {
            id,
            streams,
            pending,
            state: ChunksState::Readable(recv),
            read: 0,
        })
    }

    /// Takes at most `max_length` bytes from the start of what has not been read yet
    ///
    /// Gives `None` at the end of the stream. Call [`Self::finalize`] after the last chunk.
    ///
    /// # Errors
    ///
    /// If no data is there yet, or if the peer has reset the stream. Data that the peer still
    /// delivers in spite of its reset comes first.
    pub fn next(&mut self, max_length: usize) -> Result<Option<Chunk>, ReadError> {
        let rs = match self.state {
            ChunksState::Readable(ref mut rs) => rs,
            ChunksState::Reset(error_code) => {
                return Err(ReadError::Reset(error_code));
            }
            ChunksState::Finished | ChunksState::Finalized => {
                return Ok(None);
            }
        };

        if let Some(chunk) = rs.assembler.read(max_length) {
            self.read += chunk.bytes.len() as u64;
            return Ok(Some(chunk));
        }

        let (state, result) = match rs.state {
            RecvState::ResetRecvd {
                error_code, limit, ..
            } if rs.assembler.bytes_read() == limit => (
                ChunksState::Reset(error_code),
                Err(ReadError::Reset(error_code)),
            ),
            RecvState::Recv { size: Some(size) } if rs.assembler.bytes_read() == size => {
                (ChunksState::Finished, Ok(None))
            }
            RecvState::Recv { .. } | RecvState::ResetRecvd { .. } => {
                // We don't need a distinct `ChunksState` variant for a blocked stream because
                // retrying a read harmlessly re-traces our steps back to returning
                // `Err(Blocked)` again. The buffers can't refill and the stream's own state
                // can't change so long as this `Chunks` exists.
                return Err(ReadError::Blocked);
            }
        };
        if let ChunksState::Readable(recv) = mem::replace(&mut self.state, state) {
            self.streams
                .stream_recv_freed(self.id, StreamRecv::Open(recv));
        }
        result
    }

    /// Mark the read data as consumed from the stream.
    ///
    /// This raises the flow control limits by the number of read bytes,
    /// allowing the remote peer to send more data if it was previously blocked.
    ///
    /// If [`ShouldTransmit::should_transmit()`] returns `true`,
    /// a packet needs to be sent to the peer informing them that the stream is unblocked.
    /// This means that you should call [`Connection::poll_transmit()`][crate::Connection::poll_transmit]
    /// and send the returned packet as soon as is reasonable, to unblock the remote peer.
    pub fn finalize(mut self) -> ShouldTransmit {
        ShouldTransmit(self.finalize_inner())
    }

    /// Returns whether a packet needs to be sent
    fn finalize_inner(&mut self) -> bool {
        let state = mem::replace(&mut self.state, ChunksState::Finalized);
        if matches!(state, ChunksState::Finalized) {
            // Noop on repeated calls
            return false;
        }

        // We issue additional stream ID credit after the application is notified that a previously
        // open stream has finished or been reset and we've therefore disposed of its state, as
        // recorded by `stream_freed` calls in `next`.
        let mut should_transmit = self.streams.queue_max_stream_id(self.pending);

        // If the stream hasn't finished, we may need to issue stream-level flow control credit
        if let ChunksState::Readable(rs) = state {
            let (_, max_stream_data) = rs.max_stream_data(self.streams.stream_receive_window);
            should_transmit |= max_stream_data.0;
            if max_stream_data.0 {
                self.pending.max_stream_data.insert(self.id);
            }
            // Return the stream to storage for future use
            self.streams
                .recv
                .insert(self.id, Some(StreamRecv::Open(rs)));
        }

        // Issue connection-level flow control credit for any data we read regardless of state
        let max_data = self.streams.add_read_credits(self.read);
        self.pending.max_data |= max_data.0;
        should_transmit |= max_data.0;
        should_transmit
    }
}

impl Drop for Chunks<'_> {
    fn drop(&mut self) {
        self.finalize_inner();
    }
}

enum ChunksState {
    Readable(Box<Recv>),
    Reset(VarInt),
    Finished,
    Finalized,
}

/// Errors triggered when reading from a recv stream
#[derive(Debug, Error, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ReadError {
    /// No more data is currently available on this stream.
    ///
    /// If more data on this stream is received from the peer, a [`StreamEvent::Readable`](crate::StreamEvent::Readable) will be
    /// generated for this stream, indicating that retrying the read might succeed.
    #[error("blocked")]
    Blocked,
    /// The peer abandoned transmitting data on this stream.
    ///
    /// Carries an application-defined error code.
    #[error("reset by peer: code {0}")]
    Reset(VarInt),
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum RecvState {
    Recv {
        size: Option<u64>,
    },
    /// The peer has reset the stream
    ResetRecvd {
        size: u64,
        error_code: VarInt,
        /// The application gets the data below this, then the error
        ///
        /// Never less than what it has read, nor more than `size`. The credit for the bytes from
        /// here to `size` has been returned.
        limit: u64,
    },
}

impl Default for RecvState {
    fn default() -> Self {
        Self::Recv { size: None }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use crate::{Dir, Side, cast::to_usize};

    use super::*;

    #[test]
    fn reordered_frames_while_stopped() {
        const INITIAL_BYTES: u64 = 3;
        const INITIAL_OFFSET: u64 = 3;
        const RECV_WINDOW: u64 = 8;
        let mut s = Recv::new(RECV_WINDOW);
        let mut data_recvd = 0;
        // Receive bytes 3..6
        let Ingested {
            new_bytes,
            is_closed,
        } = s
            .ingest(
                frame::Stream {
                    id: StreamId::new(Side::Client, Dir::Uni, 0),
                    offset: INITIAL_OFFSET,
                    fin: false,
                    data: Bytes::from(vec![0; to_usize(INITIAL_BYTES)]),
                },
                123,
                data_recvd,
                data_recvd + 1024,
            )
            .unwrap();
        data_recvd += new_bytes;
        assert_eq!(new_bytes, INITIAL_OFFSET + INITIAL_BYTES);
        assert!(!is_closed);

        let (credits, transmit) = s.stop().unwrap();
        assert!(transmit.should_transmit());
        assert_eq!(
            credits,
            INITIAL_OFFSET + INITIAL_BYTES,
            "full connection flow control credit is issued by stop"
        );

        let (max_stream_data, transmit) = s.max_stream_data(RECV_WINDOW);
        assert!(!transmit.should_transmit());
        assert_eq!(
            max_stream_data, RECV_WINDOW,
            "stream flow control credit isn't issued by stop"
        );

        // Receive byte 7
        let Ingested {
            new_bytes,
            is_closed,
        } = s
            .ingest(
                frame::Stream {
                    id: StreamId::new(Side::Client, Dir::Uni, 0),
                    offset: RECV_WINDOW - 1,
                    fin: false,
                    data: Bytes::from_static(&[0; 1]),
                },
                123,
                data_recvd,
                data_recvd + 1024,
            )
            .unwrap();
        data_recvd += new_bytes;
        assert_eq!(new_bytes, RECV_WINDOW - (INITIAL_OFFSET + INITIAL_BYTES));
        assert!(!is_closed);

        let (max_stream_data, transmit) = s.max_stream_data(RECV_WINDOW);
        assert!(!transmit.should_transmit());
        assert_eq!(
            max_stream_data, RECV_WINDOW,
            "stream flow control credit isn't issued after stop"
        );

        // Receive bytes 0..3
        let Ingested {
            new_bytes,
            is_closed,
        } = s
            .ingest(
                frame::Stream {
                    id: StreamId::new(Side::Client, Dir::Uni, 0),
                    offset: 0,
                    fin: false,
                    data: Bytes::from(vec![0; to_usize(INITIAL_OFFSET)]),
                },
                123,
                data_recvd,
                data_recvd + 1024,
            )
            .unwrap();
        assert_eq!(
            new_bytes, 0,
            "reordered frames don't issue connection-level flow control for stopped streams"
        );
        assert!(!is_closed);

        let (max_stream_data, transmit) = s.max_stream_data(RECV_WINDOW);
        assert!(!transmit.should_transmit());
        assert_eq!(
            max_stream_data, RECV_WINDOW,
            "stream flow control credit isn't issued after stop"
        );
    }
}
