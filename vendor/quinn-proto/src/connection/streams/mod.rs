use std::{collections::hash_map, io};

use bytes::Bytes;
use thiserror::Error;
use tracing::trace;

use super::spaces::Retransmits;
use crate::{Dir, StreamId, VarInt, frame};

mod pending;
mod recv;
mod send;
mod state;

use recv::{Ingested, Recv, ResetEffect};
use send::{BytesSource, Send, SendState};
use state::{StreamsBlocked, get_or_insert_recv, get_or_insert_send};

pub use recv::{Chunks, ReadError};
pub(super) use send::{ByteSlice, BytesArray};
pub use send::{FinishError, ResetAtError, WriteError, Written};
pub(super) use state::StreamsState;

/// Access to streams
pub struct Streams<'a> {
    pub(super) state: &'a mut StreamsState,
    pub(super) conn_state: &'a super::State,
}

impl Streams<'_> {
    /// Open a single stream if possible
    ///
    /// Returns `None` if the streams in the given direction are currently exhausted.
    pub fn open(&mut self, dir: Dir) -> Option<StreamId> {
        if self.conn_state.is_closed() {
            return None;
        }

        if self.state.next[dir] >= self.state.max[dir] {
            self.state.streams_blocked[dir] = StreamsBlocked::Unreported;
            return None;
        }

        self.state.next[dir] += 1;
        let id = StreamId::new(self.state.side, dir, self.state.next[dir] - 1);
        self.state.insert(id);
        self.state.send_streams += 1;
        Some(id)
    }

    /// Accept a remotely initiated stream of a certain directionality, if possible
    ///
    /// Returns `None` if there are no new incoming streams for this connection.
    /// Has no impact on the data flow-control or stream concurrency limits.
    pub fn accept(&mut self, dir: Dir) -> Option<StreamId> {
        if self.state.next_remote[dir] == self.state.next_reported_remote[dir] {
            return None;
        }

        let index = self.state.next_reported_remote[dir];
        self.state.next_reported_remote[dir] = index + 1;
        if dir == Dir::Bi {
            self.state.send_streams += 1;
        }

        Some(StreamId::new(!self.state.side, dir, index))
    }

    /// The number of streams that may have unacknowledged data.
    #[must_use]
    pub const fn send_streams(&self) -> usize {
        self.state.send_streams
    }

    /// The number of remotely initiated open streams of a certain directionality.
    ///
    /// Includes remotely initiated streams, which have not been accepted via [`accept`](Self::accept).
    /// These streams count against the respective concurrency limit reported by
    /// [`Connection::max_concurrent_streams`](super::Connection::max_concurrent_streams).
    #[must_use]
    pub fn remote_open_streams(&self, dir: Dir) -> u64 {
        // total opened - total closed = total opened - ( total permitted - total permitted unclosed )
        self.state.next_remote[dir]
            - (self.state.max_remote[dir] - self.state.allocated_remote_count[dir])
    }
}

/// Access to streams
pub struct RecvStream<'a> {
    pub(super) id: StreamId,
    pub(super) state: &'a mut StreamsState,
    pub(super) pending: &'a mut Retransmits,
}

impl RecvStream<'_> {
    /// Read from the given recv stream
    ///
    /// # Errors
    ///
    /// If the stream is closed.
    pub fn read(&mut self) -> Result<Chunks<'_>, ClosedStream> {
        Chunks::new(self.id, self.state, self.pending)
    }

    /// Stop accepting data on the given receive stream
    ///
    /// Discards unread data and notifies the peer to stop transmitting. Once stopped, further
    /// attempts to operate on a stream will yield `ClosedStream` errors.
    ///
    /// # Errors
    ///
    /// If the stream is closed.
    pub fn stop(&mut self, error_code: VarInt) -> Result<(), ClosedStream> {
        let mut entry = match self.state.recv.entry(self.id) {
            hash_map::Entry::Occupied(s) => s,
            hash_map::Entry::Vacant(_) => return Err(ClosedStream { _private: () }),
        };
        let stream = get_or_insert_recv(self.state.stream_receive_window)(entry.get_mut());

        let (read_credits, stop_sending) = stream.stop()?;
        if stop_sending.should_transmit() {
            self.pending.stop_sending.push(frame::StopSending {
                id: self.id,
                error_code,
            });
        }

        // We need to keep stopped streams around until they're finished or reset so we can update
        // connection-level flow control to account for discarded data. Otherwise, we can discard
        // state immediately.
        if !stream.final_offset_unknown()
            && let Some(recv) = entry.remove()
        {
            self.state.stream_recv_freed(self.id, recv);
        }

        if self.state.add_read_credits(read_credits).should_transmit() {
            self.pending.max_data = true;
        }

        Ok(())
    }

    /// Check whether this stream has been reset by the peer, returning the reset error code if so
    ///
    /// A peer can reset a stream and still deliver the start of its data. This then returns
    /// `Ok(None)` until all of that is read, so a caller that does not read may never see the reset.
    ///
    /// After returning `Ok(Some(_))` once, stream state will be discarded and all future calls will
    /// return `Err(ClosedStream)`.
    ///
    /// # Errors
    ///
    /// If the stream is closed.
    pub fn received_reset(&mut self) -> Result<Option<VarInt>, ClosedStream> {
        let hash_map::Entry::Occupied(entry) = self.state.recv.entry(self.id) else {
            return Err(ClosedStream { _private: () });
        };
        let Some(stream) = entry.get().as_ref().and_then(|s| s.as_open_recv()) else {
            return Ok(None);
        };
        if stream.stopped {
            return Err(ClosedStream { _private: () });
        }
        let Some(code) = stream.reset_code() else {
            return Ok(None);
        };

        // Clean up state after application observes the reset, since there's no reason for the
        // application to attempt to read or stop the stream once it knows it's reset
        if let Some(recv) = entry.remove() {
            self.state.stream_recv_freed(self.id, recv);
        }
        self.state.queue_max_stream_id(self.pending);

        Ok(Some(code))
    }
}

/// Access to streams
pub struct SendStream<'a> {
    pub(super) id: StreamId,
    pub(super) state: &'a mut StreamsState,
    pub(super) pending: &'a mut Retransmits,
    pub(super) conn_state: &'a super::State,
}

impl SendStream<'_> {
    /// Send data on the given stream
    ///
    /// Returns the number of bytes successfully written.
    ///
    /// # Errors
    ///
    /// If nothing can be written now, or if the stream is closed or stopped by the peer.
    pub fn write(&mut self, data: &[u8]) -> Result<usize, WriteError> {
        Ok(self.write_source(&mut ByteSlice::from_slice(data))?.bytes)
    }

    /// Send data on the given stream
    ///
    /// Returns the number of bytes and chunks successfully written.
    /// Note that this method might also write a partial chunk. In this case
    /// [`Written::chunks`] will not count this chunk as fully written. However
    /// the chunk will be advanced and contain only non-written data after the call.
    ///
    /// # Errors
    ///
    /// If nothing can be written now, or if the stream is closed or stopped by the peer.
    pub fn write_chunks(&mut self, data: &mut [Bytes]) -> Result<Written, WriteError> {
        self.write_source(&mut BytesArray::from_chunks(data))
    }

    fn write_source<B: BytesSource>(&mut self, source: &mut B) -> Result<Written, WriteError> {
        if self.conn_state.is_closed() {
            trace!(%self.id, "write blocked; connection draining");
            return Err(WriteError::Blocked);
        }

        let limit = self.state.write_limit();

        let max_send_data = self.state.max_send_data(self.id);

        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(WriteError::ClosedStream)?;

        if limit == 0 {
            trace!(
                stream = %self.id, max_data = self.state.max_data, data_sent = self.state.data_sent,
                "write blocked by connection-level flow control or send window"
            );
            if !stream.connection_blocked {
                stream.connection_blocked = true;
                self.state.connection_blocked.push(self.id);
            }
            // Only report blocking on the peer's limit, not on our own send window
            if self.state.data_sent == self.state.max_data
                && self.state.data_blocked_limit != Some(self.state.max_data)
            {
                self.state.data_blocked_limit = Some(self.state.max_data);
                self.pending.data_blocked = true;
            }
            return Err(WriteError::Blocked);
        }

        // A write tells of the state of the stream before its limits.
        let room = self
            .state
            .stream_unsent_window
            .saturating_sub(stream.pending.never_sent());
        if room == 0 && stream.is_writable() && stream.stop_reason.is_none() {
            stream.unsent_blocked = true;
            return Err(WriteError::Blocked);
        }

        let was_pending = stream.is_pending();
        let written = match stream.write(source, limit.min(room)) {
            Ok(written) => written,
            Err(WriteError::Blocked) => {
                if stream.data_blocked_limit != Some(stream.max_data) {
                    stream.data_blocked_limit = Some(stream.max_data);
                    self.pending.stream_data_blocked.insert(self.id);
                }
                return Err(WriteError::Blocked);
            }
            Err(e) => return Err(e),
        };
        self.state.data_sent += written.bytes as u64;
        self.state.buffered_data += written.bytes as u64;
        trace!(stream = %self.id, "wrote {} bytes", written.bytes);
        if !was_pending && written.bytes > 0 {
            self.state.pending.push_pending(self.id, stream.priority);
        }
        Ok(written)
    }

    /// Check if this stream was stopped, get the reason if it was
    ///
    /// # Errors
    ///
    /// If the stream is closed.
    pub fn stopped(&self) -> Result<Option<VarInt>, ClosedStream> {
        match self.state.send.get(&self.id).as_ref() {
            Some(Some(s)) => Ok(s.stop_reason),
            Some(None) => Ok(None),
            None => Err(ClosedStream { _private: () }),
        }
    }

    /// Finish a send stream, signalling that no more data will be sent.
    ///
    /// If this fails, no [`StreamEvent::Finished`] will be generated.
    ///
    /// [`StreamEvent::Finished`]: crate::StreamEvent::Finished
    ///
    /// # Errors
    ///
    /// If the stream is closed or stopped by the peer.
    pub fn finish(&mut self) -> Result<(), FinishError> {
        let max_send_data = self.state.max_send_data(self.id);
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(FinishError::ClosedStream)?;

        let was_pending = stream.is_pending();
        stream.finish()?;
        if !was_pending {
            self.state.pending.push_pending(self.id, stream.priority);
        }

        Ok(())
    }

    /// Abandon transmitting data on a stream
    ///
    /// # Errors
    ///
    /// If the stream was reset before, or if its data has arrived already.
    pub fn reset(&mut self, error_code: VarInt) -> Result<(), ClosedStream> {
        let max_send_data = self.state.max_send_data(self.id);
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(ClosedStream { _private: () })?;

        // Restore the portion of the send window consumed by the data that we aren't about to
        // send. We leave flow control alone because the peer's responsible for issuing additional
        // credit based on the final offset communicated in the RESET_STREAM frame we send.
        self.state.buffered_data -= stream.pending.buffered();
        // Don't reopen an already-closed stream we haven't forgotten yet
        let error_code = stream
            .reset(error_code)
            .ok_or(ClosedStream { _private: () })?;
        self.pending.reset_stream.push((self.id, error_code));
        Ok(())
    }

    /// Abandon transmitting data on a stream, except for its first `reliable_size` bytes
    ///
    /// The peer still gets these, also if they have to be sent again, and then the error code
    /// (draft-ietf-quic-reliable-stream-reset). Nothing can be written any more. Another call can
    /// lower the size, but the error code stays that of the first one. [`reset`](Self::reset)
    /// abandons the rest too, and so does the peer when it stops the stream.
    ///
    /// Once the peer has everything, a [`StreamEvent::Finished`] is generated. With a size of 0,
    /// or if the peer has stopped the stream, this is the same as [`reset`](Self::reset).
    ///
    /// # Errors
    ///
    /// If the stream was reset before, if its data has arrived already, if less than
    /// `reliable_size` was written or left by an earlier call, or if the peer does not support it
    /// ([`Connection::peer_supports_reset_at`](crate::Connection::peer_supports_reset_at)). An
    /// error changes nothing.
    pub fn reset_at(&mut self, error_code: VarInt, reliable_size: u64) -> Result<(), ResetAtError> {
        let max_send_data = self.state.max_send_data(self.id);
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(ResetAtError::ClosedStream)?;
        let limit = stream.reliable_size().ok_or(ResetAtError::ClosedStream)?;
        if reliable_size > limit {
            return Err(ResetAtError::TooLarge { limit });
        }
        if reliable_size == 0 || stream.stop_reason.is_some() {
            return self
                .reset(error_code)
                .map_err(|ClosedStream { .. }| ResetAtError::ClosedStream);
        }
        if !self.state.peer_supports_reset_at {
            return Err(ResetAtError::Unsupported);
        }

        let buffered = stream.pending.buffered();
        if stream.reset_at(error_code, reliable_size) {
            self.pending.reset_stream_at.insert(self.id, reliable_size);
        }
        // As for `reset`, the peer returns the flow control credit of what is not sent
        self.state.buffered_data -= buffered - stream.pending.buffered();
        Ok(())
    }

    /// Set the priority of a stream
    ///
    /// Also applies to data that waits to be sent. One in eight frames goes to the stream that has
    /// waited the longest, whatever the priorities are.
    ///
    /// # Errors
    ///
    /// If the stream is closed.
    pub fn set_priority(&mut self, priority: i32) -> Result<(), ClosedStream> {
        let max_send_data = self.state.max_send_data(self.id);
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(ClosedStream { _private: () })?;

        stream.priority = priority;
        self.state.pending.set_priority(self.id, priority);
        Ok(())
    }

    /// Get the priority of a stream
    ///
    /// # Errors
    ///
    /// If the stream is closed.
    pub fn priority(&self) -> Result<i32, ClosedStream> {
        let stream = self
            .state
            .send
            .get(&self.id)
            .ok_or(ClosedStream { _private: () })?;

        Ok(stream.as_ref().map_or_default(|s| s.priority))
    }
}

/// Application events about streams
#[derive(Debug, PartialEq, Eq)]
pub enum StreamEvent {
    /// One or more new streams has been opened and might be readable
    Opened {
        /// Directionality for which streams have been opened
        dir: Dir,
    },
    /// A currently open stream likely has data or errors waiting to be read
    Readable {
        /// Which stream is now readable
        id: StreamId,
    },
    /// A formerly write-blocked stream might be ready for a write or have been stopped
    ///
    /// Only generated for streams that are currently open.
    Writable {
        /// Which stream is now writable
        id: StreamId,
    },
    /// A stream that was finished, or reset with a reliable size, has been fully acknowledged
    Finished {
        /// Which stream has been finished
        id: StreamId,
    },
    /// The peer asked us to stop sending on an outgoing stream
    Stopped {
        /// Which stream has been stopped
        id: StreamId,
        /// Error code supplied by the peer
        error_code: VarInt,
    },
    /// At least one new stream of a certain directionality may be opened
    Available {
        /// Directionality for which streams are newly available
        dir: Dir,
    },
}

/// Indicates whether a frame needs to be transmitted
///
/// This type wraps around bool and uses the `#[must_use]` attribute in order
/// to prevent accidental loss of the frame transmission requirement.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
#[must_use = "A frame might need to be enqueued"]
pub struct ShouldTransmit(bool);

impl ShouldTransmit {
    /// Returns whether a frame should be transmitted
    #[must_use]
    pub const fn should_transmit(self) -> bool {
        self.0
    }
}

/// Error indicating that a stream has not been opened or has already been finished or reset
#[derive(Debug, Default, Error, Clone, PartialEq, Eq)]
#[error("closed stream")]
pub struct ClosedStream {
    _private: (),
}

impl From<ClosedStream> for io::Error {
    fn from(error: ClosedStream) -> Self {
        Self::new(io::ErrorKind::NotConnected, error)
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum StreamHalf {
    Send,
    Recv,
}

/// The peer hears of a larger window once it grew by this fraction of the configured one
///
/// Fewer frames say so than if it heard of every read. A fixed amount could be more than a small
/// window, and the stream would get stuck.
const WINDOW_UPDATE_FRACTION: u64 = 8;
