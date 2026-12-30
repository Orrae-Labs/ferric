//! What the frames of the peer do to the streams

use std::collections::hash_map;

use tracing::{debug, error, trace};

use super::{StreamsState, get_or_insert_recv, get_or_insert_send};
use crate::{
    Dir, MAX_STREAM_COUNT, StreamId, TransportError, VarInt,
    connection::streams::{
        Ingested, ResetEffect, SendState, ShouldTransmit, StreamEvent, StreamHalf,
    },
    frame,
};

impl StreamsState {
    /// Process incoming stream frame
    ///
    /// If successful, returns whether a `MAX_DATA` frame needs to be transmitted
    pub(crate) fn received(
        &mut self,
        frame: frame::Stream,
        payload_len: usize,
    ) -> Result<ShouldTransmit, TransportError> {
        let id = frame.id;
        self.validate_receive_id(id).inspect_err(|_e| {
            debug!("received illegal STREAM frame");
        })?;

        let Some(rs) = self
            .recv
            .get_mut(&id)
            .map(get_or_insert_recv(self.stream_receive_window))
        else {
            trace!("dropping frame for closed stream");
            return Ok(ShouldTransmit(false));
        };

        let Ingested {
            new_bytes,
            is_closed,
        } = rs.ingest(frame, payload_len, self.data_recvd, self.local_max_data)?;
        self.data_recvd = self.data_recvd.saturating_add(new_bytes);

        if !rs.stopped {
            self.on_stream_frame(true, id);
            return Ok(ShouldTransmit(false));
        }

        // Stopped streams become closed instantly on FIN, so check whether we need to clean up
        if is_closed && let Some(rs) = self.recv.remove(&id).flatten() {
            self.stream_recv_freed(id, rs);
        }

        // We don't buffer data on stopped streams, so issue flow control credit immediately
        Ok(self.add_read_credits(new_bytes))
    }

    /// Process incoming `RESET_STREAM` or `RESET_STREAM_AT` frame
    ///
    /// If successful, returns whether a `MAX_DATA` frame needs to be transmitted
    pub(crate) fn received_reset(
        &mut self,
        frame: impl Into<frame::ResetStreamAt>,
    ) -> Result<ShouldTransmit, TransportError> {
        let frame = frame.into();
        let id = frame.id;
        self.validate_receive_id(id).inspect_err(|_e| {
            debug!("received illegal reset of a stream");
        })?;

        let Some(rs) = self
            .recv
            .get_mut(&id)
            .map(get_or_insert_recv(self.stream_receive_window))
        else {
            trace!("received reset of closed stream");
            return Ok(ShouldTransmit(false));
        };

        let ResetEffect {
            new_bytes,
            read_credits,
            is_new,
        } = rs.reset(&frame, self.data_recvd, self.local_max_data)?;
        if !is_new {
            return Ok(ShouldTransmit(false));
        }
        self.data_recvd = self.data_recvd.saturating_add(new_bytes);
        let stopped = rs.stopped;
        // Stopped streams should be disposed immediately on reset
        if stopped && let Some(rs) = self.recv.remove(&id).flatten() {
            self.stream_recv_freed(id, rs);
        }
        self.on_stream_frame(!stopped, id);

        // Update connection-level flow control
        Ok(self.add_read_credits(read_credits))
    }

    /// Process incoming `STOP_SENDING` frame
    ///
    /// Returns the `RESET_STREAM` frame to send, if any. The application decides on it, except for
    /// a stream that it has reset already: then the data that was still to be delivered is of no
    /// use any more (draft-ietf-quic-reliable-stream-reset section 5.4).
    pub(crate) fn received_stop_sending(
        &mut self,
        id: StreamId,
        error_code: VarInt,
    ) -> Result<Option<(StreamId, VarInt)>, TransportError> {
        self.validate_send_id(id).inspect_err(|_| {
            debug!("received illegal STOP_SENDING frame");
        })?;
        let max_send_data = self.max_send_data(id);
        let Some(stream) = self
            .send
            .get_mut(&id)
            .map(get_or_insert_send(max_send_data))
        else {
            return Ok(None);
        };

        let mut reset = None;
        if stream.try_stop(error_code) {
            if let SendState::ResetAtSent { .. } = stream.state {
                self.buffered_data -= stream.pending.buffered();
                reset = stream.reset(error_code).map(|code| (id, code));
            }
            self.events
                .push_back(StreamEvent::Stopped { id, error_code });
            self.on_stream_frame(false, id);
        }
        Ok(reset)
    }

    /// Process incoming `STREAM_DATA_BLOCKED` frame
    pub(crate) fn received_stream_data_blocked(
        &self,
        id: StreamId,
        offset: u64,
    ) -> Result<(), TransportError> {
        self.validate_receive_id(id).inspect_err(|_| {
            debug!("received illegal STREAM_DATA_BLOCKED frame");
        })?;
        debug!(stream = %id, offset, "peer claims to be blocked at stream level");
        Ok(())
    }

    pub(crate) fn reset_acked(&mut self, id: StreamId) {
        match self.send.entry(id) {
            hash_map::Entry::Vacant(_) => {}
            hash_map::Entry::Occupied(e) => {
                if e.get().as_ref().is_some_and(|s| s.is_reset()) {
                    e.remove_entry();
                    self.stream_freed(id, StreamHalf::Send);
                }
            }
        }
    }

    /// Process the acknowledgment of a `RESET_STREAM_AT` frame that had `size` as reliable size
    pub(crate) fn reset_at_acked(&mut self, id: StreamId, size: u64) {
        if let Some(stream) = self.send.get_mut(&id).and_then(|s| s.as_mut())
            && stream.ack_reset_at(size)
        {
            self.on_delivered(id);
        }
    }

    /// Drops the state of a stream whose peer has everything
    fn on_delivered(&mut self, id: StreamId) {
        self.send.remove(&id);
        self.stream_freed(id, StreamHalf::Send);
        self.events.push_back(StreamEvent::Finished { id });
    }

    /// Notify the application that new streams were opened or a stream became readable.
    fn on_stream_frame(&mut self, notify_readable: bool, stream: StreamId) {
        if stream.initiator() == self.side {
            // Notifying about the opening of locally-initiated streams would be redundant.
            if notify_readable {
                self.events.push_back(StreamEvent::Readable { id: stream });
            }
            return;
        }
        let next = &mut self.next_remote[stream.dir()];
        if stream.index() >= *next {
            if stream.index() > self.max_remote[stream.dir()] {
                error!("tried to implicitly open more streams than permitted; this is a bug");
                return;
            }
            *next = stream.index() + 1;
            self.opened[stream.dir()] = true;
        } else if notify_readable {
            self.events.push_back(StreamEvent::Readable { id: stream });
        }
    }

    pub(crate) fn received_ack_of(&mut self, frame: frame::StreamMeta) {
        let Some(stream) = self.send.get_mut(&frame.id).and_then(|s| s.as_mut()) else {
            // The stream is closed. An open one has state, as its data was sent.
            return;
        };

        if stream.is_reset() {
            // We account for outstanding data on reset streams at time of reset
            return;
        }
        let id = frame.id;
        let buffered = stream.pending.buffered();
        let finished = stream.ack(frame);
        self.buffered_data -= buffered - stream.pending.buffered();
        if !finished {
            // The stream is unfinished or may still need retransmits
            return;
        }

        self.on_delivered(id);
    }

    pub(crate) fn received_max_streams(
        &mut self,
        dir: Dir,
        count: u64,
    ) -> Result<(), TransportError> {
        if count > MAX_STREAM_COUNT {
            return Err(TransportError::FRAME_ENCODING_ERROR(
                "unrepresentable stream limit",
            ));
        }

        let current = &mut self.max[dir];
        if count > *current {
            *current = count;
            self.unblock_streams(dir);
        }

        Ok(())
    }

    /// Handle increase to connection-level flow control limit
    pub(crate) fn received_max_data(&mut self, offset: VarInt) {
        self.max_data = self.max_data.max(offset.into());
    }

    pub(crate) fn received_max_stream_data(
        &mut self,
        id: StreamId,
        offset: u64,
    ) -> Result<(), TransportError> {
        self.validate_send_id(id).inspect_err(|_| {
            debug!("received illegal MAX_STREAM_DATA frame");
        })?;

        let write_limit = self.write_limit();
        let max_send_data = self.max_send_data(id);
        if let Some(ss) = self
            .send
            .get_mut(&id)
            .map(get_or_insert_send(max_send_data))
            && ss.increase_max_data(offset)
        {
            if write_limit > 0 {
                self.events.push_back(StreamEvent::Writable { id });
            } else if !ss.connection_blocked {
                // The stream is still blocked on the connection flow control
                // window. In order to get unblocked when the window relaxes
                // it needs to be in the connection blocked list.
                ss.connection_blocked = true;
                self.connection_blocked.push(id);
            }
        }

        self.on_stream_frame(false, id);
        Ok(())
    }

    /// Check for errors entailed by the peer's use of `id` as a send stream
    fn validate_receive_id(&self, id: StreamId) -> Result<(), TransportError> {
        if self.side == id.initiator() {
            match id.dir() {
                Dir::Uni => {
                    return Err(TransportError::STREAM_STATE_ERROR(
                        "illegal operation on send-only stream",
                    ));
                }
                Dir::Bi if id.index() >= self.next[Dir::Bi] => {
                    return Err(TransportError::STREAM_STATE_ERROR(
                        "operation on unopened stream",
                    ));
                }
                Dir::Bi => {}
            }
        } else {
            let limit = self.max_remote[id.dir()];
            if id.index() >= limit {
                return Err(TransportError::STREAM_LIMIT_ERROR(""));
            }
        }
        Ok(())
    }

    /// Check that the peer can receive on this stream, and thus can say something about it
    fn validate_send_id(&self, id: StreamId) -> Result<(), TransportError> {
        if id.dir() == Dir::Bi {
            return self.validate_receive_id(id);
        }
        if id.initiator() != self.side {
            return Err(TransportError::STREAM_STATE_ERROR(
                "illegal operation on receive-only stream",
            ));
        }
        if id.index() >= self.next[Dir::Uni] {
            return Err(TransportError::STREAM_STATE_ERROR(
                "operation on unopened stream",
            ));
        }
        Ok(())
    }
}
