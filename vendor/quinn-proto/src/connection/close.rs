//! The end of a connection

use bytes::Bytes;
use tracing::trace;

use super::{
    Connection,
    error::ConnectionError,
    state::{self, State},
    timer::Timer,
};
use crate::{
    Instant, TransportErrorCode, VarInt,
    frame::{self, Close, FrameStruct},
    packet::SpaceId,
    shared::EndpointEventInner,
};

impl Connection {
    /// Close a connection immediately
    ///
    /// This does not ensure delivery of outstanding data. It is the application's responsibility to
    /// call this only when all important communications have been completed, e.g. by calling
    /// [`SendStream::finish`](crate::SendStream::finish) on outstanding streams and waiting for the corresponding
    /// [`StreamEvent::Finished`] event.
    ///
    /// If [`Streams::send_streams`](crate::Streams::send_streams) returns 0, all outstanding stream data has been
    /// delivered. There may still be data from the peer that has not been received.
    ///
    /// [`StreamEvent::Finished`]: crate::StreamEvent::Finished
    pub fn close(&mut self, now: Instant, error_code: VarInt, reason: Bytes) {
        self.close_inner(
            now,
            Close::Application(frame::ApplicationClose { error_code, reason }),
        );
    }

    pub(super) fn close_inner(&mut self, now: Instant, reason: Close) {
        let was_closed = self.state.is_closed();
        if !was_closed {
            self.close_common();
            self.set_close_timer(now);
            self.close = true;
            self.state = State::Closed(state::Closed { reason });
        }
    }

    pub(super) fn close_common(&mut self) {
        trace!("connection closed");
        for &timer in &Timer::VALUES {
            self.timers.stop(timer);
        }
    }

    pub(super) fn set_close_timer(&mut self, now: Instant) {
        self.timers
            .set(Timer::Close, now + 3 * self.pto(self.highest_space));
    }

    /// Terminate the connection instantly, without sending a close packet
    pub(super) fn kill(&mut self, reason: ConnectionError) {
        self.close_common();
        self.error = Some(reason);
        self.state = State::Drained;
        self.endpoint_events.push_back(EndpointEventInner::Drained);
    }

    /// Writes the frame that tells the peer in this space that the connection is closed
    pub(super) fn write_close(&self, space_id: SpaceId, buf: &mut Vec<u8>, max_size: usize) {
        if buf.len() + frame::ConnectionClose::SIZE_BOUND > max_size {
            return;
        }
        let max_frame_size = max_size - buf.len();
        let error_code = match &self.state {
            State::Closed(state::Closed { reason })
                if space_id == SpaceId::Data || reason.is_transport_layer() =>
            {
                reason.encode(buf, max_frame_size);
                return;
            }
            State::Closed(_) => TransportErrorCode::APPLICATION_ERROR,
            State::Draining => TransportErrorCode::NO_ERROR,
            // Not reached: these connections have nothing to close or no peer to tell
            State::Handshake(_) | State::Established | State::Drained => return,
        };
        frame::ConnectionClose {
            error_code,
            frame_type: None,
            reason: Bytes::new(),
        }
        .encode(buf, max_frame_size);
    }
}
