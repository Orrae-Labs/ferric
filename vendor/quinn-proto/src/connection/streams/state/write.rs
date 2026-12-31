//! The frames that the streams have to send

use bytes::BufMut;
use tracing::trace;

use super::{StreamsBlocked, StreamsState};
use crate::{
    Dir, Side, StreamId, VarInt,
    coding::BufMutExt,
    connection::{
        spaces::{Retransmits, ThinRetransmits},
        stats::FrameStats,
        streams::{Recv, SendState, StreamEvent},
    },
    frame::{self, FrameStruct, StreamMetaVec},
};

impl StreamsState {
    /// Whether any stream data is queued, regardless of control frames
    pub(crate) fn can_send_stream_data(&self) -> bool {
        // Streams that were reset may linger in the pending stream list with nothing left to send
        self.pending.iter().any(|stream| {
            self.send
                .get(&stream.id)
                .and_then(|s| s.as_ref())
                .is_some_and(|s| s.is_pending())
        })
    }

    /// Whether `MAX_STREAM_DATA` frames could be sent for stream `id`
    pub(crate) fn can_send_flow_control(&self, id: StreamId) -> bool {
        self.recv
            .get(&id)
            .and_then(|s| s.as_ref())
            .and_then(|s| s.as_open_recv())
            .is_some_and(Recv::can_send_flow_control)
    }

    /// Whether a `DATA_BLOCKED` frame could be sent
    pub(crate) fn can_send_data_blocked(&self) -> bool {
        self.data_blocked_limit == Some(self.max_data)
    }

    /// Whether a `STREAMS_BLOCKED` frame could be sent
    pub(crate) fn can_send_streams_blocked(&self, dir: Dir) -> bool {
        self.streams_blocked[dir] != StreamsBlocked::No
    }

    pub(super) fn unblock_streams(&mut self, dir: Dir) {
        self.streams_blocked[dir] = StreamsBlocked::No;
        self.events.push_back(StreamEvent::Available { dir });
    }

    /// Limit to send in a `STREAM_DATA_BLOCKED` frame for stream `id`, if one could be sent
    ///
    /// `None` if the stream is no longer writable, was stopped by the peer, or the peer has raised
    /// the limit since the frame was queued.
    pub(crate) fn stream_data_blocked_limit(&self, id: StreamId) -> Option<u64> {
        let stream = self.send.get(&id)?.as_ref()?;
        stream.data_blocked_limit.filter(|&limit| {
            stream.is_writable() && stream.stop_reason.is_none() && limit == stream.max_data
        })
    }

    /// The `RESET_STREAM_AT` frame that stream `id` needs, if any
    fn reset_at_frame(&self, id: StreamId) -> Option<frame::ResetStreamAt> {
        match self.send.get(&id)?.as_ref()?.state {
            SendState::ResetAtSent {
                error_code,
                final_size,
                reliable_size,
                frame_acked: false,
            } => Some(frame::ResetStreamAt {
                id,
                error_code,
                // Both are within the limit that the peer sent as a varint
                final_offset: VarInt(final_size),
                reliable_size: VarInt(reliable_size),
            }),
            SendState::ResetAtSent { .. }
            | SendState::Ready
            | SendState::DataSent { .. }
            | SendState::ResetSent { .. } => None,
        }
    }

    /// Whether a `RESET_STREAM_AT` frame could be sent for stream `id`
    pub(crate) fn can_send_reset_at(&self, id: StreamId) -> bool {
        self.reset_at_frame(id).is_some()
    }

    pub(in crate::connection) fn write_control_frames(
        &mut self,
        buf: &mut Vec<u8>,
        pending: &mut Retransmits,
        retransmits: &mut ThinRetransmits,
        stats: &mut FrameStats,
        max_size: usize,
    ) {
        self.write_reset_frames(buf, pending, retransmits, stats, max_size);

        // STOP_SENDING
        while buf.len() + frame::StopSending::SIZE_BOUND < max_size {
            let Some(frame) = pending.stop_sending.pop() else {
                break;
            };
            // We may need to transmit STOP_SENDING even for streams whose state we have discarded,
            // because we are able to discard local state for stopped streams immediately upon
            // receiving FIN, even if the peer still has arbitrarily large amounts of data to
            // (re)transmit due to loss or unconventional sending strategy. We could fine-tune this
            // a little by dropping the frame if we specifically know the stream's been reset by the
            // peer, but we discard that information as soon as the application consumes it, so it
            // can't be relied upon regardless.
            trace!(stream = %frame.id, "STOP_SENDING");
            frame.encode(buf);
            retransmits.get_or_create().stop_sending.push(frame);
            stats.stop_sending += 1;
        }

        // MAX_DATA
        if pending.max_data && buf.len() + frame::ONE_FIELD_SIZE_BOUND < max_size {
            pending.max_data = false;

            // `local_max_data` can grow bigger than `VarInt`.
            // For transmission inside QUIC frames we need to clamp it to the
            // maximum allowed `VarInt` size.
            let max = VarInt::try_from(self.local_max_data).unwrap_or(VarInt::MAX);

            trace!(value = max.into_inner(), "MAX_DATA");
            if max > self.sent_max_data {
                // Record that a `MAX_DATA` announcing a certain window was sent. This will
                // suppress enqueuing further `MAX_DATA` frames unless either the previous
                // transmission was not acknowledged or the window further increased.
                self.sent_max_data = max;
            }

            retransmits.get_or_create().max_data = true;
            buf.write(frame::FrameType::MAX_DATA);
            buf.write(max);
            stats.max_data += 1;
        }

        // MAX_STREAM_DATA
        while buf.len() + frame::TWO_FIELDS_SIZE_BOUND < max_size {
            let Some(&id) = pending.max_stream_data.iter().next() else {
                break;
            };
            pending.max_stream_data.remove(&id);
            let Some(rs) = self
                .recv
                .get_mut(&id)
                .and_then(|s| s.as_mut())
                .and_then(|s| s.as_open_recv_mut())
            else {
                continue;
            };
            if !rs.can_send_flow_control() {
                continue;
            }
            retransmits.get_or_create().max_stream_data.insert(id);

            let (max, _) = rs.max_stream_data(self.stream_receive_window);
            rs.record_sent_max_stream_data(max);

            trace!(stream = %id, max = max, "MAX_STREAM_DATA");
            buf.write(frame::FrameType::MAX_STREAM_DATA);
            buf.write(id);
            buf.write_var(max);
            stats.max_stream_data += 1;
        }

        // MAX_STREAMS
        for dir in Dir::iter() {
            if !pending.max_stream_id[dir] || buf.len() + frame::ONE_FIELD_SIZE_BOUND >= max_size {
                continue;
            }

            pending.max_stream_id[dir] = false;
            retransmits.get_or_create().max_stream_id[dir] = true;
            self.sent_max_remote[dir] = self.max_remote[dir];
            trace!(value = self.max_remote[dir], "MAX_STREAMS ({:?})", dir);
            buf.write(match dir {
                Dir::Uni => frame::FrameType::MAX_STREAMS_UNI,
                Dir::Bi => frame::FrameType::MAX_STREAMS_BIDI,
            });
            buf.write_var(self.max_remote[dir]);
            match dir {
                Dir::Uni => stats.max_streams_uni += 1,
                Dir::Bi => stats.max_streams_bidi += 1,
            }
        }

        self.write_blocked_frames(buf, pending, retransmits, stats, max_size);
    }

    fn write_reset_frames(
        &self,
        buf: &mut Vec<u8>,
        pending: &mut Retransmits,
        retransmits: &mut ThinRetransmits,
        stats: &mut FrameStats,
        max_size: usize,
    ) {
        // RESET_STREAM
        while buf.len() + frame::ResetStream::SIZE_BOUND < max_size {
            let Some((id, error_code)) = pending.reset_stream.pop() else {
                break;
            };
            let Some(stream) = self.send.get(&id).and_then(|s| s.as_ref()) else {
                continue;
            };
            trace!(stream = %id, "RESET_STREAM");
            retransmits
                .get_or_create()
                .reset_stream
                .push((id, error_code));
            frame::ResetStream {
                id,
                error_code,
                // The offset is within the limit that the peer sent as a varint
                final_offset: VarInt(stream.offset()),
            }
            .encode(buf);
            stats.reset_stream += 1;
        }

        // RESET_STREAM_AT
        while buf.len() + frame::ResetStreamAt::SIZE_BOUND < max_size {
            let Some(&id) = pending.reset_stream_at.keys().next() else {
                break;
            };
            pending.reset_stream_at.remove(&id);
            // The stream may have been reset since, or an earlier frame was acknowledged after all
            let Some(frame) = self.reset_at_frame(id) else {
                continue;
            };
            let reliable_size = frame.reliable_size.into_inner();
            trace!(stream = %id, reliable_size, "RESET_STREAM_AT");
            retransmits
                .get_or_create()
                .reset_stream_at
                .insert(id, reliable_size);
            frame.encode(buf);
            stats.reset_stream_at += 1;
        }
    }

    fn write_blocked_frames(
        &mut self,
        buf: &mut Vec<u8>,
        pending: &mut Retransmits,
        retransmits: &mut ThinRetransmits,
        stats: &mut FrameStats,
        max_size: usize,
    ) {
        // STREAMS_BLOCKED
        for dir in Dir::iter() {
            if self.streams_blocked[dir] == StreamsBlocked::Unreported {
                self.streams_blocked[dir] = StreamsBlocked::Reported;
                pending.streams_blocked[dir] = true;
            }
            if !pending.streams_blocked[dir] || buf.len() + frame::ONE_FIELD_SIZE_BOUND >= max_size
            {
                continue;
            }
            pending.streams_blocked[dir] = false;
            // The peer may have raised the limit since the frame was queued
            if !self.can_send_streams_blocked(dir) {
                continue;
            }
            retransmits.get_or_create().streams_blocked[dir] = true;
            let limit = self.max[dir];
            trace!(limit, "STREAMS_BLOCKED ({:?})", dir);
            match dir {
                Dir::Uni => {
                    buf.write(frame::FrameType::STREAMS_BLOCKED_UNI);
                    stats.streams_blocked_uni += 1;
                }
                Dir::Bi => {
                    buf.write(frame::FrameType::STREAMS_BLOCKED_BIDI);
                    stats.streams_blocked_bidi += 1;
                }
            }
            buf.write_var(limit);
        }

        // DATA_BLOCKED
        if pending.data_blocked && buf.len() + frame::ONE_FIELD_SIZE_BOUND < max_size {
            pending.data_blocked = false;
            // The peer may have raised the limit since the frame was queued
            if self.can_send_data_blocked() {
                retransmits.get_or_create().data_blocked = true;
                trace!(limit = self.max_data, "DATA_BLOCKED");
                buf.write(frame::FrameType::DATA_BLOCKED);
                buf.write_var(self.max_data);
                stats.data_blocked += 1;
            }
        }

        // STREAM_DATA_BLOCKED
        while buf.len() + frame::TWO_FIELDS_SIZE_BOUND < max_size {
            let Some(&id) = pending.stream_data_blocked.iter().next() else {
                break;
            };
            pending.stream_data_blocked.remove(&id);
            let Some(limit) = self.stream_data_blocked_limit(id) else {
                continue;
            };
            retransmits.get_or_create().stream_data_blocked.insert(id);

            trace!(stream = %id, limit, "STREAM_DATA_BLOCKED");
            buf.write(frame::FrameType::STREAM_DATA_BLOCKED);
            buf.write(id);
            buf.write_var(limit);
            stats.stream_data_blocked += 1;
        }
    }

    pub(crate) fn write_stream_frames(
        &mut self,
        buf: &mut Vec<u8>,
        max_buf_size: usize,
        fair: bool,
    ) -> StreamMetaVec {
        let mut stream_frames = StreamMetaVec::new();
        while buf.len() + frame::Stream::SIZE_BOUND < max_buf_size {
            // Pop the stream of the highest priority that currently has pending data
            // If the stream still has some pending data left after writing, it will be reinserted, otherwise not
            let Some(stream) = self.pending.pop() else {
                break;
            };

            let id = stream.id;

            let Some(stream) = self.send.get_mut(&id).and_then(|s| s.as_mut()) else {
                // Stream was reset with pending data and the reset was acknowledged
                continue;
            };

            // Streams that were reset aren't removed from the pending list and still exist while
            // the peer hasn't acknowledged the reset, but have nothing or less to send.
            if !stream.is_pending() {
                continue;
            }

            // Now that we know the `StreamId`, we can better account for how many bytes
            // are required to encode it.
            let max_buf_size = max_buf_size - buf.len() - 1 - VarInt::size(id.into());
            let (offsets, encode_length) = stream.pending.poll_transmit(max_buf_size);
            if stream.unsent_blocked && stream.pending.never_sent() <= self.stream_unsent_window / 2
            {
                stream.unsent_blocked = false;
                self.events.push_back(StreamEvent::Writable { id });
            }
            let fin = offsets.end == stream.pending.offset()
                && matches!(stream.state, SendState::DataSent { .. });
            if fin {
                stream.fin_pending = false;
            }

            if stream.is_pending() {
                // If the stream still has pending data, reinsert it, possibly with an updated priority value
                // Fairness with other streams is achieved by implementing round-robin scheduling,
                // so that the other streams will have a chance to write data
                // before we touch this stream again.
                if fair {
                    self.pending.push_pending(id, stream.priority);
                } else {
                    self.pending.reinsert_pending(id, stream.priority);
                }
            }

            let meta = frame::StreamMeta { id, offsets, fin };
            trace!(id = %meta.id, off = meta.offsets.start, len = meta.offsets.end - meta.offsets.start, fin = meta.fin, "STREAM");
            meta.encode(encode_length, buf);

            // The range might not be retrievable in a single `get` if it is
            // stored in noncontiguous fashion. Therefore this loop iterates
            // until the range is fully copied into the frame.
            let mut offsets = meta.offsets.clone();
            while offsets.start != offsets.end {
                let data = stream.pending.get(offsets.clone());
                offsets.start += data.len() as u64;
                buf.put_slice(data);
            }
            stream_frames.push(meta);
        }

        stream_frames
    }

    pub(crate) fn retransmit(&mut self, frame: frame::StreamMeta) {
        let Some(stream) = self.send.get_mut(&frame.id).and_then(|s| s.as_mut()) else {
            // Loss of data on a closed stream is a noop
            return;
        };
        if stream.is_reset() {
            return;
        }
        let was_pending = stream.is_pending();
        // A stream that was reset does not end with a FIN any more
        stream.fin_pending |= frame.fin && matches!(stream.state, SendState::DataSent { .. });
        stream.pending.retransmit(frame.offsets);
        if !was_pending && stream.is_pending() {
            self.pending.push_pending(frame.id, stream.priority);
        }
    }

    pub(crate) fn retransmit_all_for_0rtt(&mut self) {
        for dir in Dir::iter() {
            for index in 0..self.next[dir] {
                let id = StreamId::new(Side::Client, dir, index);
                let Some(stream) = self.send.get_mut(&id).and_then(|s| s.as_mut()) else {
                    continue;
                };
                let is_finished = matches!(stream.state, SendState::DataSent { .. });
                if stream.pending.is_fully_acked() && !is_finished {
                    // Stream data can't be acked in 0-RTT, so we must not have sent anything on
                    // this stream
                    continue;
                }
                if !stream.is_pending() {
                    self.pending.push_pending(id, stream.priority);
                }
                stream.fin_pending = is_finished;
                stream.pending.retransmit_all_for_0rtt();
            }
        }
    }

    /// Queues `MAX_STREAM_ID` frames in `pending` if needed
    ///
    /// Returns whether any frames were queued.
    pub(crate) fn queue_max_stream_id(&self, pending: &mut Retransmits) -> bool {
        let mut queued = false;
        for dir in Dir::iter() {
            let diff = self.max_remote[dir] - self.sent_max_remote[dir];
            // To reduce traffic, only announce updates if at least 1/8 of the flow control window
            // has been consumed.
            if diff > self.max_concurrent_remote_count[dir] / 8 {
                pending.max_stream_id[dir] = true;
                queued = true;
            }
        }
        queued
    }
}
