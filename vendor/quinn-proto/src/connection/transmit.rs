//! The datagrams that go out, and the packets in them

use std::cmp;

use tracing::trace;

use super::{
    Connection,
    packet_builder::{PacketBuilder, PacketStart},
    spaces::SendableFrames,
    state::State,
    timer::Timer,
    write_frames::SentFrames,
};
use crate::{
    Duration, Instant, MAX_CID_SIZE, MIN_INITIAL_SIZE, TIMER_GRANULARITY, Transmit, VarInt,
    cast::{from_usize, to_u16},
    coding::BufMutExt,
    frame::{self, FrameStruct},
    packet::{MAX_PACKET_NUMBER_LEN, PacketNumber, SpaceId},
    shared::EcnCodepoint,
};

impl Connection {
    /// Returns packets to transmit
    ///
    /// Connections should be polled for transmit after:
    /// - the application performed some I/O on the connection
    /// - a call was made to `handle_event`
    /// - a call was made to `handle_timeout`
    ///
    /// `max_datagrams` specifies how many datagrams can be returned inside a
    /// single Transmit using GSO. This must be at least 1.
    ///
    /// # Panics
    ///
    /// If `max_datagrams` is 0.
    #[must_use]
    pub fn poll_transmit(
        &mut self,
        now: Instant,
        max_datagrams: usize,
        buf: &mut Vec<u8>,
    ) -> Option<Transmit> {
        assert!(max_datagrams != 0);
        let max_datagrams = if self.config.enable_segmentation_offload {
            max_datagrams
        } else {
            1
        };

        if let Some(challenge) = self.send_path_challenge(now, buf) {
            return Some(challenge);
        }

        // An address that is not validated may get only a part of a datagram
        let budget = u16::try_from(self.path.amplification_budget()).unwrap_or(u16::MAX);
        let mut max_datagram_size = budget.min(self.path.current_mtu());
        if !self.is_handshake_confirmed() {
            max_datagram_size = max_datagram_size.min(MAX_LONG_HEADER_DATAGRAM_SIZE);
        }

        // If we need to send a probe, make sure we have something to send.
        for space in SpaceId::iter() {
            let request_immediate_ack =
                space == SpaceId::Data && self.peer_supports_ack_frequency();
            self.spaces[space].maybe_queue_probe(request_immediate_ack, &self.streams);
        }

        // Check whether we need to send a close message
        let is_close = match self.state {
            State::Drained => {
                self.app_limited = true;
                return None;
            }
            State::Draining | State::Closed(_) => {
                // self.close is only reset once the associated packet was
                // encoded successfully
                if !self.close {
                    self.app_limited = true;
                    return None;
                }
                true
            }
            State::Handshake(_) | State::Established => false,
        };

        // Check whether we need to send an ACK_FREQUENCY frame
        if let Some(config) = &self.config.ack_frequency_config {
            self.spaces[SpaceId::Data].pending.ack_frequency = self
                .ack_frequency
                .should_send_ack_frequency(self.path.rtt.get(), config, &self.peer_params)
                && self.highest_space == SpaceId::Data
                && self.peer_supports_ack_frequency();
        }

        let content = if is_close {
            BatchContent::Close
        } else if self.waiting_mtu_probe().is_some() {
            BatchContent::DataAfterMtuProbe
        } else {
            BatchContent::Data
        };
        let has_loss_probe = SpaceId::iter().any(|space| self.spaces[space].loss_probes != 0);
        if content == BatchContent::DataAfterMtuProbe
            && !has_loss_probe
            && self.write_mtu_probe(now, buf).is_some()
        {
            return Some(self.finish_transmit(buf, 1, 0));
        }

        let mut batch = Batch::new(
            content,
            max_datagrams,
            max_datagram_size,
            self.config.min_mtu,
        );
        // A space can fill several packets, so this does not simply go through all of them
        let mut spaces = SpaceId::iter();
        let mut next_space = spaces.next();
        while let Some(space_id) = next_space {
            match self.write_packet(now, space_id, &mut batch, buf) {
                Step::SameSpace => {}
                Step::NextSpace => next_space = spaces.next(),
                Step::FinishBatch => break,
                Step::Return(transmit) => return transmit,
            }
        }

        let is_congestion_blocked = batch.is_congestion_blocked;
        let (mut num_datagrams, segment_size) = (batch.num_datagrams, batch.segment_size);
        self.finish_last_packet(now, batch, buf);
        self.app_limited = buf.is_empty() && !is_congestion_blocked;
        if self.app_limited {
            let in_flight = self.path.in_flight.bytes;
            self.path.congestion.on_app_limited(in_flight);
        }

        // Send MTU probe if necessary, but not before we know who gets it
        if buf.is_empty() && self.state.is_established() && self.path.validated {
            self.write_mtu_probe(now, buf)?;
            num_datagrams = 1;
        }

        if buf.is_empty() {
            return None;
        }

        Some(self.finish_transmit(buf, num_datagrams, segment_size))
    }

    /// Adds a packet of the given space to the batch, if the space has something to send
    fn write_packet(
        &mut self,
        now: Instant,
        space_id: SpaceId,
        batch: &mut Batch,
        buf: &mut Vec<u8>,
    ) -> Step {
        // Number of bytes available for frames if this is a 1-RTT packet. We're guaranteed to
        // be able to send an individual frame at least this large in the next 1-RTT
        // packet. This could be generalized to support every space, but it's only needed to
        // handle large fixed-size frames, which only exist in 1-RTT (application datagrams). We
        // don't account for coalesced packets potentially occupying space because frames can
        // always spill into the next datagram.
        let next_number = self.packet_number_filter.peek(&self.spaces[SpaceId::Data]);
        let frame_space_1rtt = batch
            .segment_size
            .saturating_sub(self.predict_1rtt_overhead(Some(next_number)));

        // Is there data or a close message to send in this space?
        let is_close = batch.content == BatchContent::Close;
        let can_send = self.space_can_send(space_id, frame_space_1rtt);
        if can_send.is_empty() && (!is_close || self.spaces[space_id].crypto.is_none()) {
            return Step::NextSpace;
        }

        let mut ack_eliciting = !self.spaces[space_id].pending.is_empty(&self.streams)
            || self.spaces[space_id].ping_pending
            || self.spaces[space_id].immediate_ack_pending;
        if space_id == SpaceId::Data {
            ack_eliciting |= self.can_send_1rtt(frame_space_1rtt);
        }

        batch.pad_to_segment_size |= space_id == SpaceId::Data && self.config.pad_to_mtu;

        let tag_len = self.local_keys(space_id).1.tag_len();
        if batch.has_room_for_packet(buf, tag_len) {
            // We can append/coalesce the next packet into the current
            // datagram.
            if ack_eliciting {
                let probes = &mut self.spaces[space_id].loss_probes;
                *probes = probes.saturating_sub(1);
            }
            // Finish current packet without adding extra padding
            if let Some(OpenPacket { builder, sent }) = batch.packet.take() {
                builder.finish_and_track(now, self, sent, buf);
            }
        } else {
            if let Err(step) = self.check_next_datagram(now, space_id, ack_eliciting, batch) {
                return step;
            }
            if let Some(packet) = batch.packet.take()
                && !self.finish_datagram(now, (space_id, next_number), packet, batch, buf)
            {
                return Step::FinishBatch;
            }
            self.start_datagram(space_id, batch, buf);
        }

        debug_assert!(batch.buf_capacity - buf.len() + tag_len >= self.min_datagram_space());

        //
        // From here on, we've determined that a packet will definitely be sent.
        //

        if self.spaces[SpaceId::Initial].crypto.is_some()
            && space_id == SpaceId::Handshake
            && self.side.is_client()
        {
            // A client stops both sending and processing Initial packets when it
            // sends its first Handshake packet.
            self.discard_space(now, SpaceId::Initial);
        }
        if let Some(ref mut prev) = self.prev_crypto {
            prev.update_unacked = false;
        }

        let start = PacketStart {
            now,
            space_id,
            dst_cid: self.rem_cids.active(),
            buffer_capacity: batch.buf_capacity,
            datagram_start: batch.datagram.start,
            ack_eliciting,
        };
        let Some(builder) = PacketBuilder::new(&start, buf, self) else {
            return Step::Return(None);
        };
        batch.datagram.can_coalesce &= !builder.short_header;

        self.choose_padding(space_id, ack_eliciting, &mut batch.datagram);

        if is_close {
            self.write_close_packet(now, space_id, builder.max_size, buf);
            batch.packet = Some(OpenPacket {
                builder,
                sent: None,
            });
            // Send a close frame in every possible space for robustness, per RFC9000
            // "Immediate Close during the Handshake". Don't bother trying to send anything
            // else.
            return if self.close {
                Step::NextSpace
            } else {
                Step::FinishBatch
            };
        }

        // Send an off-path PATH_RESPONSE. Prioritized over on-path data to ensure that path
        // validation can occur while the link is saturated.
        if space_id == SpaceId::Data
            && batch.num_datagrams == 1
            && let Some(response) = self.path_responses.pop_off_path(self.path.remote)
        {
            return Step::Return(Some(self.send_path_response(now, builder, response, buf)));
        }

        let sent = self.populate_packet(now, space_id, buf, builder.max_size, builder.exact_number);

        // ACK-only packets should only be sent when explicitly allowed. If we write them due to
        // any other reason, there is a bug which leads to one component announcing write
        // readiness while not writing any data. This degrades performance. The condition is
        // only checked if the full MTU is available and when potentially large fixed-size
        // frames aren't queued, so that lack of space in the datagram isn't the reason for just
        // writing ACKs.
        debug_assert!(
            !(sent.is_ack_only(&self.streams)
                && !can_send.acks
                && can_send.other
                && (batch.buf_capacity - builder.datagram_start)
                    == usize::from(self.path.current_mtu())
                && self.datagrams.outgoing.is_empty()),
            "SendableFrames was {can_send:?}, but only ACKs have been written"
        );
        batch.datagram.pad_to_min_mtu |= sent.requires_padding;

        if sent.largest_acked.is_some() {
            self.spaces[space_id].pending_acks.acks_sent();
            self.timers.stop(Timer::MaxAckDelay);
            self.next_bundled_ack_time = Some(now + self.next_bundled_ack_delay());
        }

        batch.packet = Some(OpenPacket {
            builder,
            sent: Some(sent),
        });
        // There may be more data to send in this space
        Step::SameSpace
    }

    /// Checks whether the limits of the batch, the path and the congestion controller allow one more
    /// datagram, and returns how to go on if they do not
    fn check_next_datagram(
        &mut self,
        now: Instant,
        space_id: SpaceId,
        ack_eliciting: bool,
        batch: &mut Batch,
    ) -> Result<(), Step> {
        if batch.num_datagrams >= batch.max_datagrams {
            return Err(Step::FinishBatch);
        }

        // `total_sent` gets updated by `finish_transmit`, so the datagrams that
        // are already created count here.
        let bytes_after = from_usize(batch.segment_size) * (from_usize(batch.num_datagrams) + 1);
        if self.anti_amplification_blocked() || self.path.amplification_budget() < bytes_after {
            trace!("blocked by anti-amplification");
            return Err(Step::FinishBatch);
        }
        // A server expands datagrams with these packets to 1200 bytes (RFC 9000
        // section 14.1)
        if space_id == SpaceId::Initial
            && ack_eliciting
            && batch.max_datagram_size < MIN_INITIAL_SIZE
        {
            trace!("Initial packet blocked by anti-amplification");
            return Err(Step::NextSpace);
        }

        // Congestion control and pacing checks
        // Tail loss probes must not be blocked by congestion, or a deadlock could arise.
        // A packet that closes the connection contains nothing that is congestion
        // controlled, and no acknowledgment would open the window for it.
        if !ack_eliciting
            || self.spaces[space_id].loss_probes != 0
            || batch.content == BatchContent::Close
        {
            return Ok(());
        }

        // Assume the current packet will get padded to fill the segment
        let untracked_bytes = batch.packet.as_ref().map_or(0, |packet| {
            batch.buf_capacity - packet.builder.partial_encode.start
        });
        debug_assert!(untracked_bytes <= batch.segment_size);

        let bytes_to_send = from_usize(batch.segment_size + untracked_bytes);
        if batch.content == BatchContent::DataAfterMtuProbe
            || self.path.in_flight.bytes + bytes_to_send > self.path.congestion.window()
        {
            batch.is_congestion_blocked = true;
            if self.state.is_established() && self.path.validated {
                self.path.mtud.on_congestion_blocked(now);
            }
            // The other spaces still get their turn in order to avoid
            // blocking loss probes queued for higher spaces.
            trace!("blocked by congestion control");
            return Err(Step::NextSpace);
        }

        // Check whether the next datagram is blocked by pacing
        let (window, period) = self.path.paced_window();
        if let Some(delay) =
            self.path
                .pacing
                .delay(period, bytes_to_send, self.path.current_mtu(), window, now)
        {
            self.timers.set(Timer::Pacing, delay);
            batch.is_congestion_blocked = true;
            // Loss probes should be subject to pacing, even though
            // they are not congestion controlled.
            trace!("blocked by pacing");
            return Err(Step::FinishBatch);
        }
        Ok(())
    }

    /// Decides whether the datagram with a new packet of the given space needs padding
    fn choose_padding(&self, space_id: SpaceId, ack_eliciting: bool, datagram: &mut OpenDatagram) {
        // RFC 9000 section 14.1
        datagram.pad_to_min_mtu |=
            space_id == SpaceId::Initial && (self.side.is_client() || ack_eliciting);

        // RFC 9849 section 6.1.3. The header of a handshake packet has its length in the
        // clear, so the padding has to be in this packet and not in one after it.
        if space_id == SpaceId::Handshake && ack_eliciting && self.crypto.is_server_name_hidden() {
            datagram.pad_to_min_mtu = true;
            datagram.can_coalesce = false;
        }
    }

    /// Finishes the last packet of a datagram, so that another datagram can follow it
    ///
    /// `next` is the space and the number of the packet that shall come next. Returns whether the
    /// batch can go on. If not, `packet` may still be open in the batch.
    fn finish_datagram(
        &mut self,
        now: Instant,
        next: (SpaceId, u64),
        mut packet: OpenPacket,
        batch: &mut Batch,
        buf: &mut Vec<u8>,
    ) -> bool {
        let builder = &mut packet.builder;
        if batch.datagram.pad_to_min_mtu {
            builder.pad_to(batch.min_mtu);
        }

        if batch.num_datagrams > 1 || batch.pad_to_segment_size {
            // If too many padding bytes would be required to continue the GSO batch
            // after this packet, end the GSO batch here. Ensures that fixed-size frames
            // with heterogeneous sizes (e.g. application datagrams) won't inadvertently
            // waste large amounts of bandwidth. The exact threshold is a bit arbitrary
            // and might benefit from further tuning, though there's no universally
            // optimal value.
            //
            // Additionally, if this datagram is a loss probe and `segment_size` is
            // larger than `min_mtu`, then padding it to `segment_size` to continue
            // the GSO batch would risk failure to recover from a reduction in path
            // MTU. Loss probes are the only packets for which we might grow
            // `buf_capacity` by less than `segment_size`.
            const MAX_PADDING: usize = 16;
            let packet_len_unpadded =
                cmp::max(builder.min_size, buf.len()) - batch.datagram.start + builder.tag_len;
            if (packet_len_unpadded + MAX_PADDING < batch.segment_size
                && !batch.pad_to_segment_size)
                || batch.datagram.start + batch.segment_size > batch.buf_capacity
            {
                trace!(
                    "GSO truncated by demand for {} padding bytes or loss probe",
                    batch.segment_size - packet_len_unpadded
                );
                batch.packet = Some(packet);
                return false;
            }

            // Pad the current datagram to GSO segment size so it can be included in the
            // GSO batch.
            builder.pad_to(to_u16(batch.segment_size));
        }

        packet.builder.finish_and_track(now, self, packet.sent, buf);

        if batch.num_datagrams == 1 {
            // Set the segment size for this GSO batch to the size of the first UDP
            // datagram in the batch. Larger data that cannot be fragmented
            // (e.g. application datagrams) will be included in a future batch. When
            // sending large enough volumes of data for GSO to be useful, we expect
            // packet sizes to usually be consistent, e.g. populated by max-size STREAM
            // frames or uniformly sized datagrams.
            batch.segment_size = buf.len();
            // Clip the unused capacity out of the buffer so future packets don't
            // overrun
            batch.buf_capacity = buf.len();

            // Check whether the data we planned to send will fit in the reduced segment
            // size. If not, bail out and leave it for the next GSO batch so we don't
            // end up trying to send an empty packet. We can't easily compute the right
            // segment size before the original call to `space_can_send`, because at
            // that time we haven't determined whether we're going to coalesce with the
            // first datagram or potentially pad it to `min_mtu`.
            let (space_id, next_number) = next;
            if space_id == SpaceId::Data {
                let frame_space_1rtt = batch
                    .segment_size
                    .saturating_sub(self.predict_1rtt_overhead(Some(next_number)));
                return !self.space_can_send(space_id, frame_space_1rtt).is_empty();
            }
        }
        true
    }

    /// Makes room in `buf` for another datagram, whose first packet is of the given space
    fn start_datagram(&mut self, space_id: SpaceId, batch: &mut Batch, buf: &mut Vec<u8>) {
        let next_datagram_size_limit = if self.spaces[space_id].loss_probes == 0 {
            batch.segment_size
        } else {
            self.spaces[space_id].loss_probes -= 1;
            // Clamp the datagram to at most the minimum MTU to ensure that loss probes
            // can get through and enable recovery even if the path MTU has shrunk
            // unexpectedly.
            cmp::min(batch.segment_size, usize::from(batch.min_mtu))
        };
        batch.buf_capacity += next_datagram_size_limit;
        if buf.capacity() < batch.buf_capacity {
            // We reserve the maximum space for sending `max_datagrams` upfront
            // to avoid any reallocations if more datagrams have to be appended later on.
            // Benchmarks have shown a 5-10% throughput improvement
            // compared to continuously resizing the datagram buffer.
            // While this will lead to over-allocation for small transmits
            // (e.g. purely containing ACKs), modern memory allocators
            // (e.g. mimalloc and jemalloc) will pool certain allocation sizes
            // and therefore this is still rather efficient.
            buf.reserve(batch.max_datagrams * batch.segment_size);
        }
        batch.num_datagrams += 1;
        batch.datagram = OpenDatagram {
            start: buf.len(),
            can_coalesce: true,
            pad_to_min_mtu: false,
        };

        debug_assert_eq!(
            batch.datagram.start % batch.segment_size,
            0,
            "datagrams in a GSO batch must be aligned to the segment size"
        );
    }

    /// Finishes the packet that is still open at the end of the batch, if there is one
    fn finish_last_packet(&mut self, now: Instant, batch: Batch, buf: &mut Vec<u8>) {
        let Some(OpenPacket { mut builder, sent }) = batch.packet else {
            return;
        };
        if batch.datagram.pad_to_min_mtu {
            builder.pad_to(batch.min_mtu);
        }

        // If this datagram is a loss probe and `segment_size` is larger than `min_mtu`,
        // then padding it to `segment_size` would risk failure to recover from a reduction in
        // path MTU.
        // Loss probes are the only packets for which we might grow `buf_capacity`
        // by less than `segment_size`.
        if batch.pad_to_segment_size
            && batch.buf_capacity >= batch.datagram.start + batch.segment_size
        {
            builder.pad_to(to_u16(batch.segment_size));
        }

        builder.finish_and_track(now, self, sent, buf);
    }

    /// Writes the frames of a packet that closes the connection
    ///
    /// Clears `self.close` with the last one of these packets.
    fn write_close_packet(
        &mut self,
        now: Instant,
        space_id: SpaceId,
        max_size: usize,
        buf: &mut Vec<u8>,
    ) {
        trace!("sending CONNECTION_CLOSE");
        // Encode ACKs before the ConnectionClose message, to give the receiver
        // a better approximate on what data has been processed. This is
        // especially important with ack delay, since the peer might not
        // have gotten any other ACK for the data earlier on.
        if !self.spaces[space_id].pending_acks.ranges().is_empty() {
            // Reserve room for CONNECTION_CLOSE even when an Initial token leaves
            // little space after the header.
            Self::try_populate_acks(
                now,
                self.receiving_ecn,
                &mut SentFrames::default(),
                &self.spaces[space_id],
                buf,
                &mut self.stats,
                max_size - frame::ConnectionClose::SIZE_BOUND,
            );
        }

        self.write_close(space_id, buf, max_size);
        if space_id == self.highest_space {
            self.close = false;
        }
    }

    /// Accounts for the datagrams in `buf`, which go to the current path
    fn finish_transmit(
        &mut self,
        buf: &[u8],
        num_datagrams: usize,
        segment_size: usize,
    ) -> Transmit {
        trace!("sending {} bytes in {} datagrams", buf.len(), num_datagrams);
        self.path.total_sent = self.path.total_sent.saturating_add(from_usize(buf.len()));

        self.stats
            .udp_tx
            .on_sent(from_usize(num_datagrams), buf.len());

        Transmit {
            destination: self.path.remote,
            size: buf.len(),
            ecn: self.path.sending_ecn.then_some(EcnCodepoint::Ect0),
            segment_size: (num_datagrams > 1).then_some(segment_size),
            src_ip: self.local_ip,
        }
    }

    /// The size of an MTU probe that gets the next room in the congestion window, before new data
    ///
    /// Bulk data takes all of the room otherwise, and the search for a larger MTU stalls.
    fn waiting_mtu_probe(&self) -> Option<u16> {
        // Something has to make room, or data would wait forever
        let is_possible = self.path.validated && self.path.in_flight.ack_eliciting != 0;
        self.path
            .mtud
            .waiting_probe()
            .filter(|&size| is_possible && u64::from(size) <= self.path.congestion.window())
    }

    /// Writes an MTU probe into the empty `buf`, or returns `None` if none is due
    fn write_mtu_probe(&mut self, now: Instant, buf: &mut Vec<u8>) -> Option<()> {
        let space_id = SpaceId::Data;
        let window = self
            .path
            .congestion
            .window()
            .saturating_sub(self.path.in_flight.bytes);
        let probe_size = self.path.mtud.poll_transmit(
            now,
            self.packet_number_filter.peek(&self.spaces[space_id]),
            window,
        )?;

        let buf_capacity = probe_size as usize;
        buf.reserve(buf_capacity);

        let mut builder = PacketBuilder::new(
            &PacketStart {
                now,
                space_id,
                dst_cid: self.rem_cids.active(),
                buffer_capacity: buf_capacity,
                datagram_start: 0,
                ack_eliciting: true,
            },
            buf,
            self,
        )?;

        // We implement MTU probes as ping packets padded up to the probe size
        buf.write(frame::FrameType::PING);
        self.stats.frame_tx.ping += 1;

        // If supported by the peer, we want no delays to the probe's ACK
        if self.peer_supports_ack_frequency() {
            buf.write(frame::FrameType::IMMEDIATE_ACK);
            self.stats.frame_tx.immediate_ack += 1;
        }

        builder.pad_to(probe_size);
        let sent_frames = SentFrames {
            non_retransmits: true,
            ..SentFrames::default()
        };
        builder.finish_and_track(now, self, Some(sent_frames), buf);

        self.stats.path.sent_plpmtud_probes += 1;
        trace!(?probe_size, "writing MTUD probe");
        Some(())
    }

    /// Indicate what types of frames are ready to send for the given space
    fn space_can_send(&self, space_id: SpaceId, frame_space_1rtt: usize) -> SendableFrames {
        if self.spaces[space_id].crypto.is_none()
            && (space_id != SpaceId::Data
                || self.zero_rtt_crypto.is_none()
                || self.side.is_server())
        {
            // No keys available for this space
            return SendableFrames::empty();
        }
        let mut can_send = self.spaces[space_id].can_send(&self.streams);
        if space_id == SpaceId::Data {
            can_send.other |= self.can_send_1rtt(frame_space_1rtt);
        }
        can_send
    }

    /// Whether we have 1-RTT data to send
    ///
    /// See also `self.space(SpaceId::Data).can_send()`
    fn can_send_1rtt(&self, max_size: usize) -> bool {
        self.streams.can_send_stream_data()
            || self.path.is_challenge_pending()
            || self
                .prev_path
                .as_ref()
                .is_some_and(|(_, x)| x.is_challenge_pending())
            || !self.path_responses.is_empty()
            || self.datagrams.outgoing.can_send_1rtt(max_size)
    }

    /// The delay to wait after sending an ACK before bundling the next one.
    ///
    /// This delay prevents waste of peer's resources with processing bundled
    /// ACKs unnecessarily frequently.
    ///
    /// If we receive an ack-eliciting packet while this delay is still pending,
    /// `next_bundled_ack_time` is reset to `now`, which means this delay will be ignored.
    /// So this delay only matters when we keep sending but stop receiving ack-eliciting
    /// packets for a while.
    ///
    /// This should be at least `RTT + peer's max_ack_delay`: since a bundled ACK frame rides
    /// along with an ack-eliciting frame, the packet carrying it is itself ack-eliciting.
    /// We should give the peer enough time to acknowledge it.
    /// Otherwise, we risk bundling another ACK before the peer has even had a chance
    /// to acknowledge the previous one, which is a waste of remote peer's resources.
    fn next_bundled_ack_delay(&self) -> Duration {
        self.path.rtt.get() + self.ack_frequency.peer_max_ack_delay + TIMER_GRANULARITY
    }

    /// The space that the smallest datagram needs, with its cryptographic tag
    const fn min_datagram_space(&self) -> usize {
        if self.state.is_established() {
            MIN_1RTT_DATAGRAM_SPACE
        } else {
            MIN_PACKET_SPACE + TAG_LEN
        }
    }

    /// Whether not even the smallest datagram may go to the address of the current path
    pub(super) fn anti_amplification_blocked(&self) -> bool {
        self.path.amplification_budget() < from_usize(self.min_datagram_space())
    }

    /// Size of non-frame data for a 1-RTT packet
    ///
    /// Quantifies space consumed by the QUIC header and AEAD tag. All other bytes in a packet are
    /// frames. Changes if the length of the remote connection ID changes, which is expected to be
    /// rare. If `pn` is specified, may additionally change unpredictably due to variations in
    /// latency and packet loss.
    pub(super) fn predict_1rtt_overhead(&self, pn: Option<u64>) -> usize {
        // Without a number, the upper bound
        let pn_len = pn.map_or(MAX_PACKET_NUMBER_LEN, |pn| {
            let largest_acked = self.spaces[SpaceId::Data].largest_acked_packet;
            PacketNumber::new(pn, largest_acked.unwrap_or(0)).len()
        });

        // 1 byte for flags
        1 + self.rem_cids.active().len() + pn_len + self.tag_len_1rtt()
    }
}

/// The datagrams that [`Connection::poll_transmit`] writes into one buffer
///
/// All of them but the last one have the same size, so that the kernel or the network card can
/// split the buffer (generic segmentation offload, GSO).
struct Batch {
    content: BatchContent,
    /// The most datagrams that the caller wants
    max_datagrams: usize,
    num_datagrams: usize,
    /// Size that the path allows for a datagram
    max_datagram_size: u16,
    /// Size to which some datagrams are padded, and which those with loss probes do not exceed
    min_mtu: u16,
    /// Size of each datagram but the last: that of the first one, or `max_datagram_size` until the
    /// first one is finished
    segment_size: usize,
    /// Length up to which the buffer may be filled, which can be less than its capacity
    buf_capacity: usize,
    /// Whether to fill every datagram up to `segment_size`
    pad_to_segment_size: bool,
    /// Whether congestion control or pacing held something back
    is_congestion_blocked: bool,
    datagram: OpenDatagram,
    /// The last packet, which other packets or padding can still follow
    packet: Option<OpenPacket>,
}

impl Batch {
    fn new(
        content: BatchContent,
        max_datagrams: usize,
        max_datagram_size: u16,
        min_mtu: u16,
    ) -> Self {
        Self {
            content,
            max_datagrams,
            num_datagrams: 0,
            max_datagram_size,
            // The peer's maximum UDP payload size can reduce the path MTU below our configured
            // minimum
            min_mtu: Ord::min(min_mtu, max_datagram_size),
            segment_size: usize::from(max_datagram_size),
            buf_capacity: 0,
            pad_to_segment_size: false,
            is_congestion_blocked: false,
            datagram: OpenDatagram {
                start: 0,
                can_coalesce: true,
                pad_to_min_mtu: false,
            },
            packet: None,
        }
    }

    /// Whether another packet can go into the current datagram
    fn has_room_for_packet(&self, buf: &[u8], tag_len: usize) -> bool {
        // The last packet is not finished, so `buf.len()` is not the end of the data
        let buf_end = self.packet.as_ref().map_or(buf.len(), |packet| {
            buf.len().max(packet.builder.min_size) + packet.builder.tag_len
        });
        self.datagram.can_coalesce && self.buf_capacity - buf_end >= MIN_PACKET_SPACE + tag_len
    }
}

/// What a [`Batch`] is for
#[derive(Clone, Copy, PartialEq, Eq)]
enum BatchContent {
    /// The connection is closed, and the peer is to know it
    Close,
    Data,
    /// Data, but an MTU probe waits for room in the congestion window and comes before new data
    DataAfterMtuProbe,
}

/// The last datagram of a [`Batch`]
struct OpenDatagram {
    /// Position of its first byte in the buffer. With several packets in the datagram, this is
    /// before the start of the last one.
    start: usize,
    /// Whether another packet can follow. A packet with a short header is always the last one.
    can_coalesce: bool,
    pad_to_min_mtu: bool,
}

/// A packet that is not encrypted yet
struct OpenPacket {
    builder: PacketBuilder,
    /// What to remember about the packet. `None` for those that close the connection.
    sent: Option<SentFrames>,
}

/// How [`Connection::poll_transmit`] goes on
enum Step {
    /// With another packet of the same space
    SameSpace,
    NextSpace,
    /// With the end of the batch
    FinishBatch,
    /// Not at all
    Return(Option<Transmit>),
}

/// The two bytes that long headers have for the length can't express more
const MAX_LONG_HEADER_DATAGRAM_SIZE: u16 = (1 << 14) - 1;

/// Minimal remaining size to allow packet coalescing, excluding cryptographic tag
///
/// This must be at least as large as the header for a well-formed empty packet to be coalesced,
/// plus some space for frames. We only care about handshake headers because short header packets
/// necessarily have smaller headers, and initial packets are only ever the first packet in a
/// datagram (because we coalesce in ascending packet space order and the only reason to split a
/// packet is when packet space changes).
const MIN_PACKET_SPACE: usize = MAX_HANDSHAKE_OR_0RTT_HEADER_SIZE + 32;

/// Length of the cryptographic tag of a packet, which is the same for all cipher suites of QUIC (RFC
/// 9001 section 5.3)
pub(super) const TAG_LEN: usize = 16;

/// The space that a datagram with a 1-RTT packet needs: flags, connection ID, packet number and
/// tag, a `PATH_CHALLENGE` and a short ACK
const MIN_1RTT_DATAGRAM_SPACE: usize = 1
    + MAX_CID_SIZE
    + MAX_PACKET_NUMBER_LEN
    + TAG_LEN
    + frame::ONE_FIELD_SIZE_BOUND
    + SHORT_ACK_SIZE;

/// The size of an ACK frame with one range and short numbers
const SHORT_ACK_SIZE: usize = 11;

/// Largest amount of space that could be occupied by a Handshake or 0-RTT packet's header
///
/// Excludes packet-type-specific fields such as packet number or Initial token
// https://www.rfc-editor.org/rfc/rfc9000.html#name-0-rtt: flags + version + dcid len + dcid +
// scid len + scid + length + pn
const MAX_HANDSHAKE_OR_0RTT_HEADER_SIZE: usize = 1
    + 4
    + 1
    + MAX_CID_SIZE
    + 1
    + MAX_CID_SIZE
    + VarInt::from_u32(u16::MAX as u32).size()
    + MAX_PACKET_NUMBER_LEN;
