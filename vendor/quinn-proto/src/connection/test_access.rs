//! What the tests look at, or change, inside a connection

use bytes::BytesMut;

use super::{
    Connection,
    packet_builder::{PacketBuilder, PacketStart},
    packet_crypto,
    timer::Timer,
};
use crate::{
    Instant,
    packet::SpaceId,
    shared::{ConnectionEvent, ConnectionEventInner, DatagramConnectionEvent, EndpointEventInner},
};

impl Connection {
    /// Decodes a packet, returning its decrypted payload, so it can be inspected in tests
    pub(crate) fn decode_packet(&self, event: &ConnectionEvent) -> Option<Vec<u8>> {
        let ConnectionEventInner::Datagram(DatagramConnectionEvent {
            first_decode,
            remaining,
            ..
        }) = &event.0
        else {
            return None;
        };

        assert!(
            remaining.is_none(),
            "Packets should never be coalesced in tests"
        );

        let unprotected = packet_crypto::unprotect_header(
            first_decode.clone(),
            &self.spaces,
            self.zero_rtt_crypto.as_ref(),
            self.peer_params.stateless_reset_token,
        )?;

        let packet_crypto::Unprotected::Packet(mut packet) = unprotected else {
            return None;
        };
        packet_crypto::decrypt_packet_body(
            &mut packet,
            &self.spaces,
            self.zero_rtt_crypto.as_ref(),
            self.key_phase,
            self.prev_crypto.as_ref(),
            self.next_crypto.as_ref(),
        )
        .ok()?;

        Some(packet.payload.to_vec())
    }

    /// The number of bytes of packets containing retransmittable frames that have not been
    /// acknowledged or declared lost.
    pub(crate) const fn bytes_in_flight(&self) -> u64 {
        self.path.in_flight.bytes
    }

    /// Builds a datagram with one packet that holds `frames`, whatever they are
    pub(crate) fn encode_packet(
        &mut self,
        now: Instant,
        space_id: SpaceId,
        frames: &[u8],
        size: u16,
    ) -> BytesMut {
        let mut buf = Vec::new();
        let mut builder = PacketBuilder::new(
            &PacketStart {
                now,
                space_id,
                dst_cid: self.rem_cids.active(),
                buffer_capacity: 1452,
                datagram_start: 0,
                ack_eliciting: true,
            },
            &mut buf,
            self,
        )
        .unwrap();
        buf.extend_from_slice(frames);
        builder.pad_to(size);
        builder.finish(self, &mut buf);
        buf.as_slice().into()
    }

    /// The number of the packet that was sent last with 1-RTT or 0-RTT keys
    pub(crate) const fn last_packet_number(&self) -> u64 {
        self.spaces.data.next_packet_number - 1
    }

    pub(crate) fn has_loss_detection_timer(&self) -> bool {
        self.timers.get(Timer::LossDetection).is_some()
    }

    pub(crate) const fn queued_connection_ids(&self) -> usize {
        self.spaces.data.pending.new_cids.len()
    }

    /// Pretends that `count` packets were sent with the current keys
    pub(crate) const fn set_sent_with_keys(&mut self, count: u64) {
        self.spaces.data.sent_with_keys = count;
    }

    pub(crate) const fn key_phase(&self) -> bool {
        self.key_phase
    }

    /// Number of bytes worth of non-ack-only packets that may be sent
    pub(crate) fn congestion_window(&self) -> u64 {
        self.path
            .congestion
            .window()
            .saturating_sub(self.path.in_flight.bytes)
    }

    /// How much received stream data still lacks its flow control credit, and how much is held to
    /// be sent
    pub(crate) const fn unsettled_stream_data(&self) -> (u64, u64) {
        self.streams.unsettled()
    }

    /// Whether no timers but keepalive, idle, rtt, pushnewcid, and key discard are running
    pub(crate) fn is_idle(&self) -> bool {
        Timer::VALUES
            .iter()
            .filter(|&&t| !matches!(t, Timer::KeepAlive | Timer::PushNewCid | Timer::KeyDiscard))
            .filter_map(|&t| Some((t, self.timers.get(t)?)))
            .min_by_key(|&(_, time)| time)
            .is_none_or(|(timer, _)| timer == Timer::Idle)
    }

    /// Whether explicit congestion notification is in use on outgoing packets.
    pub(crate) const fn using_ecn(&self) -> bool {
        self.path.sending_ecn
    }

    /// The number of received bytes in the current path
    pub(crate) const fn total_recvd(&self) -> u64 {
        self.path.total_recvd
    }

    pub(crate) fn active_local_cid_seq(&self) -> (u64, u64) {
        self.local_cid_state.active_seq()
    }

    /// Instruct the peer to replace previously issued CIDs by sending a `NEW_CONNECTION_ID` frame
    /// with updated `retire_prior_to` field set to that value
    pub(crate) fn rotate_local_cid(&mut self, retire_prior_to: u64, now: Instant) {
        let count = self.local_cid_state.assign_retire_seq(retire_prior_to);
        self.endpoint_events
            .push_back(EndpointEventInner::NeedIdentifiers { now, count });
    }

    /// Check the current active remote CID sequence
    pub(crate) const fn active_rem_cid_seq(&self) -> u64 {
        self.rem_cids.active_seq()
    }

    /// Returns the detected maximum udp payload size for the current path
    pub(crate) const fn path_mtu(&self) -> u16 {
        self.path.current_mtu()
    }
}
