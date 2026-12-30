//! From a datagram to the frames in its packets

use std::{cmp, mem, net::SocketAddr};

use bytes::BytesMut;
use tracing::{debug, trace, trace_span, warn};

use super::{
    Connection, Event,
    error::ConnectionError,
    packet_crypto::{self, DecryptError, Unprotected},
    side::ConnectionSide,
    state::{State, StateBefore},
    timer::Timer,
};
use crate::{
    Frame, Instant, MAX_STREAM_COUNT, MIN_INITIAL_SIZE, TransportError,
    frame::{self, NewToken},
    packet::{
        FixedLengthConnectionIdParser, Header, InitialHeader, LongType, Packet, PartialDecode,
        SpaceId,
    },
    shared::{Arrival, ConnectionId, EcnCodepoint, EndpointEventInner},
};

impl Connection {
    pub(super) fn on_packet_authenticated(
        &mut self,
        now: Instant,
        header: &Header,
        ecn: Option<EcnCodepoint>,
        packet: u64,
    ) {
        let space_id = header.space();
        self.total_authed_packets += 1;
        self.reset_keep_alive(now);
        self.reset_idle_timeout(now, space_id);
        self.permit_idle_reset = true;
        self.receiving_ecn |= ecn.is_some();
        if let Some(codepoint) = ecn {
            let space = &mut self.spaces[space_id];
            space.ecn_counters += codepoint;

            if codepoint.is_ce() {
                space.pending_acks.set_immediate_ack_required();
            }
        }

        if self.side.is_server() {
            if self.spaces[SpaceId::Initial].crypto.is_some() && space_id == SpaceId::Handshake {
                // A server stops sending and processing Initial packets when it receives its first Handshake packet.
                self.discard_space(now, SpaceId::Initial);
            }
            if self.zero_rtt_crypto.is_some()
                && header.is_1rtt()
                && self.timers.get(Timer::KeyDiscard).is_none()
            {
                // Discard 0-RTT keys soon after receiving the first 1-RTT packet
                self.set_key_discard_timer(now, space_id);
            }
        }
        let space = &mut self.spaces[space_id];
        space.pending_acks.insert_one(packet, now);
        if packet >= space.rx_packet {
            space.rx_packet = packet;
            // Update outgoing spin bit, inverting iff we're the client
            self.spin = self.side.is_client() ^ matches!(header, Header::Short { spin: true, .. });
        }
    }

    pub(super) fn reset_idle_timeout(&mut self, now: Instant, space: SpaceId) {
        let Some(timeout) = self.idle_timeout else {
            return;
        };
        if self.state.is_closed() {
            self.timers.stop(Timer::Idle);
            return;
        }
        let duration = cmp::max(timeout, 3 * self.pto(space));
        self.timers.set(Timer::Idle, now + duration);
    }

    pub(super) fn reset_keep_alive(&mut self, now: Instant) {
        if let Some(interval) = self.config.keep_alive_interval
            && self.state.is_established()
        {
            self.timers.set(Timer::KeepAlive, now + interval);
        }
    }

    /// Handles the packets after the first one, which had the connection ID `dst_cid`
    pub(super) fn handle_coalesced(
        &mut self,
        arrival: Arrival,
        dst_cid: ConnectionId,
        data: BytesMut,
    ) {
        let mut remaining = Some(data);
        while let Some(data) = remaining {
            match PartialDecode::new(
                data,
                &FixedLengthConnectionIdParser::new(self.local_cid_state.cid_len()),
                &[self.version],
                self.endpoint_config.grease_quic_bit,
            ) {
                Ok((partial_decode, rest)) => {
                    remaining = rest;
                    if *partial_decode.dst_cid() != dst_cid {
                        debug!("discarding coalesced packet with another connection ID");
                        continue;
                    }
                    self.handle_decode(arrival, partial_decode);
                }
                Err(e) => {
                    trace!("malformed header: {}", e);
                    return;
                }
            }
        }
    }

    pub(super) fn handle_decode(&mut self, arrival: Arrival, partial_decode: PartialDecode) {
        if self.side.is_server()
            && partial_decode.is_initial()
            && arrival.datagram_len < usize::from(MIN_INITIAL_SIZE)
        {
            debug!("discarding Initial packet in a small datagram");
            return;
        }
        if self.side.is_client() && partial_decode.is_0rtt() {
            debug!("discarding 0-RTT packet that a server can't send");
            return;
        }
        // RFC 9000 section 5.2.1: a client may keep packets that overtook the ones with their keys
        if self.side.is_client()
            && !self.has_reached(&partial_decode)
            && self.undecryptable.len() < MAX_UNDECRYPTABLE_PACKETS
        {
            trace!("keeping packet that arrived before its keys");
            self.undecryptable.push((arrival, partial_decode));
            return;
        }
        self.unprotect_and_handle(arrival, partial_decode);

        // That packet may have brought the keys
        while let Some(index) = self
            .undecryptable
            .iter()
            .position(|(_, packet)| self.has_reached(packet))
        {
            let (kept, packet) = self.undecryptable.remove(index);
            let arrival = Arrival {
                now: arrival.now,
                ..kept
            };
            self.unprotect_and_handle(arrival, packet);
        }
    }

    /// Whether the connection has got as far as the packet number space of `packet`
    fn has_reached(&self, packet: &PartialDecode) -> bool {
        packet
            .space()
            .is_none_or(|space| space <= self.highest_space)
    }

    fn unprotect_and_handle(&mut self, arrival: Arrival, partial_decode: PartialDecode) {
        if let Some(unprotected) = packet_crypto::unprotect_header(
            partial_decode,
            &self.spaces,
            self.zero_rtt_crypto.as_ref(),
            self.peer_params.stateless_reset_token,
        ) {
            self.handle_packet(arrival, unprotected);
        }
    }

    fn handle_packet(&mut self, arrival: Arrival, unprotected: Unprotected) {
        let Arrival {
            now, remote, ecn, ..
        } = arrival;
        self.stats.udp_rx.ios += 1;
        if let Unprotected::Packet(ref packet) = unprotected {
            trace!(
                "got {:?} packet ({} bytes) from {} using id {}",
                packet.header.space(),
                packet.payload.len() + packet.header_data.len(),
                remote,
                packet.header.dst_cid(),
            );
        }

        if self.is_handshaking() && remote != self.path.remote {
            debug!("discarding packet with unexpected remote during handshake");
            return;
        }

        let before = StateBefore::of(&self.state);

        let result = match unprotected {
            Unprotected::StatelessReset => {
                debug!("got stateless reset");
                Err(ConnectionError::Reset)
            }
            Unprotected::Packet(mut packet) => match self.decrypt_packet(now, &mut packet) {
                Err(DecryptError::Illegal(e)) => {
                    warn!("illegal packet: {}", e);
                    Err(e.into())
                }
                Err(DecryptError::Unauthentic) => {
                    debug!("failed to authenticate packet");
                    self.authentication_failures += 1;
                    let is_over_limit = self.spaces[self.highest_space]
                        .crypto
                        .as_ref()
                        .is_some_and(|keys| {
                            self.authentication_failures > keys.packet.local.integrity_limit()
                        });
                    if !is_over_limit {
                        return;
                    }
                    Err(TransportError::AEAD_LIMIT_REACHED("integrity limit violated").into())
                }
                Ok(number) => {
                    let span = if let Some(pn) = number {
                        trace_span!("recv", space = ?packet.header.space(), pn)
                    } else {
                        trace_span!("recv", space = ?packet.header.space())
                    };
                    let _guard = span.enter();

                    if self.discards(&packet.header, number) {
                        return;
                    }
                    if self.state.is_handshake() && packet.header.is_short() {
                        self.keep_early_packet(EarlyPacket {
                            remote,
                            ecn,
                            number,
                            packet,
                        });
                        return;
                    }

                    self.process_authenticated_packet(now, remote, ecn, number, packet)
                }
            },
        };
        self.finish_packet(now, remote, result, before);

        if !self.state.is_handshake() {
            self.process_early_packets(now);
        }
    }

    fn process_authenticated_packet(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        ecn: Option<EcnCodepoint>,
        number: Option<u64>,
        packet: Packet,
    ) -> Result<(), ConnectionError> {
        if !self.state.is_closed()
            && let Some(number) = number
        {
            self.on_packet_authenticated(now, &packet.header, ecn, number);
        }
        self.process_decrypted_packet(now, remote, number, packet)
    }

    /// Keeps a 1-RTT packet that overtook the last handshake packet of the client
    ///
    /// A server has the keys for it, but may use its content only after the handshake (RFC 9001
    /// section 5.7).
    fn keep_early_packet(&mut self, packet: EarlyPacket) {
        if self.early_1rtt.len() < MAX_EARLY_1RTT_PACKETS {
            trace!("keeping short packet during handshake");
            self.early_1rtt.push(packet);
        } else {
            trace!("dropping short packet during handshake");
        }
    }

    fn process_early_packets(&mut self, now: Instant) {
        for early in mem::take(&mut self.early_1rtt) {
            if self.state.is_closed() {
                return;
            }
            let _guard = trace_span!("recv", space = ?SpaceId::Data, pn = early.number).entered();
            trace!("processing packet kept during handshake");
            let before = StateBefore::of(&self.state);
            let result = self.process_authenticated_packet(
                now,
                early.remote,
                early.ecn,
                early.number,
                early.packet,
            );
            self.finish_packet(now, early.remote, result, before);
        }
    }

    /// Changes the state of the connection according to the `result` of a packet
    pub(super) fn finish_packet(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        result: Result<(), ConnectionError>,
        before: StateBefore,
    ) {
        // State transitions for error cases
        if matches!(result, Err(ConnectionError::Reset))
            && matches!(self.state, State::Draining | State::Drained)
        {
            // The reason why the peer closed the connection is known already
            self.state = State::Drained;
        } else if let Err(conn_err) = result {
            self.error = Some(conn_err.clone());
            self.state = State::after_error(conn_err);
        }

        if before == StateBefore::Open && self.state.is_closed() {
            self.close_common();
            if !self.state.is_drained() {
                self.set_close_timer(now);
            }
        }
        if before != StateBefore::Drained && self.state.is_drained() {
            self.endpoint_events.push_back(EndpointEventInner::Drained);
            // Close timer may have been started previously, e.g. if we sent a close and got a
            // stateless reset in response
            self.timers.stop(Timer::Close);
        }

        // Transmit CONNECTION_CLOSE if necessary
        if let State::Closed(_) = self.state {
            self.close = remote == self.path.remote;
        }
    }

    /// Whether a packet with this header is of no use, although its protection is right
    pub(super) fn discards(&mut self, header: &Header, number: Option<u64>) -> bool {
        if !header.is_protected() && (self.side.is_server() || !self.state.is_handshake()) {
            // Anybody can send these, so they say nothing about the peer
            debug!("discarding unexpected packet without protection");
            return true;
        }
        let is_duplicate = |number| self.spaces[header.space()].dedup.insert(number);
        if number.is_some_and(is_duplicate) {
            debug!("discarding possible duplicate packet");
            return true;
        }

        if let Header::Initial(InitialHeader { token, .. }) = header
            && self.side.is_client()
            && !token.is_empty()
        {
            debug!("discarding Initial packet of a server with a token");
            return true;
        }
        if let Header::Initial(InitialHeader { token, .. }) = header
            && let State::Handshake(ref hs) = self.state
            && self.side.is_server()
            && token != &hs.expected_token
        {
            // Clients must send the same retry token in every Initial. Initial
            // packets can be spoofed, so we discard rather than killing the
            // connection.
            warn!("discarding Initial with invalid retry token");
            return true;
        }
        false
    }

    pub(super) fn process_decrypted_packet(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        number: Option<u64>,
        packet: Packet,
    ) -> Result<(), ConnectionError> {
        match self.state {
            State::Established => {
                if packet.header.space() == SpaceId::Data
                    && let Some(number) = number
                {
                    self.process_payload(now, remote, number, packet)?;
                } else {
                    self.process_early_payload(now, packet)?;
                }
                return Ok(());
            }
            State::Closed(_) => {
                for result in frame::Iter::new(packet.payload.freeze())? {
                    let frame = match result {
                        Ok(frame) => frame,
                        Err(err) => {
                            debug!("frame decoding error: {err:?}");
                            continue;
                        }
                    };

                    if matches!(frame, Frame::Padding) {
                        continue;
                    }

                    self.stats.frame_rx.record(&frame);

                    if let Frame::Close(_) = frame {
                        trace!("draining");
                        self.state = State::Draining;
                        break;
                    }
                }
                return Ok(());
            }
            State::Draining | State::Drained => return Ok(()),
            State::Handshake(_) => {}
        }

        match packet.header {
            Header::Retry {
                src_cid: rem_cid, ..
            } => {
                self.process_retry(now, rem_cid, packet);
                Ok(())
            }
            Header::Long {
                ty: LongType::Handshake,
                src_cid: rem_cid,
                ..
            } => self.process_handshake_packet(now, rem_cid, packet),
            Header::Initial(InitialHeader {
                src_cid: rem_cid, ..
            }) => self.process_initial_packet(now, rem_cid, packet),
            Header::Long {
                ty: LongType::ZeroRtt,
                ..
            } => {
                if let Some(number) = number {
                    self.process_payload(now, remote, number, packet)?;
                }
                Ok(())
            }
            Header::VersionNegotiate { src_cid, .. } => {
                if self.total_authed_packets > 0
                    || self.retry_src_cid.is_some()
                    || src_cid != self.initial_dst_cid
                {
                    trace!("discarding late or forged Version Negotiation");
                    return Ok(());
                }
                let supported =
                    packet
                        .payload
                        .chunks(4)
                        .any(|version| match <[u8; 4]>::try_from(version) {
                            Ok(version) => self.version == u32::from_be_bytes(version),
                            Err(_) => false,
                        });
                if supported {
                    return Ok(());
                }
                debug!("remote doesn't support our version");
                Err(ConnectionError::VersionMismatch)
            }
            // `handle_packet` discards them during the handshake
            Header::Short { .. } => Ok(()),
        }
    }

    fn process_payload(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        number: u64,
        packet: Packet,
    ) -> Result<(), TransportError> {
        let payload = packet.payload.freeze();
        let mut is_probing_packet = true;
        let mut close = None;
        let payload_len = payload.len();
        let mut ack_eliciting = false;
        for result in frame::Iter::new(payload)? {
            let frame = result?;
            if matches!(frame, Frame::Padding) {
                continue;
            }
            let _guard = trace_span!("frame", ty = %frame.ty()).entered();

            self.stats.frame_rx.record(&frame);
            trace_frame(&frame);

            if packet.header.is_0rtt() && !frame.is_allowed_in_0rtt() {
                return Err(TransportError::PROTOCOL_VIOLATION(
                    "illegal frame type in 0-RTT",
                ));
            }
            ack_eliciting |= frame.is_ack_eliciting();

            // Check whether this could be a probing packet
            is_probing_packet &= matches!(
                frame,
                Frame::PathChallenge(_) | Frame::PathResponse(_) | Frame::NewConnectionId(_)
            );
            if let Frame::Close(reason) = frame {
                close = Some(reason);
            } else {
                self.process_frame(now, remote, number, payload_len, frame)?;
            }
        }

        let space = &mut self.spaces[SpaceId::Data];
        if space
            .pending_acks
            .packet_received(now, number, ack_eliciting, &space.dedup)
        {
            self.timers
                .set(Timer::MaxAckDelay, now + self.ack_frequency.max_ack_delay);
            self.next_bundled_ack_time = Some(now);
        }

        // Issue stream ID credit due to ACKs of outgoing finish/resets and incoming finish/resets
        // on stopped streams. Incoming finishes/resets on open streams are not handled here as they
        // are only freed, and hence only issue credit, once the application has been notified
        // during a read on the stream.
        let pending = &mut self.spaces[SpaceId::Data].pending;
        self.streams.queue_max_stream_id(pending);

        if let Some(reason) = close {
            self.error = Some(reason.into());
            self.state = State::Draining;
            self.close = true;
        }

        if remote != self.path.remote
            && !is_probing_packet
            && number == self.spaces[SpaceId::Data].rx_packet
        {
            debug_assert!(
                self.side.remote_may_migrate(),
                "migration-initiating packets should have been dropped immediately"
            );
            self.migrate(now, remote);
            // Break linkability, if possible
            self.update_rem_cid();
            self.spin = false;
        }

        Ok(())
    }

    /// Processes one frame of a 0-RTT or 1-RTT packet
    fn process_frame(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        number: u64,
        payload_len: usize,
        frame: Frame,
    ) -> Result<(), TransportError> {
        match frame {
            Frame::Crypto(frame) => {
                self.read_crypto(SpaceId::Data, &frame, payload_len)?;
            }
            Frame::Stream(frame) => {
                if self.streams.received(frame, payload_len)?.should_transmit() {
                    self.spaces[SpaceId::Data].pending.max_data = true;
                }
            }
            Frame::Ack(ack) => {
                self.on_ack_received(now, SpaceId::Data, &ack)?;
            }
            Frame::Padding | Frame::Ping | Frame::Close(_) => {}
            Frame::PathChallenge(token) => {
                self.process_path_challenge(number, payload_len, token, remote);
            }
            Frame::PathResponse(token) => {
                self.process_path_response(now, token, remote);
            }
            Frame::MaxData(bytes) => {
                self.streams.received_max_data(bytes);
            }
            Frame::MaxStreamData { id, offset } => {
                self.streams.received_max_stream_data(id, offset)?;
            }
            Frame::MaxStreams { dir, count } => {
                self.streams.received_max_streams(dir, count)?;
            }
            Frame::ResetStream(frame) => {
                if self.streams.received_reset(frame)?.should_transmit() {
                    self.spaces[SpaceId::Data].pending.max_data = true;
                }
            }
            Frame::ResetStreamAt(frame) => {
                if self.streams.received_reset(frame)?.should_transmit() {
                    self.spaces[SpaceId::Data].pending.max_data = true;
                }
            }
            Frame::DataBlocked { offset } => {
                debug!(offset, "peer claims to be blocked at connection level");
            }
            Frame::StreamDataBlocked { id, offset } => {
                self.streams.received_stream_data_blocked(id, offset)?;
            }
            Frame::StreamsBlocked { dir, limit } => {
                if limit > MAX_STREAM_COUNT {
                    return Err(TransportError::FRAME_ENCODING_ERROR(
                        "unrepresentable stream limit",
                    ));
                }
                debug!(
                    "peer claims to be blocked opening more than {} {} streams",
                    limit, dir
                );
            }
            Frame::StopSending(frame::StopSending { id, error_code }) => {
                let reset = self.streams.received_stop_sending(id, error_code)?;
                self.spaces[SpaceId::Data]
                    .pending
                    .reset_stream
                    .extend(reset);
            }
            Frame::RetireConnectionId { sequence } => {
                self.process_retire_connection_id(now, sequence)?;
            }
            Frame::NewConnectionId(frame) => {
                self.process_new_connection_id(frame)?;
            }
            Frame::NewToken(frame) => {
                self.process_new_token(frame)?;
            }
            Frame::Datagram(datagram) => {
                if self
                    .datagrams
                    .received(datagram, self.config.datagram_receive_buffer_size)?
                {
                    self.events.push_back(Event::DatagramReceived);
                }
            }
            Frame::AckFrequency(ack_frequency) => {
                self.process_ack_frequency(&ack_frequency)?;
            }
            Frame::ImmediateAck => {
                // This frame can only be sent in the Data space
                self.spaces[SpaceId::Data]
                    .pending_acks
                    .set_immediate_ack_required();
            }
            Frame::HandshakeDone => {
                if self.side.is_server() {
                    return Err(TransportError::PROTOCOL_VIOLATION(
                        "client sent HANDSHAKE_DONE",
                    ));
                }
                if self.spaces[SpaceId::Handshake].crypto.is_some() {
                    self.discard_space(now, SpaceId::Handshake);
                }
            }
        }
        Ok(())
    }

    /// The server gave a token for the next connection
    fn process_new_token(&self, NewToken { token }: NewToken) -> Result<(), TransportError> {
        let ConnectionSide::Client {
            token_store,
            server_name,
            ..
        } = &self.side
        else {
            return Err(TransportError::PROTOCOL_VIOLATION("client sent NEW_TOKEN"));
        };
        if token.is_empty() {
            return Err(TransportError::FRAME_ENCODING_ERROR("empty token"));
        }
        trace!("got new token");
        token_store.insert(server_name, token);
        Ok(())
    }

    /// The peer says how often it wants acknowledgments
    fn process_ack_frequency(
        &mut self,
        ack_frequency: &frame::AckFrequency,
    ) -> Result<(), TransportError> {
        // This frame can only be sent in the Data space
        let space = &mut self.spaces[SpaceId::Data];

        if !self
            .ack_frequency
            .ack_frequency_received(ack_frequency, &mut space.pending_acks)?
        {
            // The AckFrequency frame is stale (we have already received a more recent one)
            return Ok(());
        }

        // Our `max_ack_delay` has been updated, so we may need to adjust its associated
        // timeout
        if let Some(timeout) = space
            .pending_acks
            .max_ack_delay_timeout(self.ack_frequency.max_ack_delay)
        {
            self.timers.set(Timer::MaxAckDelay, timeout);
        }
        Ok(())
    }
}

/// Logs a frame, but not the payload that it carries
fn trace_frame(frame: &Frame) {
    if let Frame::Crypto(f) = frame {
        trace!(offset = f.offset, len = f.data.len(), "got crypto frame");
    } else if let Frame::Stream(f) = frame {
        trace!(id = %f.id, offset = f.offset, len = f.data.len(), fin = f.fin, "got stream frame");
    } else if let Frame::Datagram(f) = frame {
        trace!(len = f.data.len(), "got datagram frame");
    } else {
        trace!("got frame {:?}", frame);
    }
}

/// An authenticated 1-RTT packet that arrived before the end of the handshake
pub(super) struct EarlyPacket {
    remote: SocketAddr,
    ecn: Option<EcnCodepoint>,
    number: Option<u64>,
    packet: Packet,
}

/// How many [`EarlyPacket`]s a connection keeps
const MAX_EARLY_1RTT_PACKETS: usize = 16;

/// How many packets a client keeps until it has their keys
const MAX_UNDECRYPTABLE_PACKETS: usize = 4;
