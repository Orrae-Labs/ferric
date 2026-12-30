//! The handshake: TLS messages, transport parameters, Retry, and the packets of the handshake

use std::{cmp, mem};

use bytes::{Bytes, BytesMut};
use tracing::{debug, error, trace, trace_span, warn};

use super::{
    Connection, Event,
    error::ConnectionError,
    get_max_ack_delay,
    packet_crypto::ZeroRttCrypto,
    side::ConnectionSide,
    spaces::{PacketSpace, Retransmits},
    state::{State, StateBefore},
};
use crate::{
    Duration, Frame, Instant, TransportError, TransportErrorCode, VarInt,
    cast::from_usize,
    crypto::RETRY_TAG_LEN,
    frame::{self, NewConnectionId},
    packet::{InitialPacket, Packet, SpaceId},
    shared::{Arrival, ConnectionId, EndpointEventInner},
    transport_parameters::TransportParameters,
};

impl Connection {
    /// Handle the already-decrypted first packet from the client
    ///
    /// Decrypting the first packet in the `Endpoint` allows stateless packet handling to be more
    /// efficient.
    pub(crate) fn handle_first_packet(
        &mut self,
        arrival: Arrival,
        packet_number: u64,
        packet: InitialPacket,
        remaining: Option<BytesMut>,
    ) -> Result<(), ConnectionError> {
        let span = trace_span!("first recv");
        let _guard = span.enter();
        debug_assert!(self.side.is_server());
        let Arrival {
            now,
            remote,
            ecn,
            datagram_len,
        } = arrival;
        self.path.total_recvd = from_usize(datagram_len);

        // A new connection starts in this state
        if let State::Handshake(state) = &mut self.state {
            state.expected_token = packet.header.token.clone();
        }

        self.on_packet_authenticated(
            now,
            SpaceId::Initial,
            ecn,
            Some(packet_number),
            false,
            false,
        );

        let dst_cid = packet.header.dst_cid;
        self.process_decrypted_packet(now, remote, Some(packet_number), packet.into())?;
        self.finish_packet(now, remote, Ok(()), StateBefore::Open);
        if let Some(data) = remaining {
            self.handle_coalesced(arrival, dst_cid, data);
        }

        Ok(())
    }

    pub(super) fn init_0rtt(&mut self) {
        let Some((header, packet)) = self.crypto.early_crypto() else {
            return;
        };
        if self.side.is_client() {
            let params = match self.crypto.transport_parameters() {
                Ok(Some(params)) => params,
                Ok(None) => {
                    error!("session ticket has no transport parameters");
                    return;
                }
                Err(e) => {
                    error!("session ticket has malformed transport parameters: {}", e);
                    return;
                }
            };
            // Certain values must not be cached
            self.set_peer_params(&TransportParameters {
                initial_src_cid: None,
                original_dst_cid: None,
                preferred_address: None,
                retry_src_cid: None,
                stateless_reset_token: None,
                min_ack_delay: None,
                grease_quic_bit: false,
                ack_delay_exponent: TransportParameters::default().ack_delay_exponent,
                max_ack_delay: TransportParameters::default().max_ack_delay,
                ..params
            });
        }
        trace!("0-RTT enabled");
        self.zero_rtt_enabled = true;
        self.zero_rtt_crypto = Some(ZeroRttCrypto { header, packet });
    }

    pub(super) fn read_crypto(
        &mut self,
        space: SpaceId,
        crypto: &frame::Crypto,
        payload_len: usize,
    ) -> Result<(), TransportError> {
        let expected = if !self.state.is_handshake() {
            SpaceId::Data
        } else if self.highest_space == SpaceId::Initial {
            SpaceId::Initial
        } else {
            // On the server, self.highest_space can be Data after receiving the client's first
            // flight, but we expect Handshake CRYPTO until the handshake is complete.
            SpaceId::Handshake
        };
        // We can't decrypt Handshake packets when highest_space is Initial, CRYPTO frames in 0-RTT
        // packets are illegal, and we don't process 1-RTT packets until the handshake is
        // complete. Therefore, we will never see CRYPTO data from a later-than-expected space.
        debug_assert!(space <= expected, "received out-of-order CRYPTO data");

        let end = crypto.offset + crypto.data.len() as u64;
        if space < expected && end > self.spaces[space].crypto_stream.bytes_read() {
            warn!(
                "received new {:?} CRYPTO data when expecting {:?}",
                space, expected
            );
            return Err(TransportError::PROTOCOL_VIOLATION(
                "new data at unexpected encryption level",
            ));
        }

        let space_id = space;
        let space = &mut self.spaces[space_id];
        let max = end.saturating_sub(space.crypto_stream.bytes_read());
        if max > self.config.crypto_buffer_size as u64 {
            return Err(TransportError::CRYPTO_BUFFER_EXCEEDED(""));
        }

        space
            .crypto_stream
            .insert(crypto.offset, crypto.data.clone(), payload_len)
            .map_err(|_| TransportError::INTERNAL_ERROR("too many gaps in crypto stream buffer"))?;

        while let Some(chunk) = space.crypto_stream.read(usize::MAX) {
            trace!("consumed {} CRYPTO bytes", chunk.bytes.len());
            if self.crypto.read_handshake(space_id, &chunk.bytes)? {
                self.events.push_back(Event::HandshakeDataReady);
            }
        }

        Ok(())
    }

    pub(super) fn write_crypto(&mut self) {
        loop {
            let space = self.highest_space;
            let mut outgoing = Vec::new();
            if let Some(crypto) = self.crypto.write_handshake(&mut outgoing) {
                match space {
                    SpaceId::Initial => {
                        self.upgrade_crypto(SpaceId::Handshake, crypto);
                    }
                    SpaceId::Handshake => {
                        self.upgrade_crypto(SpaceId::Data, crypto);
                    }
                    SpaceId::Data => {
                        error!("ignoring keys from the TLS layer after the handshake");
                    }
                }
            }
            if outgoing.is_empty() {
                if space == self.highest_space {
                    break;
                }
                // Keys updated, check for more data to send
                continue;
            }
            let offset = self.spaces[space].crypto_offset;
            let outgoing = Bytes::from(outgoing);
            if let State::Handshake(ref mut state) = self.state
                && space == SpaceId::Initial
                && offset == 0
                && self.side.is_client()
            {
                state.client_hello = Some(outgoing.clone());
            }
            self.spaces[space].crypto_offset += outgoing.len() as u64;
            trace!("wrote {} {:?} CRYPTO bytes", outgoing.len(), space);
            self.spaces[space].pending.crypto.push_back(frame::Crypto {
                offset,
                data: outgoing,
            });
        }
    }

    /// Starts over with the token of a Retry packet
    pub(super) fn process_retry(&mut self, now: Instant, rem_cid: ConnectionId, packet: Packet) {
        if self.total_authed_packets > 0
            || rem_cid == self.rem_cids.active()
            || packet.payload.len() <= RETRY_TAG_LEN
            || !self.crypto.is_valid_retry(
                &self.rem_cids.active(),
                &packet.header_data,
                &packet.payload,
            )
        {
            trace!("discarding invalid Retry");
            // - After the client has received and processed an Initial or Retry
            //   packet from the server, it MUST discard any subsequent Retry
            //   packets that it receives.
            // - A client MUST discard a Retry packet with a zero-length Retry Token
            //   field.
            // - Clients MUST discard Retry packets that have a Retry Integrity Tag
            //   that cannot be validated
            // - A client MUST discard a Retry packet that contains a Source
            //   Connection ID field that is identical to the Destination
            //   Connection ID field of its Initial packet.
            return;
        }

        trace!("retrying with CID {}", rem_cid);
        let State::Handshake(state) = &mut self.state else {
            return;
        };
        // The first of these packets took it, and later ones are discarded above
        let Some(client_hello) = state.client_hello.take() else {
            return;
        };
        self.retry_src_cid = Some(rem_cid);
        self.rem_cids.update_initial_cid(rem_cid);
        self.rem_handshake_cid = rem_cid;

        let space = &mut self.spaces[SpaceId::Initial];
        if let Some(info) = space.take(0) {
            self.on_packet_acked(now, info);
        }

        self.discard_space(now, SpaceId::Initial); // Make sure we clean up after any retransmitted Initials
        self.spaces[SpaceId::Initial] = PacketSpace {
            crypto: Some(self.crypto.initial_keys(&rem_cid, self.side.side())),
            next_packet_number: self.spaces[SpaceId::Initial].next_packet_number,
            crypto_offset: client_hello.len() as u64,
            ..PacketSpace::new()
        };
        self.spaces[SpaceId::Initial]
            .pending
            .crypto
            .push_back(frame::Crypto {
                offset: 0,
                data: client_hello,
            });

        // Retransmit all 0-RTT data
        let zero_rtt = mem::take(&mut self.spaces[SpaceId::Data].sent_packets);
        for info in zero_rtt.into_values() {
            self.remove_in_flight(&info);
            self.spaces[SpaceId::Data].pending |= info.retransmits;
        }
        self.streams.retransmit_all_for_0rtt();

        let token_len = packet.payload.len() - RETRY_TAG_LEN;
        if let ConnectionSide::Client { token, .. } = &mut self.side {
            *token = packet.payload.freeze().split_to(token_len);
        }
        self.state = State::handshake(false);
    }

    /// Processes a Handshake packet while the handshake is not complete
    pub(super) fn process_handshake_packet(
        &mut self,
        now: Instant,
        rem_cid: ConnectionId,
        packet: Packet,
    ) -> Result<(), ConnectionError> {
        if rem_cid != self.rem_handshake_cid {
            debug!(
                "discarding packet with mismatched remote CID: {} != {}",
                self.rem_handshake_cid, rem_cid
            );
            return Ok(());
        }
        self.on_path_validated();

        self.process_early_payload(now, packet)?;
        if self.state.is_closed() {
            return Ok(());
        }

        if self.crypto.is_handshaking() {
            trace!("handshake ongoing");
            return Ok(());
        }

        if self.side.is_client() {
            // Client-only because server params were set from the client's Initial
            let params = self.peer_params_from_tls()?;

            if self.has_0rtt() {
                if self.crypto.early_data_accepted() == Some(true) {
                    self.accepted_0rtt = true;
                    params.validate_resumption_from(&self.peer_params)?;
                } else {
                    debug_assert!(self.side.is_client());
                    debug!("0-RTT rejected");
                    self.accepted_0rtt = false;
                    self.streams.zero_rtt_rejected();

                    // Discard already-queued frames
                    self.spaces[SpaceId::Data].pending = Retransmits::default();

                    // Discard 0-RTT packets
                    let sent_packets = mem::take(&mut self.spaces[SpaceId::Data].sent_packets);
                    for packet in sent_packets.into_values() {
                        self.remove_in_flight(&packet);
                    }
                }
            }
            if let Some(token) = params.stateless_reset_token {
                self.endpoint_events
                    .push_back(EndpointEventInner::ResetToken(self.path.remote, token));
            }
            self.handle_peer_params(&params)?;
            self.issue_first_cids(now);
        } else {
            // Server-only
            self.spaces[SpaceId::Data].pending.handshake_done = true;
            self.discard_space(now, SpaceId::Handshake);
        }

        self.events.push_back(Event::Connected);
        self.state = State::Established;
        // For a server, the handshake is confirmed now, so 1-RTT packets need the timer
        self.set_loss_detection_timer(now);
        trace!("established");
        Ok(())
    }

    /// Processes an Initial packet while the handshake is not complete
    pub(super) fn process_initial_packet(
        &mut self,
        now: Instant,
        rem_cid: ConnectionId,
        packet: Packet,
    ) -> Result<(), ConnectionError> {
        let State::Handshake(state) = &mut self.state else {
            return Ok(());
        };
        if !state.rem_cid_set {
            trace!("switching remote CID to {}", rem_cid);
            state.rem_cid_set = true;
            self.rem_cids.update_initial_cid(rem_cid);
            self.rem_handshake_cid = rem_cid;
            self.orig_rem_cid = rem_cid;
        } else if rem_cid != self.rem_handshake_cid {
            debug!(
                "discarding packet with mismatched remote CID: {} != {}",
                self.rem_handshake_cid, rem_cid
            );
            return Ok(());
        }

        let starting_space = self.highest_space;
        self.process_early_payload(now, packet)?;

        if self.side.is_server()
            && starting_space == SpaceId::Initial
            && self.highest_space != SpaceId::Initial
        {
            let params = self.peer_params_from_tls()?;
            self.handle_peer_params(&params)?;
            self.issue_first_cids(now);
            self.init_0rtt();
        }
        Ok(())
    }

    fn peer_params_from_tls(&self) -> Result<TransportParameters, TransportError> {
        self.crypto
            .transport_parameters()?
            .ok_or_else(|| TransportError {
                code: TransportErrorCode::crypto(MISSING_EXTENSION),
                frame: None,
                reason: "transport parameters missing".into(),
            })
    }

    /// Handle transport parameters received from the peer
    fn handle_peer_params(&mut self, params: &TransportParameters) -> Result<(), TransportError> {
        if Some(self.orig_rem_cid) != params.initial_src_cid
            || (self.side.is_client()
                && (Some(self.initial_dst_cid) != params.original_dst_cid
                    || self.retry_src_cid != params.retry_src_cid))
        {
            return Err(TransportError::TRANSPORT_PARAMETER_ERROR(
                "CID authentication failure",
            ));
        }

        self.set_peer_params(params);
        if let Some(info) = &params.preferred_address {
            // The number is legal, since no other new ID can have come before the parameters
            self.rem_cids
                .insert(NewConnectionId {
                    sequence: 1,
                    id: info.connection_id,
                    reset_token: info.stateless_reset_token,
                    retire_prior_to: 0,
                })
                .map_err(|_| TransportError::CONNECTION_ID_LIMIT_ERROR(""))?;
        }

        Ok(())
    }

    fn set_peer_params(&mut self, params: &TransportParameters) {
        self.streams.set_params(params);
        self.idle_timeout =
            negotiate_max_idle_timeout(self.config.max_idle_timeout, Some(params.max_idle_timeout));
        trace!("negotiated max idle timeout {:?}", self.idle_timeout);
        self.ack_frequency.peer_max_ack_delay = get_max_ack_delay(params);
        self.peer_params = *params;
        self.path.mtud.on_peer_max_udp_payload_size_received(
            u16::try_from(self.peer_params.max_udp_payload_size.into_inner()).unwrap_or(u16::MAX),
        );
        // Those queued as early data can be more than the server now takes
        self.datagrams().drop_oversized();
    }

    /// Process an Initial or Handshake packet payload
    pub(super) fn process_early_payload(
        &mut self,
        now: Instant,
        packet: Packet,
    ) -> Result<(), TransportError> {
        debug_assert_ne!(packet.header.space(), SpaceId::Data);
        let payload_len = packet.payload.len();
        let mut ack_eliciting = false;
        for result in frame::Iter::new(packet.payload.freeze())? {
            let frame = result?;
            if matches!(frame, Frame::Padding) {
                continue;
            }
            let _guard = trace_span!("frame", ty = %frame.ty()).entered();

            self.stats.frame_rx.record(&frame);

            ack_eliciting |= frame.is_ack_eliciting();

            // Process frames
            match frame {
                Frame::Padding | Frame::Ping => {}
                Frame::Crypto(frame) => {
                    self.read_crypto(packet.header.space(), &frame, payload_len)?;
                }
                Frame::Ack(ack) => {
                    self.on_ack_received(now, packet.header.space(), &ack)?;
                }
                Frame::Close(reason) => {
                    self.error = Some(reason.into());
                    self.state = State::Draining;
                    return Ok(());
                }
                Frame::ResetStream(_)
                | Frame::StopSending(_)
                | Frame::NewToken(_)
                | Frame::Stream(_)
                | Frame::MaxData(_)
                | Frame::MaxStreamData { .. }
                | Frame::MaxStreams { .. }
                | Frame::DataBlocked { .. }
                | Frame::StreamDataBlocked { .. }
                | Frame::StreamsBlocked { .. }
                | Frame::NewConnectionId(_)
                | Frame::RetireConnectionId { .. }
                | Frame::PathChallenge(_)
                | Frame::PathResponse(_)
                | Frame::Datagram(_)
                | Frame::AckFrequency(_)
                | Frame::ImmediateAck
                | Frame::HandshakeDone => {
                    let mut err =
                        TransportError::PROTOCOL_VIOLATION("illegal frame type in handshake");
                    err.frame = Some(frame.ty());
                    return Err(err);
                }
            }
        }

        if ack_eliciting {
            // In the initial and handshake spaces, ACKs must be sent immediately
            self.spaces[packet.header.space()]
                .pending_acks
                .set_immediate_ack_required();
        }

        self.write_crypto();
        Ok(())
    }
}

/// The alert of TLS for a handshake without transport parameters (RFC 9001 section 8.2)
const MISSING_EXTENSION: u8 = 0x6d;

/// The lower of the two timeouts, where zero stands for none (RFC 9000 sections 10.1 and 18.2)
pub(super) fn negotiate_max_idle_timeout(
    local: Option<VarInt>,
    peer: Option<VarInt>,
) -> Option<Duration> {
    match (local, peer) {
        (Some(VarInt(0)) | None, Some(VarInt(0)) | None) => None,
        (Some(VarInt(0)) | None, Some(peer)) => Some(Duration::from_millis(peer.0)),
        (Some(local), Some(VarInt(0)) | None) => Some(Duration::from_millis(local.0)),
        (Some(local), Some(peer)) => Some(Duration::from_millis(cmp::min(local, peer).0)),
    }
}
