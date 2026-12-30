//! The frames that a packet takes, in the order of their importance

use std::mem;

use tracing::{error, trace};

use super::{
    Connection, Event,
    side::ConnectionSide,
    spaces::{PacketSpace, ThinRetransmits},
    stats::ConnectionStats,
    streams::StreamsState,
    timer::Timer,
};
use crate::{
    Instant, MIN_INITIAL_SIZE, VarInt,
    cast::as_micros,
    coding::BufMutExt,
    frame::{self, Datagram, FrameStruct, NewConnectionId, NewToken, StreamMetaVec},
    packet::SpaceId,
    token::{Token, TokenPayload},
    transport_parameters::TransportParameters,
};

impl Connection {
    pub(super) fn populate_packet(
        &mut self,
        now: Instant,
        space_id: SpaceId,
        buf: &mut Vec<u8>,
        max_size: usize,
        pn: u64,
    ) -> SentFrames {
        let mut sent = SentFrames::default();
        let space = &mut self.spaces[space_id];
        let is_0rtt = space_id == SpaceId::Data && space.crypto.is_none();
        space.pending_acks.maybe_ack_non_eliciting();

        let pre_payload_len = buf.len();

        // HANDSHAKE_DONE
        if !is_0rtt && mem::replace(&mut space.pending.handshake_done, false) {
            buf.write(frame::FrameType::HANDSHAKE_DONE);
            sent.retransmits.get_or_create().handshake_done = true;
            // This is just a u8 counter and the frame is typically just sent once
            self.stats.frame_tx.handshake_done =
                self.stats.frame_tx.handshake_done.saturating_add(1);
        }

        // PING
        if mem::replace(&mut space.ping_pending, false) {
            trace!("PING");
            buf.write(frame::FrameType::PING);
            sent.non_retransmits = true;
            self.stats.frame_tx.ping += 1;
        }

        // IMMEDIATE_ACK
        if mem::replace(&mut space.immediate_ack_pending, false) {
            trace!("IMMEDIATE_ACK");
            buf.write(frame::FrameType::IMMEDIATE_ACK);
            sent.non_retransmits = true;
            self.stats.frame_tx.immediate_ack += 1;
        }

        // ACK
        if space.pending_acks.can_send() {
            Self::try_populate_acks(
                now,
                self.receiving_ecn,
                &mut sent,
                space,
                buf,
                &mut self.stats,
                max_size,
            );
        }

        if space_id == SpaceId::Data {
            self.write_ack_frequency(buf, &mut sent, pn);
            self.write_path_frames(now, buf, &mut sent, max_size);
        }

        if !is_0rtt {
            self.write_crypto_frames(space_id, buf, &mut sent, max_size);
        }

        if space_id == SpaceId::Data {
            self.streams.write_control_frames(
                buf,
                &mut self.spaces[SpaceId::Data].pending,
                &mut sent.retransmits,
                &mut self.stats.frame_tx,
                max_size,
            );
            self.write_cid_frames(buf, &mut sent, max_size);
            self.write_datagrams(buf, &mut sent, max_size);
            self.write_new_tokens(buf, &mut sent, max_size);

            sent.stream_frames =
                self.streams
                    .write_stream_frames(buf, max_size, self.config.send_fairness);
            self.stats.frame_tx.stream += sent.stream_frames.len() as u64;
        }

        // Bundle ACK with other frames when there is room for them.
        // We want to reuse encryption and underlying protocol overhead,
        // but sending multiple ACKs for a single incoming packet is a waste of peer's resources,
        // so we have next_bundled_ack_time to control when to send ACKs.
        let any_frames_sent = buf.len() > pre_payload_len;
        let space = &mut self.spaces[space_id];
        if any_frames_sent
            && sent.largest_acked.is_none()
            && self.next_bundled_ack_time.is_some_and(|time| time <= now)
            && space.pending_acks.can_send_with_other_frames()
        {
            Self::try_populate_acks(
                now,
                self.receiving_ecn,
                &mut sent,
                space,
                buf,
                &mut self.stats,
                max_size,
            );
        }

        sent
    }

    /// Tells the peer how often to acknowledge, if that has changed
    fn write_ack_frequency(&mut self, buf: &mut Vec<u8>, sent: &mut SentFrames, pn: u64) {
        let space = &mut self.spaces[SpaceId::Data];
        // ACK_FREQUENCY
        if mem::replace(&mut space.pending.ack_frequency, false)
            && let Some(config) = &self.config.ack_frequency_config
        {
            let sequence_number = self.ack_frequency.next_sequence_number();

            // Ensure the delay is within bounds to avoid a PROTOCOL_VIOLATION error
            let max_ack_delay = self.ack_frequency.candidate_max_ack_delay(
                self.path.rtt.get(),
                config,
                &self.peer_params,
            );

            trace!(?max_ack_delay, "ACK_FREQUENCY");

            frame::AckFrequency {
                sequence: sequence_number,
                ack_eliciting_threshold: config.ack_eliciting_threshold,
                request_max_ack_delay: max_ack_delay.as_micros().try_into().unwrap_or(VarInt::MAX),
                reordering_threshold: config.reordering_threshold,
            }
            .encode(buf);

            sent.retransmits.get_or_create().ack_frequency = true;

            self.ack_frequency.ack_frequency_sent(pn, max_ack_delay);
            self.stats.frame_tx.ack_frequency += 1;
        }
    }

    /// Writes the frames that validate the current path
    fn write_path_frames(
        &mut self,
        now: Instant,
        buf: &mut Vec<u8>,
        sent: &mut SentFrames,
        max_size: usize,
    ) {
        // PATH_CHALLENGE
        if buf.len() + 9 < max_size {
            // Transmit challenges with every outgoing frame on an unvalidated path
            let is_small = self.path.amplification_budget() < u64::from(MIN_INITIAL_SIZE);
            if let Some(challenge) = &mut self.path.challenge {
                // But only send a packet solely for that purpose at most once
                challenge.is_pending = false;
                challenge.is_small |= is_small;
                let token = challenge.token;
                sent.non_retransmits = true;
                sent.requires_padding = true;
                trace!("PATH_CHALLENGE {:08x}", token);
                buf.write(frame::FrameType::PATH_CHALLENGE);
                buf.write(token);
                self.stats.frame_tx.path_challenge += 1;
                // This frame or its answer may get lost (RFC 9000 section 13.3)
                self.timers
                    .set(Timer::PathChallenge, now + self.pto(SpaceId::Data));
            }
        }

        // PATH_RESPONSE
        if buf.len() + 9 < max_size
            && let Some(token) = self.path_responses.pop_on_path(self.path.remote)
        {
            sent.non_retransmits = true;
            sent.requires_padding = true;
            trace!("PATH_RESPONSE {:08x}", token);
            buf.write(frame::FrameType::PATH_RESPONSE);
            buf.write(token);
            self.stats.frame_tx.path_response += 1;
        }
    }

    /// Writes as much of the queued handshake data as fits
    fn write_crypto_frames(
        &mut self,
        space_id: SpaceId,
        buf: &mut Vec<u8>,
        sent: &mut SentFrames,
        max_size: usize,
    ) {
        let space = &mut self.spaces[space_id];
        // CRYPTO
        while buf.len() + frame::Crypto::SIZE_BOUND < max_size {
            let Some(mut frame) = space.pending.crypto.pop_front() else {
                break;
            };

            // Calculate the maximum amount of crypto data we can store in the buffer.
            // Since the offset is known, we can reserve the exact size required to encode it.
            // For length we reserve 2bytes which allows to encode up to 2^14,
            // which is more than what fits into normally sized QUIC frames.
            let max_crypto_data_size = max_size
                - buf.len()
                - 1 // Frame Type
                - VarInt(frame.offset).size()
                - 2; // Maximum encoded length for frame size, given we send less than 2^14 bytes

            let len = frame
                .data
                .len()
                .min(2usize.pow(14) - 1)
                .min(max_crypto_data_size);

            let data = frame.data.split_to(len);
            let truncated = frame::Crypto {
                offset: frame.offset,
                data,
            };
            trace!(
                "CRYPTO: off {} len {}",
                truncated.offset,
                truncated.data.len()
            );
            truncated.encode(buf);
            self.stats.frame_tx.crypto += 1;
            sent.retransmits.get_or_create().crypto.push_back(truncated);
            if !frame.data.is_empty() {
                frame.offset += len as u64;
                space.pending.crypto.push_front(frame);
            }
        }
    }

    /// Writes the connection IDs that we issue, and those of the peer that we no longer use
    fn write_cid_frames(&mut self, buf: &mut Vec<u8>, sent: &mut SentFrames, max_size: usize) {
        let space = &mut self.spaces[SpaceId::Data];
        // NEW_CONNECTION_ID
        while buf.len() + NewConnectionId::SIZE_BOUND < max_size {
            let Some(issued) = space.pending.new_cids.pop() else {
                break;
            };
            // The peer may retire a connection ID after its packet was declared lost
            if !self.local_cid_state.is_active(issued.sequence) {
                continue;
            }
            trace!(
                sequence = issued.sequence,
                id = %issued.id,
                "NEW_CONNECTION_ID"
            );
            frame::NewConnectionId {
                sequence: issued.sequence,
                retire_prior_to: self.local_cid_state.retire_prior_to(),
                id: issued.id,
                reset_token: issued.reset_token,
            }
            .encode(buf);
            sent.retransmits.get_or_create().new_cids.push(issued);
            self.stats.frame_tx.new_connection_id += 1;
        }

        // RETIRE_CONNECTION_ID
        while buf.len() + frame::RETIRE_CONNECTION_ID_SIZE_BOUND < max_size {
            let Some(seq) = space.pending.retire_cids.pop() else {
                break;
            };
            trace!(sequence = seq, "RETIRE_CONNECTION_ID");
            buf.write(frame::FrameType::RETIRE_CONNECTION_ID);
            buf.write_var(seq);
            sent.retransmits.get_or_create().retire_cids.push(seq);
            self.stats.frame_tx.retire_connection_id += 1;
        }
    }

    /// Writes the queued datagrams that fit
    fn write_datagrams(&mut self, buf: &mut Vec<u8>, sent: &mut SentFrames, max_size: usize) {
        // DATAGRAM
        let mut sent_datagrams = false;
        while buf.len() + Datagram::SIZE_BOUND < max_size {
            if self.datagrams.write(buf, max_size) {
                sent_datagrams = true;
                sent.non_retransmits = true;
                self.stats.frame_tx.datagram += 1;
            } else {
                break;
            }
        }
        if self.datagrams.send_blocked && sent_datagrams {
            self.events.push_back(Event::DatagramsUnblocked);
            self.datagrams.send_blocked = false;
        }
    }

    /// Gives the client tokens for its next connections
    fn write_new_tokens(&mut self, buf: &mut Vec<u8>, sent: &mut SentFrames, max_size: usize) {
        let space = &mut self.spaces[SpaceId::Data];
        // NEW_TOKEN
        while let Some(remote_addr) = space.pending.new_tokens.pop() {
            let ConnectionSide::Server { server_config } = &self.side else {
                error!("NEW_TOKEN frames should not be enqueued by clients");
                break;
            };

            if remote_addr != self.path.remote {
                // NEW_TOKEN frames contain tokens bound to a client's IP address, and are only
                // useful if used from the same IP address.  Thus, we abandon enqueued NEW_TOKEN
                // frames upon an path change. Instead, when the new path becomes validated,
                // NEW_TOKEN frames may be enqueued for the new path instead.
                continue;
            }

            let token = Token::new(
                TokenPayload::Validation {
                    ip: remote_addr.ip(),
                    issued: server_config.time_source.now(),
                },
                &mut self.rng,
            );
            let Ok(token) = token.encode(&*server_config.token_key) else {
                error!("could not encrypt a token for NEW_TOKEN");
                break;
            };
            let new_token = NewToken {
                token: token.into(),
            };

            if buf.len() + new_token.size() >= max_size {
                space.pending.new_tokens.push(remote_addr);
                break;
            }

            new_token.encode(buf);
            sent.retransmits
                .get_or_create()
                .new_tokens
                .push(remote_addr);
            self.stats.frame_tx.new_token += 1;
        }
    }

    /// Tries to write pending ACKs into a buffer if there is enough space.
    ///
    /// If the ACK frame does not fit into the buffer, the ACK frame will not
    /// be sent at all.
    ///
    /// This method assumes ACKs are pending, and should only be called if
    /// `!PendingAcks::ranges().is_empty()` returns `true`.
    pub(super) fn try_populate_acks(
        now: Instant,
        receiving_ecn: bool,
        sent: &mut SentFrames,
        space: &PacketSpace,
        buf: &mut Vec<u8>,
        stats: &mut ConnectionStats,
        max_size: usize,
    ) {
        debug_assert!(!space.pending_acks.ranges().is_empty());

        // 0-RTT packets must never carry acks (which would have to be of handshake packets)
        debug_assert!(space.crypto.is_some(), "tried to send ACK in 0-RTT");
        let ecn = if receiving_ecn {
            Some(&space.ecn_counters)
        } else {
            None
        };

        let delay_micros = as_micros(space.pending_acks.ack_delay(now));

        // TODO: This should come from `TransportConfig` if that gets configurable.
        let ack_delay_exp = TransportParameters::default().ack_delay_exponent;
        let delay = delay_micros >> ack_delay_exp.into_inner();

        trace!(
            "ACK {:?}, Delay = {}us",
            space.pending_acks.ranges(),
            delay_micros
        );

        let no_acks_len = buf.len();
        frame::Ack::encode(delay as _, space.pending_acks.ranges(), ecn, buf);
        if buf.len() > max_size {
            // The ACK frame is too large. Remove it.
            buf.truncate(no_acks_len);
            return;
        }
        sent.largest_acked = space.pending_acks.ranges().max();
        stats.frame_tx.acks += 1;
    }
}

#[derive(Default)]
pub(super) struct SentFrames {
    pub(super) retransmits: ThinRetransmits,
    pub(super) largest_acked: Option<u64>,
    pub(super) stream_frames: StreamMetaVec,
    /// Whether the packet contains non-retransmittable frames (like datagrams)
    pub(super) non_retransmits: bool,
    pub(super) requires_padding: bool,
    /// Whether the packet goes to another address than that of the current path, which is done
    /// without ECN
    pub(super) is_off_path: bool,
}

impl SentFrames {
    /// Returns whether the packet contains only ACKs
    pub(super) fn is_ack_only(&self, streams: &StreamsState) -> bool {
        self.largest_acked.is_some()
            && !self.non_retransmits
            && self.stream_frames.is_empty()
            && self.retransmits.is_empty(streams)
    }
}
