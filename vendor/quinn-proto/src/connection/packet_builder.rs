use bytes::Bytes;
use rand::RngExt;
use tracing::{debug, trace, trace_span};

use super::{Connection, spaces::SentPacket, write_frames::SentFrames};
use crate::{
    ConnectionId, Instant, RESET_MIN_UNPREDICTABLE_LEN, TransportError, TransportErrorCode,
    congestion::SendState,
    connection::ConnectionSide,
    frame::{self, Close, FrameStruct},
    packet::{
        FIXED_BIT, Header, InitialHeader, LongType, MAX_PACKET_NUMBER_LEN, PacketNumber,
        PartialEncode, SpaceId,
    },
};

pub(super) struct PacketBuilder {
    pub(super) datagram_start: usize,
    pub(super) space: SpaceId,
    pub(super) partial_encode: PartialEncode,
    pub(super) ack_eliciting: bool,
    pub(super) exact_number: u64,
    pub(super) short_header: bool,
    /// Smallest absolute position in the associated buffer that must be occupied by this packet's
    /// frames
    pub(super) min_size: usize,
    /// Largest absolute position in the associated buffer that may be occupied by this packet's
    /// frames
    pub(super) max_size: usize,
    pub(super) tag_len: usize,
    pub(super) _span: tracing::span::EnteredSpan,
}

/// What [`PacketBuilder::new`] needs to know about a packet
pub(super) struct PacketStart {
    pub(super) now: Instant,
    pub(super) space_id: SpaceId,
    pub(super) dst_cid: ConnectionId,
    /// Length up to which the packet may fill the buffer
    pub(super) buffer_capacity: usize,
    /// Where the datagram of the packet starts in the buffer
    pub(super) datagram_start: usize,
    pub(super) ack_eliciting: bool,
}

impl PacketBuilder {
    /// Write a new packet header to `buffer` and determine the packet's properties
    ///
    /// Marks the connection drained and returns `None` if the confidentiality limit would be
    /// violated, or an Initial token leaves insufficient space for frames.
    pub(super) fn new(
        start: &PacketStart,
        buffer: &mut Vec<u8>,
        conn: &mut Connection,
    ) -> Option<Self> {
        let PacketStart {
            now,
            space_id,
            dst_cid,
            buffer_capacity,
            datagram_start,
            ack_eliciting,
        } = *start;
        if !Self::check_key_limits(now, space_id, conn) {
            return None;
        }

        let space = &mut conn.spaces[space_id];
        let exact_number = match space_id {
            SpaceId::Data => conn.packet_number_filter.allocate(&mut conn.rng, space),
            SpaceId::Initial | SpaceId::Handshake => space.get_tx_number(),
        };

        let span = trace_span!("send", space = ?space_id, pn = exact_number).entered();

        let number = PacketNumber::new(exact_number, space.largest_acked_packet.unwrap_or(0));
        let header = Self::header(space_id, dst_cid, number, conn);
        let partial_encode = header.encode(buffer);
        if conn.peer_params.grease_quic_bit
            && conn.rng.random()
            && let Some(first) = buffer.get_mut(partial_encode.start)
        {
            *first ^= FIXED_BIT;
        }

        let (header_crypto, packet_crypto) = conn.local_keys(space_id);
        let (sample_size, tag_len) = (header_crypto.sample_size(), packet_crypto.tag_len());

        // Each packet must be large enough for header protection sampling, i.e. the combined
        // lengths of the encoded packet number and protected payload must be at least 4 bytes
        // longer than the sample required for header protection. Further, each packet should be at
        // least tag_len + 6 bytes larger than the destination CID on incoming packets so that the
        // peer may send stateless resets that are indistinguishable from regular traffic.

        // pn_len + payload_len + tag_len >= sample_size + 4
        // payload_len >= sample_size + 4 - pn_len - tag_len
        let min_size = Ord::max(
            buffer.len()
                + (sample_size + MAX_PACKET_NUMBER_LEN).saturating_sub(number.len() + tag_len),
            partial_encode.start + dst_cid.len() + 1 + RESET_MIN_UNPREDICTABLE_LEN,
        );
        let max_size = buffer_capacity.saturating_sub(tag_len);
        // A peer-provided Initial token can consume the space needed after the header.
        // Leave room for both a CONNECTION_CLOSE and a CRYPTO frame with data. The
        // CRYPTO writer uses a strict `< max_size` check, hence the extra byte;
        // CONNECTION_CLOSE can exactly fill the available space.
        let required_frame_space = Ord::max(
            frame::Crypto::SIZE_BOUND + 1,
            frame::ConnectionClose::SIZE_BOUND,
        );
        if space_id == SpaceId::Initial
            && (max_size < min_size || max_size.saturating_sub(buffer.len()) < required_frame_space)
        {
            buffer.truncate(partial_encode.start);
            // Both Retry and cached address validation tokens originate from the peer.
            conn.kill(
                TransportError::PROTOCOL_VIOLATION(
                    "Initial token leaves insufficient packet space",
                )
                .into(),
            );
            return None;
        }
        debug_assert!(max_size >= min_size);

        Some(Self {
            datagram_start,
            space: space_id,
            partial_encode,
            exact_number,
            short_header: header.is_short(),
            min_size,
            max_size,
            tag_len,
            ack_eliciting,
            _span: span,
        })
    }

    /// Update the keys or end the connection if many packets were sent with the same keys
    ///
    /// Returns whether another packet may be sent.
    fn check_key_limits(now: Instant, space_id: SpaceId, conn: &mut Connection) -> bool {
        // Initiate key update if we're approaching the confidentiality limit
        if space_id == SpaceId::Data && conn.spaces[space_id].sent_with_keys >= conn.key_phase_size
        {
            debug!("routine key update due to phase exhaustion");
            conn.force_key_update();
        }

        // An update is not always possible, and there is none for Initial and Handshake keys
        let sent_with_keys = conn.spaces[space_id].sent_with_keys;
        let confidentiality_limit = conn.local_keys(space_id).1.confidentiality_limit();
        if sent_with_keys >= confidentiality_limit {
            // There is nothing we can send any more
            conn.kill(TransportError::AEAD_LIMIT_REACHED("confidentiality limit reached").into());
            return false;
        }
        if sent_with_keys.saturating_add(2) >= confidentiality_limit {
            // We still have time to attempt a graceful close
            conn.close_inner(
                now,
                Close::Connection(frame::ConnectionClose {
                    error_code: TransportErrorCode::AEAD_LIMIT_REACHED,
                    frame_type: None,
                    reason: Bytes::from_static(b"confidentiality limit reached"),
                }),
            );
        }
        true
    }

    fn header(
        space_id: SpaceId,
        dst_cid: ConnectionId,
        number: PacketNumber,
        conn: &mut Connection,
    ) -> Header {
        let (src_cid, version) = (conn.handshake_cid, conn.version);
        let long = |ty| Header::Long {
            ty,
            src_cid,
            dst_cid,
            number,
            version,
        };
        match space_id {
            SpaceId::Data if conn.spaces.data.crypto.is_some() => Header::Short {
                dst_cid,
                number,
                spin: if conn.spin_enabled {
                    conn.spin
                } else {
                    conn.rng.random()
                },
                key_phase: conn.key_phase,
            },
            SpaceId::Data => long(LongType::ZeroRtt),
            SpaceId::Handshake => long(LongType::Handshake),
            SpaceId::Initial => Header::Initial(InitialHeader {
                src_cid,
                dst_cid,
                token: match &conn.side {
                    ConnectionSide::Client { token, .. } => token.clone(),
                    ConnectionSide::Server { .. } => Bytes::new(),
                },
                number,
                version,
            }),
        }
    }

    /// Append the minimum amount of padding to the packet such that, after encryption, the
    /// enclosing datagram will occupy at least `min_size` bytes
    pub(super) fn pad_to(&mut self, min_size: u16) {
        // The datagram might already have a larger minimum size than the caller is requesting, if
        // e.g. we're coalescing packets and have populated more than `min_size` bytes with packets
        // already.
        self.min_size = Ord::max(
            self.min_size,
            self.datagram_start + (min_size as usize) - self.tag_len,
        );
    }

    pub(super) fn finish_and_track(
        self,
        now: Instant,
        conn: &mut Connection,
        sent: Option<SentFrames>,
        buffer: &mut Vec<u8>,
    ) {
        let ack_eliciting = self.ack_eliciting;
        let exact_number = self.exact_number;
        let space_id = self.space;
        let (size, padded) = self.finish(conn, buffer);
        let Some(sent) = sent else {
            return;
        };

        let size = if padded || ack_eliciting {
            u16::try_from(size).unwrap_or(u16::MAX)
        } else {
            0
        };

        let send_state = if size == 0 {
            SendState::default()
        } else {
            let in_flight = conn.path.in_flight.bytes;
            conn.path.congestion.on_sent(now, exact_number, in_flight)
        };
        let packet = SentPacket {
            path_generation: conn.path.generation(),
            largest_acked: sent.largest_acked,
            time_sent: now,
            size,
            send_state,
            ack_eliciting,
            is_ect: conn.path.sending_ecn && !sent.is_off_path,
            retransmits: sent.retransmits,
            stream_frames: sent.stream_frames,
        };

        conn.path
            .sent(exact_number, packet, &mut conn.spaces[space_id]);
        conn.stats.path.sent_packets += 1;
        conn.reset_keep_alive(now);
        if size != 0 {
            if ack_eliciting {
                conn.spaces[space_id].time_of_last_ack_eliciting_packet = Some(now);
                if conn.permit_idle_reset {
                    conn.reset_idle_timeout(now, space_id);
                }
                conn.permit_idle_reset = false;
            }
            conn.set_loss_detection_timer(now);
            conn.path.pacing.on_transmit(size);
        }
    }

    /// Encrypt packet, returning the length of the packet and whether padding was added
    pub(super) fn finish(self, conn: &Connection, buffer: &mut Vec<u8>) -> (usize, bool) {
        let pad = buffer.len() < self.min_size;
        if pad {
            trace!("PADDING * {}", self.min_size - buffer.len());
            buffer.resize(self.min_size, 0);
        }

        let (header_crypto, packet_crypto) = conn.local_keys(self.space);

        debug_assert_eq!(
            packet_crypto.tag_len(),
            self.tag_len,
            "Mismatching crypto tag len"
        );

        buffer.resize(buffer.len() + packet_crypto.tag_len(), 0);
        let encode_start = self.partial_encode.start;
        let packet_buf = buffer.get_mut(encode_start..).unwrap_or_default();
        self.partial_encode.finish(
            packet_buf,
            header_crypto,
            Some((self.exact_number, packet_crypto)),
        );

        let len = buffer.len() - encode_start;

        (len, pad)
    }
}
