use std::{
    cmp,
    collections::VecDeque,
    convert::TryFrom,
    fmt, io, mem,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use bytes::{Bytes, BytesMut};
use frame::StreamMetaVec;

use rand::{RngExt, SeedableRng, rngs::StdRng};
use thiserror::Error;
use tracing::{debug, error, trace, trace_span, warn};

use crate::{
    Dir, Duration, EndpointConfig, Frame, Instant, MAX_CID_SIZE, MAX_STREAM_COUNT,
    MIN_INITIAL_SIZE, Side, StreamId, TIMER_GRANULARITY, TokenStore, Transmit, TransportError,
    TransportErrorCode, VarInt,
    cast::{as_micros, from_usize, to_u16},
    cid_generator::ConnectionIdGenerator,
    cid_queue::{CidQueue, InsertError},
    coding::BufMutExt,
    config::{ServerConfig, TransportConfig},
    crypto::{self, HeaderKey, KeyPair, Keys, PacketKey},
    frame::{self, Close, Datagram, FrameStruct, NewConnectionId, NewToken},
    packet::{
        FixedLengthConnectionIdParser, Header, InitialHeader, InitialPacket, LongType, Packet,
        PacketNumber, PartialDecode, SpaceId,
    },
    per::PerSpace,
    range_set::ArrayRangeSet,
    shared::{
        Arrival, ConnectionEvent, ConnectionEventInner, ConnectionId, DatagramConnectionEvent,
        EcnCodepoint, EndpointEvent, EndpointEventInner, FourTuple,
    },
    token::{ResetToken, Token, TokenPayload},
    transport_parameters::TransportParameters,
};

mod ack_frequency;
use ack_frequency::AckFrequencyState;

mod assembler;
pub use assembler::Chunk;

mod cid_state;
use cid_state::CidState;

mod datagrams;
use datagrams::DatagramState;
pub use datagrams::{Datagrams, SendDatagramError};

mod mtud;
mod pacing;

mod packet_builder;
use packet_builder::{PacketBuilder, PacketStart};

mod packet_crypto;
use packet_crypto::{PrevCrypto, ZeroRttCrypto};

mod paths;
pub use paths::RttEstimator;
use paths::{Challenge, PathData, PathResponse, PathResponses};

mod send_buffer;

mod spaces;
use spaces::Retransmits;
use spaces::{PacketNumberFilter, PacketSpace, SendableFrames, SentPacket, ThinRetransmits};

mod stats;
pub use stats::{ConnectionStats, FrameStats, PathStats, UdpStats};

mod streams;
use streams::StreamsState;
pub use streams::{
    Chunks, ClosedStream, FinishError, ReadError, RecvStream, SendStream, ShouldTransmit,
    StreamEvent, Streams, WriteError, Written,
};

mod timer;
use crate::congestion::Controller;
use timer::{Timer, TimerTable};

/// Protocol state and logic for a single QUIC connection
///
/// Objects of this type receive [`ConnectionEvent`]s and emit [`EndpointEvent`]s and application
/// [`Event`]s to make progress. To handle timeouts, a `Connection` returns timer updates and
/// expects timeouts through various methods. A number of simple getter methods are exposed
/// to allow callers to inspect some of the connection state.
///
/// `Connection` has roughly 4 types of methods:
///
/// - A. Simple getters, taking `&self`
/// - B. Handlers for incoming events from the network or system, named `handle_*`.
/// - C. State machine mutators, for incoming commands from the application. For convenience we
///   refer to this as "performing I/O" below, however as per the design of this library none of the
///   functions actually perform system-level I/O. For example, [`read`](RecvStream::read) and
///   [`write`](SendStream::write), but also things like [`reset`](SendStream::reset).
/// - D. Polling functions for outgoing events or actions for the caller to
///   take, named `poll_*`.
///
/// The simplest way to use this API correctly is to call (B) and (C) whenever
/// appropriate, then after each of those calls, as soon as feasible call all
/// polling methods (D) and deal with their outputs appropriately, e.g. by
/// passing it to the application or by making a system-level I/O call. You
/// should call the polling functions in this order:
///
/// 1. [`poll_transmit`](Self::poll_transmit)
/// 2. [`poll_timeout`](Self::poll_timeout)
/// 3. [`poll_endpoint_events`](Self::poll_endpoint_events)
/// 4. [`poll`](Self::poll)
///
/// Currently the only actual dependency is from (2) to (1), however additional
/// dependencies may be added in future, so the above order is recommended.
///
/// (A) may be called whenever desired.
///
/// Care should be made to ensure that the input events represent monotonically
/// increasing time. Specifically, calling [`handle_timeout`](Self::handle_timeout)
/// with events of the same [`Instant`] may be interleaved in any order with a
/// call to [`handle_event`](Self::handle_event) at that same instant; however
/// events or timeouts with different instants must not be interleaved.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is a fact of its own; no two of them make up one state"
)]
pub struct Connection {
    endpoint_config: Arc<EndpointConfig>,
    config: Arc<TransportConfig>,
    rng: StdRng,
    crypto: Box<dyn crypto::Session>,
    /// The CID we initially chose, for use during the handshake
    handshake_cid: ConnectionId,
    /// The CID the peer initially chose, for use during the handshake
    rem_handshake_cid: ConnectionId,
    /// The "real" local IP address which was was used to receive the initial packet.
    /// This is only populated for the server case, and if known
    local_ip: Option<IpAddr>,
    path: PathData,
    /// Incremented every time we see a new path
    ///
    /// Stored separately from `path.generation` to account for aborted migrations
    path_counter: u64,
    /// Whether MTU detection is supported in this environment
    allow_mtud: bool,
    prev_path: Option<(ConnectionId, PathData)>,
    state: State,
    side: ConnectionSide,
    /// Whether or not 0-RTT was enabled during the handshake. Does not imply acceptance.
    zero_rtt_enabled: bool,
    /// Set if 0-RTT is supported, then cleared when no longer needed.
    zero_rtt_crypto: Option<ZeroRttCrypto>,
    key_phase: bool,
    /// How many packets are in the current key phase. Used only for `Data` space.
    key_phase_size: u64,
    /// Transport parameters set by the peer
    peer_params: TransportParameters,
    /// Source `ConnectionId` of the first packet received from the peer
    orig_rem_cid: ConnectionId,
    /// Destination `ConnectionId` sent by the client on the first Initial
    initial_dst_cid: ConnectionId,
    /// The value that the server included in the Source Connection ID field of a Retry packet, if
    /// one was received
    retry_src_cid: Option<ConnectionId>,
    events: VecDeque<Event>,
    endpoint_events: VecDeque<EndpointEventInner>,
    /// Whether the spin bit is in use for this connection
    spin_enabled: bool,
    /// Outgoing spin bit state
    spin: bool,
    /// Packet number spaces: initial, handshake, 1-RTT
    spaces: PerSpace<PacketSpace>,
    /// Highest usable packet number space
    highest_space: SpaceId,
    /// 1-RTT keys used prior to a key update
    prev_crypto: Option<PrevCrypto>,
    /// 1-RTT keys to be used for the next key update
    ///
    /// These are generated in advance to prevent timing attacks and/or `DoS` by third-party attackers
    /// spoofing key updates.
    next_crypto: Option<KeyPair<Box<dyn PacketKey>>>,
    accepted_0rtt: bool,
    /// Whether the idle timer should be reset the next time an ack-eliciting packet is transmitted.
    permit_idle_reset: bool,
    /// Negotiated idle timeout
    idle_timeout: Option<Duration>,
    /// The time we send next bundled ACK
    ///
    /// The goal is to wait long enough for the peer to acknowledge our previous
    /// bundled ACK (see `next_bundled_ack_delay`).
    /// A packet-count threshold would over- or under-shoot this depending on how fast we happen
    /// to be sending, so a time threshold is used instead.
    next_bundled_ack_time: Option<Instant>,
    timers: TimerTable,
    /// Number of packets received which could not be authenticated
    authentication_failures: u64,
    /// Authenticated 1-RTT packets that wait for the end of the handshake
    early_1rtt: Vec<EarlyPacket>,
    /// Packets of the server that wait for their keys
    undecryptable: Vec<(Arrival, PartialDecode)>,
    /// Why the connection was lost, if it has been
    error: Option<ConnectionError>,
    /// Identifies Data-space packet numbers to skip. Not used in earlier spaces.
    packet_number_filter: PacketNumberFilter,

    //
    // Queued non-retransmittable 1-RTT data
    //
    /// Responses to `PATH_CHALLENGE` frames
    path_responses: PathResponses,
    close: bool,

    //
    // ACK frequency
    //
    ack_frequency: AckFrequencyState,

    //
    // Loss Detection
    //
    /// The number of times a PTO has been sent without receiving an ack.
    pto_count: u32,

    //
    // Congestion Control
    //
    /// Whether the most recently received packet had an ECN codepoint set
    receiving_ecn: bool,
    /// Number of packets authenticated
    total_authed_packets: u64,
    /// Whether the last `poll_transmit` call yielded no data because there was
    /// no outgoing application data.
    app_limited: bool,

    streams: StreamsState,
    /// Surplus remote CIDs for future use on new paths
    rem_cids: CidQueue,
    // Attributes of CIDs generated by local peer
    local_cid_state: CidState,
    /// State of the unreliable datagram extension
    datagrams: DatagramState,
    /// Connection level statistics
    stats: ConnectionStats,
    /// QUIC version used for the connection.
    version: u32,
}

impl Connection {
    pub(crate) fn new(
        endpoint_config: Arc<EndpointConfig>,
        new: NewConnection,
        cid_gen: &dyn ConnectionIdGenerator,
        allow_mtud: bool,
        rng_seed: [u8; 32],
    ) -> Self {
        let NewConnection {
            version,
            init_cid,
            loc_cid,
            rem_cid,
            addresses: FourTuple { remote, local_ip },
            now,
            crypto,
            config,
            side_args,
        } = new;
        let pref_addr_cid = side_args.pref_addr_cid();
        let path_validated = side_args.path_validated();
        let connection_side = ConnectionSide::from(side_args);
        let side = connection_side.side();
        let initial_space = PacketSpace {
            crypto: Some(crypto.initial_keys(&init_cid, side)),
            ..PacketSpace::new()
        };
        let mut rng = StdRng::from_seed(rng_seed);
        let mut this = Self {
            endpoint_config,
            crypto,
            handshake_cid: loc_cid,
            rem_handshake_cid: rem_cid,
            local_cid_state: CidState::new(
                cid_gen.cid_len(),
                cid_gen.cid_lifetime(),
                now,
                if pref_addr_cid.is_some() { 2 } else { 1 },
            ),
            path: PathData::new(remote, allow_mtud, None, 0, now, &config),
            path_counter: 0,
            allow_mtud,
            local_ip,
            prev_path: None,
            state: State::handshake(side.is_server()),
            side: connection_side,
            zero_rtt_enabled: false,
            zero_rtt_crypto: None,
            key_phase: false,
            // A small initial key phase size ensures peers that don't handle key updates correctly
            // fail sooner rather than later. It's okay for both peers to do this, as the first one
            // to perform an update will reset the other's key phase size in `update_keys`, and a
            // simultaneous key update by both is just like a regular key update with a really fast
            // response. Inspired by quic-go's similar behavior of performing the first key update
            // at the 100th short-header packet.
            key_phase_size: rng.random_range(10..1000),
            peer_params: TransportParameters::default(),
            orig_rem_cid: rem_cid,
            initial_dst_cid: init_cid,
            retry_src_cid: None,
            events: VecDeque::new(),
            endpoint_events: VecDeque::new(),
            spin_enabled: config.allow_spin && rng.random_ratio(7, 8),
            spin: false,
            spaces: PerSpace {
                initial: initial_space,
                handshake: PacketSpace::new(),
                data: PacketSpace::new(),
            },
            highest_space: SpaceId::Initial,
            prev_crypto: None,
            next_crypto: None,
            accepted_0rtt: false,
            permit_idle_reset: true,
            idle_timeout: negotiate_max_idle_timeout(config.max_idle_timeout, None),
            timers: TimerTable::default(),
            authentication_failures: 0,
            early_1rtt: Vec::new(),
            undecryptable: Vec::new(),
            error: None,
            packet_number_filter: packet_number_filter(&config, &mut rng),
            path_responses: PathResponses::default(),
            close: false,

            ack_frequency: AckFrequencyState::new(get_max_ack_delay(
                &TransportParameters::default(),
            )),
            next_bundled_ack_time: None,

            pto_count: 0,

            app_limited: false,
            receiving_ecn: false,
            total_authed_packets: 0,

            streams: StreamsState::new(
                side,
                config.max_concurrent_uni_streams,
                config.max_concurrent_bidi_streams,
                config.send_window,
                config.receive_window,
                config.stream_receive_window,
            ),
            datagrams: DatagramState::default(),
            config,
            rem_cids: CidQueue::new(rem_cid),
            rng,
            stats: ConnectionStats::default(),
            version,
        };
        if path_validated {
            this.on_path_validated();
        }
        if side.is_client() {
            // Kick off the connection
            this.write_crypto();
            this.init_0rtt();
        }
        this
    }

    /// Returns the next time at which `handle_timeout` should be called
    ///
    /// The value returned may change after:
    /// - the application performed some I/O on the connection
    /// - a call was made to `handle_event`
    /// - a call to `poll_transmit` returned `Some`
    /// - a call was made to `handle_timeout`
    #[must_use]
    pub fn poll_timeout(&mut self) -> Option<Instant> {
        self.timers.next_timeout()
    }

    /// Returns application-facing events
    ///
    /// Connections should be polled for events after:
    /// - a call was made to `handle_event`
    /// - a call was made to `handle_timeout`
    #[must_use]
    pub fn poll(&mut self) -> Option<Event> {
        if let Some(x) = self.events.pop_front() {
            return Some(x);
        }

        if let Some(event) = self.streams.poll() {
            return Some(Event::Stream(event));
        }

        if let Some(err) = self.error.take() {
            return Some(Event::ConnectionLost { reason: err });
        }

        None
    }

    /// Return endpoint-facing events
    #[must_use]
    pub fn poll_endpoint_events(&mut self) -> Option<EndpointEvent> {
        self.endpoint_events.pop_front().map(EndpointEvent)
    }

    /// Provide control over streams
    #[must_use]
    pub const fn streams(&mut self) -> Streams<'_> {
        Streams {
            state: &mut self.streams,
            conn_state: &self.state,
        }
    }

    /// Provide control over streams
    ///
    /// # Panics
    ///
    /// If only this side can send on the stream `id`.
    #[must_use]
    pub fn recv_stream(&mut self, id: StreamId) -> RecvStream<'_> {
        assert!(id.dir() == Dir::Bi || id.initiator() != self.side.side());
        RecvStream {
            id,
            state: &mut self.streams,
            pending: &mut self.spaces[SpaceId::Data].pending,
        }
    }

    /// Provide control over streams
    ///
    /// # Panics
    ///
    /// If only the peer can send on the stream `id`.
    #[must_use]
    pub fn send_stream(&mut self, id: StreamId) -> SendStream<'_> {
        assert!(id.dir() == Dir::Bi || id.initiator() == self.side.side());
        SendStream {
            id,
            state: &mut self.streams,
            pending: &mut self.spaces[SpaceId::Data].pending,
            conn_state: &self.state,
        }
    }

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
    #[expect(
        clippy::too_many_lines,
        reason = "one loop fills the datagrams, and all of its steps share the state of the open packet, datagram and batch"
    )]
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

        let mut num_datagrams = 0;
        // Position in `buf` of the first byte of the current UDP datagram. When coalescing QUIC
        // packets, this can be earlier than the start of the current QUIC packet.
        let mut datagram_start = 0;

        if let Some(challenge) = self.send_path_challenge(now, buf) {
            return Some(challenge);
        }

        // An address that is not validated may get only a part of a datagram
        let budget = u16::try_from(self.path.amplification_budget()).unwrap_or(u16::MAX);
        let mut max_datagram_size = budget.min(self.path.current_mtu());
        if !self.is_handshake_confirmed() {
            max_datagram_size = max_datagram_size.min(MAX_LONG_HEADER_DATAGRAM_SIZE);
        }
        let mut segment_size = usize::from(max_datagram_size);
        // The peer's maximum UDP payload size can reduce the path MTU below our configured minimum.
        let min_mtu = Ord::min(self.config.min_mtu, max_datagram_size);

        // If we need to send a probe, make sure we have something to send.
        for space in SpaceId::iter() {
            let request_immediate_ack =
                space == SpaceId::Data && self.peer_supports_ack_frequency();
            self.spaces[space].maybe_queue_probe(request_immediate_ack, &self.streams);
        }

        // Check whether we need to send a close message
        let close = match self.state {
            State::Drained => {
                self.app_limited = true;
                return None;
            }
            State::Draining | State::Closed(_) => {
                // self.close is only reset once the associated packet had been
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

        let has_loss_probe = SpaceId::iter().any(|space| self.spaces[space].loss_probes != 0);
        let waiting_mtu_probe = self.waiting_mtu_probe().filter(|_| !close);
        if waiting_mtu_probe.is_some()
            && !has_loss_probe
            && self.write_mtu_probe(now, buf).is_some()
        {
            return Some(self.finish_transmit(buf, 1, 0));
        }

        // Reserving capacity can provide more capacity than we asked for. However, we are not
        // allowed to write more than `segment_size`. Therefore the maximum capacity is tracked
        // separately.
        let mut buf_capacity = 0;

        let mut coalesce = true;
        let mut builder_storage: Option<PacketBuilder> = None;
        let mut sent_frames = None;
        let mut pad_datagram = false;
        let mut pad_datagram_to_mtu = false;
        let mut congestion_blocked = false;

        // Iterate over all spaces and find data to send
        let mut space_idx = 0;
        let spaces = [SpaceId::Initial, SpaceId::Handshake, SpaceId::Data];
        // This loop will potentially spend multiple iterations in the same `SpaceId`,
        // so we cannot trivially rewrite it to take advantage of `SpaceId::iter()`.
        while let Some(&space_id) = spaces.get(space_idx) {
            // Number of bytes available for frames if this is a 1-RTT packet. We're guaranteed to
            // be able to send an individual frame at least this large in the next 1-RTT
            // packet. This could be generalized to support every space, but it's only needed to
            // handle large fixed-size frames, which only exist in 1-RTT (application datagrams). We
            // don't account for coalesced packets potentially occupying space because frames can
            // always spill into the next datagram.
            let pn = self.packet_number_filter.peek(&self.spaces[SpaceId::Data]);
            let frame_space_1rtt =
                segment_size.saturating_sub(self.predict_1rtt_overhead(Some(pn)));

            // Is there data or a close message to send in this space?
            let can_send = self.space_can_send(space_id, frame_space_1rtt);
            if can_send.is_empty() && (!close || self.spaces[space_id].crypto.is_none()) {
                space_idx += 1;
                continue;
            }

            let mut ack_eliciting = !self.spaces[space_id].pending.is_empty(&self.streams)
                || self.spaces[space_id].ping_pending
                || self.spaces[space_id].immediate_ack_pending;
            if space_id == SpaceId::Data {
                ack_eliciting |= self.can_send_1rtt(frame_space_1rtt);
            }

            pad_datagram_to_mtu |= space_id == SpaceId::Data && self.config.pad_to_mtu;

            // Can we append more data into the current buffer?
            // It is not safe to assume that `buf.len()` is the end of the data,
            // since the last packet might not have been finished.
            let buf_end = builder_storage.as_ref().map_or(buf.len(), |builder| {
                buf.len().max(builder.min_size) + builder.tag_len
            });

            let tag_len = self.local_keys(space_id).1.tag_len();
            if !coalesce || buf_capacity - buf_end < MIN_PACKET_SPACE + tag_len {
                // We need to send 1 more datagram and extend the buffer for that.

                // Is 1 more datagram allowed?
                if num_datagrams >= max_datagrams {
                    // No more datagrams allowed
                    break;
                }

                // `total_sent` gets updated at the end of this method, so the datagrams that
                // are already created count here.
                let bytes_after = from_usize(segment_size) * (from_usize(num_datagrams) + 1);
                if self.anti_amplification_blocked()
                    || self.path.amplification_budget() < bytes_after
                {
                    trace!("blocked by anti-amplification");
                    break;
                }
                // A server expands datagrams with these packets to 1200 bytes (RFC 9000
                // section 14.1)
                if space_id == SpaceId::Initial
                    && ack_eliciting
                    && max_datagram_size < MIN_INITIAL_SIZE
                {
                    trace!("Initial packet blocked by anti-amplification");
                    space_idx += 1;
                    continue;
                }

                // Congestion control and pacing checks
                // Tail loss probes must not be blocked by congestion, or a deadlock could arise.
                // A packet that closes the connection contains nothing that is congestion
                // controlled, and no acknowledgment would open the window for it.
                if ack_eliciting && self.spaces[space_id].loss_probes == 0 && !close {
                    // Assume the current packet will get padded to fill the segment
                    let untracked_bytes = builder_storage
                        .as_ref()
                        .map_or(0, |builder| buf_capacity - builder.partial_encode.start)
                        as u64;
                    debug_assert!(untracked_bytes <= segment_size as u64);

                    let bytes_to_send = segment_size as u64 + untracked_bytes;
                    if waiting_mtu_probe.is_some()
                        || self.path.in_flight.bytes + bytes_to_send > self.path.congestion.window()
                    {
                        space_idx += 1;
                        congestion_blocked = true;
                        if self.state.is_established() && self.path.validated {
                            self.path.mtud.on_congestion_blocked(now);
                        }
                        // We continue instead of breaking here in order to avoid
                        // blocking loss probes queued for higher spaces.
                        trace!("blocked by congestion control");
                        continue;
                    }

                    // Check whether the next datagram is blocked by pacing
                    let smoothed_rtt = self.path.rtt.get();
                    if let Some(delay) = self.path.pacing.delay(
                        smoothed_rtt,
                        bytes_to_send,
                        self.path.current_mtu(),
                        self.path.congestion.window(),
                        now,
                    ) {
                        self.timers.set(Timer::Pacing, delay);
                        congestion_blocked = true;
                        // Loss probes should be subject to pacing, even though
                        // they are not congestion controlled.
                        trace!("blocked by pacing");
                        break;
                    }
                }

                // Finish current packet
                if let Some(mut builder) = builder_storage.take() {
                    if pad_datagram {
                        builder.pad_to(min_mtu);
                    }

                    if num_datagrams > 1 || pad_datagram_to_mtu {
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
                        let packet_len_unpadded = cmp::max(builder.min_size, buf.len())
                            - datagram_start
                            + builder.tag_len;
                        if (packet_len_unpadded + MAX_PADDING < segment_size
                            && !pad_datagram_to_mtu)
                            || datagram_start + segment_size > buf_capacity
                        {
                            trace!(
                                "GSO truncated by demand for {} padding bytes or loss probe",
                                segment_size - packet_len_unpadded
                            );
                            builder_storage = Some(builder);
                            break;
                        }

                        // Pad the current datagram to GSO segment size so it can be included in the
                        // GSO batch.
                        builder.pad_to(to_u16(segment_size));
                    }

                    builder.finish_and_track(now, self, sent_frames.take(), buf);

                    if num_datagrams == 1 {
                        // Set the segment size for this GSO batch to the size of the first UDP
                        // datagram in the batch. Larger data that cannot be fragmented
                        // (e.g. application datagrams) will be included in a future batch. When
                        // sending large enough volumes of data for GSO to be useful, we expect
                        // packet sizes to usually be consistent, e.g. populated by max-size STREAM
                        // frames or uniformly sized datagrams.
                        segment_size = buf.len();
                        // Clip the unused capacity out of the buffer so future packets don't
                        // overrun
                        buf_capacity = buf.len();

                        // Check whether the data we planned to send will fit in the reduced segment
                        // size. If not, bail out and leave it for the next GSO batch so we don't
                        // end up trying to send an empty packet. We can't easily compute the right
                        // segment size before the original call to `space_can_send`, because at
                        // that time we haven't determined whether we're going to coalesce with the
                        // first datagram or potentially pad it to `min_mtu`.
                        if space_id == SpaceId::Data {
                            let frame_space_1rtt =
                                segment_size.saturating_sub(self.predict_1rtt_overhead(Some(pn)));
                            if self.space_can_send(space_id, frame_space_1rtt).is_empty() {
                                break;
                            }
                        }
                    }
                }

                // Allocate space for another datagram
                let next_datagram_size_limit = if self.spaces[space_id].loss_probes == 0 {
                    segment_size
                } else {
                    self.spaces[space_id].loss_probes -= 1;
                    // Clamp the datagram to at most the minimum MTU to ensure that loss probes
                    // can get through and enable recovery even if the path MTU has shrank
                    // unexpectedly.
                    std::cmp::min(segment_size, usize::from(min_mtu))
                };
                buf_capacity += next_datagram_size_limit;
                if buf.capacity() < buf_capacity {
                    // We reserve the maximum space for sending `max_datagrams` upfront
                    // to avoid any reallocations if more datagrams have to be appended later on.
                    // Benchmarks have shown shown a 5-10% throughput improvement
                    // compared to continuously resizing the datagram buffer.
                    // While this will lead to over-allocation for small transmits
                    // (e.g. purely containing ACKs), modern memory allocators
                    // (e.g. mimalloc and jemalloc) will pool certain allocation sizes
                    // and therefore this is still rather efficient.
                    buf.reserve(max_datagrams * segment_size);
                }
                num_datagrams += 1;
                coalesce = true;
                pad_datagram = false;
                datagram_start = buf.len();

                debug_assert_eq!(
                    datagram_start % segment_size,
                    0,
                    "datagrams in a GSO batch must be aligned to the segment size"
                );
            } else {
                // We can append/coalesce the next packet into the current
                // datagram.
                if ack_eliciting {
                    let probes = &mut self.spaces[space_id].loss_probes;
                    *probes = probes.saturating_sub(1);
                }
                // Finish current packet without adding extra padding
                if let Some(builder) = builder_storage.take() {
                    builder.finish_and_track(now, self, sent_frames.take(), buf);
                }
            }

            debug_assert!(buf_capacity - buf.len() + tag_len >= self.min_datagram_space());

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

            debug_assert!(
                builder_storage.is_none() && sent_frames.is_none(),
                "Previous packet must have been finished"
            );

            let builder = builder_storage.insert(PacketBuilder::new(
                &PacketStart {
                    now,
                    space_id,
                    dst_cid: self.rem_cids.active(),
                    buffer_capacity: buf_capacity,
                    datagram_start,
                    ack_eliciting,
                },
                buf,
                self,
            )?);
            coalesce = coalesce && !builder.short_header;

            // https://tools.ietf.org/html/draft-ietf-quic-transport-34#section-14.1
            pad_datagram |=
                space_id == SpaceId::Initial && (self.side.is_client() || ack_eliciting);

            if close {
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
                        builder.max_size - frame::ConnectionClose::SIZE_BOUND,
                    );
                }

                self.write_close(space_id, buf, builder.max_size);
                if space_id == self.highest_space {
                    // Don't send another close packet
                    self.close = false;
                    // `CONNECTION_CLOSE` is the final packet
                    break;
                }
                // Send a close frame in every possible space for robustness, per RFC9000
                // "Immediate Close during the Handshake". Don't bother trying to send anything
                // else.
                space_idx += 1;
                continue;
            }

            // Send an off-path PATH_RESPONSE. Prioritized over on-path data to ensure that path
            // validation can occur while the link is saturated.
            if space_id == SpaceId::Data
                && num_datagrams == 1
                && let Some(response) = self.path_responses.pop_off_path(self.path.remote)
            {
                // The packet was started just above
                let builder = builder_storage.take()?;
                return Some(self.send_path_response(now, builder, response, buf));
            }

            let sent =
                self.populate_packet(now, space_id, buf, builder.max_size, builder.exact_number);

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
                    && (buf_capacity - builder.datagram_start) == self.path.current_mtu() as usize
                    && self.datagrams.outgoing.is_empty()),
                "SendableFrames was {can_send:?}, but only ACKs have been written"
            );
            pad_datagram |= sent.requires_padding;

            if sent.largest_acked.is_some() {
                self.spaces[space_id].pending_acks.acks_sent();
                self.timers.stop(Timer::MaxAckDelay);
                self.next_bundled_ack_time = Some(now + self.next_bundled_ack_delay());
            }

            // Keep information about the packet around until it gets finalized
            sent_frames = Some(sent);

            // Don't increment space_idx.
            // We stay in the current space and check if there is more data to send.
        }

        // Finish the last packet
        if let Some(mut builder) = builder_storage {
            if pad_datagram {
                builder.pad_to(min_mtu);
            }

            // If this datagram is a loss probe and `segment_size` is larger than `min_mtu`,
            // then padding it to `segment_size` would risk failure to recover from a reduction in
            // path MTU.
            // Loss probes are the only packets for which we might grow `buf_capacity`
            // by less than `segment_size`.
            if pad_datagram_to_mtu && buf_capacity >= datagram_start + segment_size {
                builder.pad_to(to_u16(segment_size));
            }

            let last_packet_number = builder.exact_number;
            builder.finish_and_track(now, self, sent_frames, buf);
            self.path
                .congestion
                .on_sent(now, buf.len() as u64, last_packet_number);
        }

        self.app_limited = buf.is_empty() && !congestion_blocked;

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

    /// Writes the frame that tells the peer in this space that the connection is closed
    fn write_close(&self, space_id: SpaceId, buf: &mut Vec<u8>, max_size: usize) {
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

    /// Finishes a packet with the answer to a `PATH_CHALLENGE` that came from another path
    fn send_path_response(
        &mut self,
        now: Instant,
        mut builder: PacketBuilder,
        response: PathResponse,
        buf: &mut Vec<u8>,
    ) -> Transmit {
        let PathResponse {
            token,
            remote: destination,
            is_expandable,
            ..
        } = response;
        trace!("PATH_RESPONSE {:08x} (off-path)", token);
        buf.write(frame::FrameType::PATH_RESPONSE);
        buf.write(token);
        self.stats.frame_tx.path_response += 1;
        if is_expandable {
            builder.pad_to(MIN_INITIAL_SIZE);
        }
        builder.finish_and_track(
            now,
            self,
            Some(SentFrames {
                non_retransmits: true,
                is_off_path: true,
                ..SentFrames::default()
            }),
            buf,
        );
        self.stats.udp_tx.on_sent(1, buf.len());
        Transmit {
            destination,
            size: buf.len(),
            ecn: None,
            segment_size: None,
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

    /// Send `PATH_CHALLENGE` for a previous path if necessary
    fn send_path_challenge(&mut self, now: Instant, buf: &mut Vec<u8>) -> Option<Transmit> {
        let (prev_cid, prev_path) = self.prev_path.as_mut()?;
        let challenge = prev_path.challenge.as_mut()?;
        if !mem::take(&mut challenge.is_pending) {
            return None;
        }
        let token = challenge.token;
        let destination = prev_path.remote;
        let dst_cid = *prev_cid;
        debug_assert_eq!(
            self.highest_space,
            SpaceId::Data,
            "PATH_CHALLENGE queued without 1-RTT keys"
        );
        buf.reserve(MIN_INITIAL_SIZE as usize);

        let buf_capacity = buf.capacity();

        // Use the previous CID to avoid linking the new path with the previous path. We
        // don't bother accounting for possible retirement of that prev_cid because this is
        // sent once, immediately after migration, when the CID is known to be valid. Even
        // if a post-migration packet caused the CID to be retired, it's fair to pretend
        // this is sent first.
        let mut builder = PacketBuilder::new(
            &PacketStart {
                now,
                space_id: SpaceId::Data,
                dst_cid,
                buffer_capacity: buf_capacity,
                datagram_start: 0,
                ack_eliciting: false,
            },
            buf,
            self,
        )?;
        trace!("validating previous path with PATH_CHALLENGE {:08x}", token);
        buf.write(frame::FrameType::PATH_CHALLENGE);
        buf.write(token);
        self.stats.frame_tx.path_challenge += 1;

        // An endpoint MUST expand datagrams that contain a PATH_CHALLENGE frame
        // to at least the smallest allowed maximum datagram size of 1200 bytes,
        // unless the anti-amplification limit for the path does not permit
        // sending a datagram of this size
        builder.pad_to(MIN_INITIAL_SIZE);

        builder.finish(self, buf);
        self.stats.udp_tx.on_sent(1, buf.len());

        Some(Transmit {
            destination,
            size: buf.len(),
            ecn: None,
            segment_size: None,
            src_ip: self.local_ip,
        })
    }

    /// The keys that protect the packets we send in `space`
    #[expect(
        clippy::expect_used,
        reason = "`space_can_send` keeps spaces without keys from sending, and a packet must never go out without protection"
    )]
    fn local_keys(&self, space: SpaceId) -> (&dyn HeaderKey, &dyn PacketKey) {
        self.spaces[space]
            .crypto
            .as_ref()
            .map(|keys| (&*keys.header.local, &*keys.packet.local))
            .or_else(|| {
                let keys = self.zero_rtt_crypto.as_ref()?;
                (space == SpaceId::Data).then_some((&*keys.header, &*keys.packet))
            })
            .expect("nothing is sent in a space without keys")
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

    /// Process `ConnectionEvent`s generated by the associated `Endpoint`
    ///
    /// Will execute protocol logic upon receipt of a connection event, in turn preparing signals
    /// (including application `Event`s, `EndpointEvent`s and outgoing datagrams) that should be
    /// extracted through the relevant methods.
    pub fn handle_event(&mut self, event: ConnectionEvent) {
        use ConnectionEventInner::{Datagram, NewIdentifiers};
        match event.0 {
            Datagram(DatagramConnectionEvent {
                now,
                remote,
                ecn,
                first_decode,
                remaining,
            }) => {
                // If this packet could initiate a migration and we're a client or a server that
                // forbids migration, drop the datagram. This could be relaxed to heuristically
                // permit NAT-rebinding-like migration.
                if remote != self.path.remote && !self.side.remote_may_migrate() {
                    trace!("discarding packet from unrecognized peer {}", remote);
                    return;
                }

                let was_anti_amplification_blocked = self.anti_amplification_blocked();

                let datagram_len =
                    first_decode.len() + remaining.as_ref().map_or(0, bytes::BytesMut::len);
                let arrival = Arrival {
                    now,
                    remote,
                    ecn,
                    datagram_len,
                };
                self.stats.udp_rx.datagrams += 1;
                self.stats.udp_rx.bytes += from_usize(datagram_len);

                let dst_cid = *first_decode.dst_cid();
                self.handle_decode(arrival, first_decode);
                if let Some(data) = remaining {
                    self.handle_coalesced(arrival, dst_cid, data);
                }

                // A packet of the datagram may have triggered a migration, so this can be another
                // path than before
                let is_anti_amplification_blocked = self.anti_amplification_blocked();
                if remote == self.path.remote {
                    self.path.total_recvd = self
                        .path
                        .total_recvd
                        .saturating_add(from_usize(datagram_len));
                }

                if was_anti_amplification_blocked || is_anti_amplification_blocked {
                    // A prior attempt to set the loss detection timer may have failed due to
                    // anti-amplification, so ensure it's set now. Prevents a handshake deadlock if
                    // the server's first flight is lost.
                    self.set_loss_detection_timer(now);
                }
            }
            NewIdentifiers(ids, now) => {
                self.local_cid_state.new_cids(&ids, now);
                ids.into_iter().rev().for_each(|frame| {
                    self.spaces[SpaceId::Data].pending.new_cids.push(frame);
                });
                // Update Timer::PushNewCid
                if self.timers.get(Timer::PushNewCid).is_none_or(|x| x <= now) {
                    self.reset_cid_retirement();
                }
            }
        }
    }

    /// Process timer expirations
    ///
    /// Executes protocol logic, potentially preparing signals (including application `Event`s,
    /// `EndpointEvent`s and outgoing datagrams) that should be extracted through the relevant
    /// methods.
    ///
    /// It is most efficient to call this immediately after the system clock reaches the latest
    /// `Instant` that was output by `poll_timeout`; however spurious extra calls will simply
    /// no-op and therefore are safe.
    pub fn handle_timeout(&mut self, now: Instant) {
        for &timer in &Timer::VALUES {
            if !self.timers.is_expired(timer, now) {
                continue;
            }
            self.timers.stop(timer);
            trace!(timer = ?timer, "timeout");
            match timer {
                Timer::Close => {
                    self.state = State::Drained;
                    self.endpoint_events.push_back(EndpointEventInner::Drained);
                }
                Timer::Idle => {
                    self.kill(ConnectionError::TimedOut);
                }
                Timer::KeepAlive => {
                    trace!("sending keep-alive");
                    self.ping();
                }
                Timer::LossDetection => {
                    self.on_loss_detection_timeout(now);
                }
                Timer::KeyDiscard => {
                    self.zero_rtt_crypto = None;
                    self.prev_crypto = None;
                }
                Timer::PathValidation => {
                    debug!("path validation failed");
                    if let Some((_, prev)) = self.prev_path.take() {
                        self.path = prev;
                    }
                    self.path.challenge = None;
                    self.timers.stop(Timer::PathChallenge);
                    self.refresh_reset_token();
                    // The packets in flight on the previous path need it again
                    self.set_loss_detection_timer(now);
                }
                Timer::PathChallenge => {
                    if let Some(challenge) = &mut self.path.challenge {
                        challenge.is_pending = true;
                    }
                }
                Timer::Pacing => trace!("pacing timer expired"),
                Timer::PushNewCid => {
                    // Update `retire_prior_to` field in NEW_CONNECTION_ID frame
                    let num_new_cid = self.local_cid_state.on_cid_timeout().into();
                    if !self.state.is_closed() {
                        trace!(
                            "push a new cid to peer RETIRE_PRIOR_TO field {}",
                            self.local_cid_state.retire_prior_to()
                        );
                        self.endpoint_events
                            .push_back(EndpointEventInner::NeedIdentifiers(now, num_new_cid));
                    }
                }
                Timer::MaxAckDelay => {
                    trace!("max ack delay reached");
                    // This timer is only armed in the Data space
                    self.spaces[SpaceId::Data]
                        .pending_acks
                        .on_max_ack_delay_timeout();
                }
            }
        }
    }

    /// Close a connection immediately
    ///
    /// This does not ensure delivery of outstanding data. It is the application's responsibility to
    /// call this only when all important communications have been completed, e.g. by calling
    /// [`SendStream::finish`] on outstanding streams and waiting for the corresponding
    /// [`StreamEvent::Finished`] event.
    ///
    /// If [`Streams::send_streams`] returns 0, all outstanding stream data has been
    /// delivered. There may still be data from the peer that has not been received.
    ///
    /// [`StreamEvent::Finished`]: crate::StreamEvent::Finished
    pub fn close(&mut self, now: Instant, error_code: VarInt, reason: Bytes) {
        self.close_inner(
            now,
            Close::Application(frame::ApplicationClose { error_code, reason }),
        );
    }

    fn close_inner(&mut self, now: Instant, reason: Close) {
        let was_closed = self.state.is_closed();
        if !was_closed {
            self.close_common();
            self.set_close_timer(now);
            self.close = true;
            self.state = State::Closed(state::Closed { reason });
        }
    }

    /// Control datagrams
    pub const fn datagrams(&mut self) -> Datagrams<'_> {
        Datagrams { conn: self }
    }

    /// Returns connection statistics
    pub fn stats(&self) -> ConnectionStats {
        let mut stats = self.stats;
        stats.path.rtt = self.path.rtt.get();
        stats.path.min_rtt = self.path.rtt.min();
        stats.path.cwnd = self.path.congestion.window();
        stats.path.current_mtu = self.path.mtud.current_mtu();

        stats
    }

    /// Ping the remote endpoint
    ///
    /// Causes an ACK-eliciting packet to be transmitted.
    pub fn ping(&mut self) {
        self.spaces[self.highest_space].ping_pending = true;
    }

    /// Update traffic keys spontaneously
    ///
    /// This can be useful for testing key updates, as they otherwise only happen infrequently.
    pub fn force_key_update(&mut self) {
        if !self.is_handshake_confirmed() {
            debug!("ignoring forced key update in illegal state");
            return;
        }
        if self.prev_crypto.is_some() {
            // We already just updated, or are currently updating, the keys. Concurrent key updates
            // are illegal.
            debug!("ignoring redundant forced key update");
            return;
        }
        self.update_keys(None, false);
    }

    /// Get a session reference
    pub fn crypto_session(&self) -> &dyn crypto::Session {
        &*self.crypto
    }

    /// Whether the handshake is confirmed (RFC 9001 section 4.1.2)
    ///
    /// A server discards the handshake keys when it completes the handshake, and a client when it
    /// gets `HANDSHAKE_DONE`.
    const fn is_handshake_confirmed(&self) -> bool {
        self.state.is_established() && self.spaces.handshake.crypto.is_none()
    }

    /// Whether the connection is in the process of being established
    ///
    /// If this returns `false`, the connection may be either established or closed, signaled by the
    /// emission of a `Connected` or `ConnectionLost` message respectively.
    pub const fn is_handshaking(&self) -> bool {
        self.state.is_handshake()
    }

    /// Whether the connection is closed
    ///
    /// Closed connections cannot transport any further data. A connection becomes closed when
    /// either peer application intentionally closes it, or when either transport layer detects an
    /// error such as a time-out or certificate validation failure.
    ///
    /// A `ConnectionLost` event is emitted with details when the connection becomes closed.
    pub const fn is_closed(&self) -> bool {
        self.state.is_closed()
    }

    /// Whether there is no longer any need to keep the connection around
    ///
    /// Closed connections become drained after a brief timeout to absorb any remaining in-flight
    /// packets from the peer. All drained connections have been closed.
    pub const fn is_drained(&self) -> bool {
        self.state.is_drained()
    }

    /// For clients, if the peer accepted the 0-RTT data packets
    ///
    /// The value is meaningless until after the handshake completes.
    pub const fn accepted_0rtt(&self) -> bool {
        self.accepted_0rtt
    }

    /// Whether 0-RTT is/was possible during the handshake
    pub const fn has_0rtt(&self) -> bool {
        self.zero_rtt_enabled
    }

    /// Look up whether we're the client or server of this Connection
    pub const fn side(&self) -> Side {
        self.side.side()
    }

    /// The latest socket address for this connection's peer
    pub const fn remote_address(&self) -> SocketAddr {
        self.path.remote
    }

    /// The local IP address which was used when the peer established
    /// the connection
    ///
    /// This can be different from the address the endpoint is bound to, in case
    /// the endpoint is bound to a wildcard address like `0.0.0.0` or `::`.
    ///
    /// This will return `None` for clients, or when no `local_ip` was passed to
    /// [`Endpoint::handle()`](crate::Endpoint::handle) for the datagrams establishing this
    /// connection.
    pub const fn local_ip(&self) -> Option<IpAddr> {
        self.local_ip
    }

    /// Current best estimate of this connection's latency (round-trip-time)
    pub fn rtt(&self) -> Duration {
        self.path.rtt.get()
    }

    /// Minimum RTT seen on this path, ignoring ack delay
    pub const fn min_rtt(&self) -> Duration {
        self.path.rtt.min()
    }

    /// Current state of this connection's congestion controller, for debugging purposes
    pub fn congestion_state(&self) -> &dyn Controller {
        self.path.congestion.as_ref()
    }

    /// Resets path-specific settings.
    ///
    /// This will force-reset several subsystems related to a specific network path.
    /// Currently this is the congestion controller, round-trip estimator, pacer, and MTU
    /// discovery.
    ///
    /// This is useful when it is known the underlying network path has changed and the old
    /// state of these subsystems is no longer valid or optimal. In this case it might be
    /// faster or reduce loss to settle on optimal values by restarting from the initial
    /// configuration in the [`TransportConfig`].
    pub fn path_changed(&mut self, now: Instant) {
        self.path.reset(now, &self.config);
        self.datagrams().drop_oversized();
    }

    /// Modify the number of remotely initiated streams that may be concurrently open
    ///
    /// No streams may be opened by the peer unless fewer than `count` are already open. Large
    /// `count`s increase both minimum and worst-case memory consumption.
    pub fn set_max_concurrent_streams(&mut self, dir: Dir, count: VarInt) {
        self.streams.set_max_concurrent(dir, count);
        // If the limit was reduced, then a flow control update previously deemed insignificant may
        // now be significant.
        let pending = &mut self.spaces[SpaceId::Data].pending;
        self.streams.queue_max_stream_id(pending);
    }

    /// Current number of remotely initiated streams that may be concurrently open
    ///
    /// If the target for this limit is reduced using [`set_max_concurrent_streams`](Self::set_max_concurrent_streams),
    /// it will not change immediately, even if fewer streams are open. Instead, it will
    /// decrement by one for each time a remotely initiated stream of matching directionality is closed.
    pub fn max_concurrent_streams(&self, dir: Dir) -> u64 {
        self.streams.max_concurrent(dir)
    }

    /// See [`TransportConfig::send_window()`]
    pub const fn set_send_window(&mut self, send_window: u64) {
        self.streams.set_send_window(send_window);
    }

    /// See [`TransportConfig::receive_window()`]
    pub fn set_receive_window(&mut self, receive_window: VarInt) {
        if self.streams.set_receive_window(receive_window) {
            self.spaces[SpaceId::Data].pending.max_data = true;
        }
    }

    fn on_ack_received(
        &mut self,
        now: Instant,
        space: SpaceId,
        ack: &frame::Ack,
    ) -> Result<(), TransportError> {
        if ack.largest >= self.spaces[space].next_packet_number {
            return Err(TransportError::PROTOCOL_VIOLATION("unsent packet acked"));
        }
        // When the packet with the largest number was sent, if that number is a new maximum. The packet
        // is not known if it was not ack-eliciting and is long gone.
        let mut new_largest_sent = None;
        let packets = &mut self.spaces[space];
        if packets
            .largest_acked_packet
            .is_none_or(|pn| ack.largest > pn)
        {
            packets.largest_acked_packet = Some(ack.largest);
            new_largest_sent = packets
                .sent_packets
                .get(&ack.largest)
                .map(|info| info.time_sent);
        }

        // Avoid DoS from unreasonably huge ack ranges by filtering out just the new acks.
        let mut newly_acked = ArrayRangeSet::new();
        for range in ack {
            self.packet_number_filter.check_ack(space, range.clone())?;
            for (&pn, _) in self.spaces[space].sent_packets.range(range) {
                newly_acked.insert_one(pn);
            }
        }

        if newly_acked.is_empty() {
            return Ok(());
        }

        let mut ack_eliciting_acked = false;
        let mut ect_acked = 0;
        for packet in newly_acked.elts() {
            if let Some(info) = self.spaces[space].take(packet) {
                if let Some(acked) = info.largest_acked {
                    // Assume ACKs for all packets below the largest acknowledged in `packet` have
                    // been received. This can cause the peer to spuriously retransmit if some of
                    // our earlier ACKs were lost, but allows for simpler state tracking. See
                    // discussion at
                    // https://www.rfc-editor.org/rfc/rfc9000.html#name-limiting-ranges-by-tracking
                    self.spaces[space].pending_acks.subtract_below(acked);
                }
                ack_eliciting_acked |= info.ack_eliciting;
                ect_acked += u64::from(info.is_ect);

                // Notify MTU discovery that a packet was acked, because it might be an MTU probe
                let mtu_updated = self.path.mtud.on_acked(space, packet, info.size);
                if mtu_updated {
                    self.path
                        .congestion
                        .on_mtu_update(self.path.mtud.current_mtu());
                }

                // Notify ack frequency that a packet was acked, because it might contain an ACK_FREQUENCY frame
                self.ack_frequency.on_acked(packet);

                self.on_packet_acked(now, info);
            }
        }

        self.path.congestion.on_end_acks(
            now,
            self.path.in_flight.bytes,
            self.app_limited,
            self.spaces[space].largest_acked_packet,
        );

        if let Some(sent) = new_largest_sent
            && ack_eliciting_acked
        {
            let ack_delay = if space == SpaceId::Data {
                cmp::min(
                    self.ack_frequency.peer_max_ack_delay,
                    ack_delay(ack.delay, self.peer_params.ack_delay_exponent.0),
                )
            } else {
                Duration::from_micros(0)
            };
            let rtt = now.saturating_duration_since(sent);
            self.path.rtt.update(ack_delay, rtt);
            if self.path.first_packet_after_rtt_sample.is_none() {
                self.path.first_packet_after_rtt_sample =
                    Some((space, self.spaces[space].next_packet_number));
            }
        }

        // Must be called before crypto/pto_count are clobbered
        self.detect_lost_packets(now, space, true);

        if self.peer_completed_address_validation() {
            self.pto_count = 0;
        }

        // Explicit congestion notification
        if self.path.sending_ecn && ect_acked > 0 {
            if let Some(ecn) = ack.ecn {
                // We only examine ECN counters from ACKs that we are certain we received in transmit
                // order, allowing us to compute an increase in ECN counts to compare against the number
                // of newly acked packets that remains well-defined in the presence of arbitrary packet
                // reordering.
                if let Some(sent) = new_largest_sent {
                    self.process_ecn(now, space, ect_acked, ecn, sent);
                }
            } else {
                // We always start out sending ECN, so any ack that doesn't acknowledge it disables it.
                debug!("ECN not acknowledged by peer");
                self.path.sending_ecn = false;
            }
        }

        self.set_loss_detection_timer(now);
        Ok(())
    }

    /// Process a new ECN block from an in-order ACK
    fn process_ecn(
        &mut self,
        now: Instant,
        space: SpaceId,
        newly_acked: u64,
        ecn: frame::EcnCounts,
        largest_sent_time: Instant,
    ) {
        match self.spaces[space].detect_ecn(newly_acked, ecn) {
            Err(e) => {
                debug!("halting ECN due to verification failure: {}", e);
                self.path.sending_ecn = false;
                // Wipe out the existing value because it might be garbage and could interfere with
                // future attempts to use ECN on new paths.
                self.spaces[space].ecn_feedback = frame::EcnCounts::ZERO;
            }
            Ok(false) => {}
            Ok(true) => {
                self.stats.path.congestion_events += 1;
                self.path
                    .congestion
                    .on_congestion_event(now, largest_sent_time, false, 0);
            }
        }
    }

    // Not timing-aware, so it's safe to call this for inferred acks, such as arise from
    // high-latency handshakes
    fn on_packet_acked(&mut self, now: Instant, info: SentPacket) {
        self.remove_in_flight(&info);
        if info.ack_eliciting && self.path.challenge.is_none() {
            // Only pass ACKs to the congestion controller if we are not validating the current
            // path, so as to ignore any ACKs from older paths still coming in.
            self.path.congestion.on_ack(
                now,
                info.time_sent,
                info.size.into(),
                self.app_limited,
                &self.path.rtt,
            );
        }

        // Update state for confirmed delivery of frames
        if let Some(retransmits) = info.retransmits.get() {
            for (id, _) in &retransmits.reset_stream {
                self.streams.reset_acked(*id);
            }
        }

        for frame in info.stream_frames {
            self.streams.received_ack_of(frame);
        }
    }

    /// Drops the previous keys, or those for 0-RTT, when packets that need them are no longer
    /// expected
    fn set_key_discard_timer(&mut self, now: Instant, space: SpaceId) {
        self.timers
            .set(Timer::KeyDiscard, now + self.pto(space) * 3);
    }

    fn on_loss_detection_timeout(&mut self, now: Instant) {
        if let Some((_, pn_space)) = self.loss_time_and_space() {
            // Time threshold loss Detection
            self.detect_lost_packets(now, pn_space, false);
            self.set_loss_detection_timer(now);
            return;
        }

        let Some((_, space)) = self.pto_time_and_space(now) else {
            error!("PTO expired while unset");
            return;
        };
        trace!(
            in_flight = self.path.in_flight.bytes,
            count = self.pto_count,
            ?space,
            "PTO fired"
        );

        let count = match self.path.in_flight.ack_eliciting {
            // A PTO when we're not expecting any ACKs must be due to handshake anti-amplification
            // deadlock preventions
            0 => {
                debug_assert!(!self.peer_completed_address_validation());
                1
            }
            // Conventional loss probe
            _ => 2,
        };
        self.spaces[space].loss_probes = self.spaces[space].loss_probes.saturating_add(count);
        // The peer may only have the keys of another space, or may have discarded those of this
        // one (RFC 9002 section 6.2.4)
        for other in SpaceId::iter().filter(|&other| other != space) {
            let other = &mut self.spaces[other];
            if other.crypto.is_some() && other.has_in_flight() {
                other.loss_probes = other.loss_probes.max(1);
            }
        }
        self.pto_count = self.pto_count.saturating_add(1);
        self.set_loss_detection_timer(now);
    }

    fn detect_lost_packets(&mut self, now: Instant, pn_space: SpaceId, due_to_ack: bool) {
        let mut lost_packets = Vec::<u64>::new();
        let mut largest_lost_sent = None;
        let mut lost_mtu_probe = None;
        let in_flight_mtu_probe = self.path.mtud.in_flight_mtu_probe();
        let rtt = self.path.rtt.conservative();
        let loss_delay = cmp::max(rtt.mul_f32(self.config.time_threshold), TIMER_GRANULARITY);

        // Packets only count as lost once a later one is acknowledged
        let Some(largest_acked_packet) = self.spaces[pn_space].largest_acked_packet else {
            return;
        };
        let packet_threshold = u64::from(self.config.packet_threshold);
        let mut size_of_lost_packets = 0u64;

        // InPersistentCongestion: Determine if all packets in the time period before the newest
        // lost packet, including the edges, are marked lost. PTO computation must always
        // include max ACK delay, i.e. operate as if in Data space (see RFC9001 §7.6.1).
        let congestion_period =
            self.pto(SpaceId::Data) * self.config.persistent_congestion_threshold;
        let mut persistent_congestion_start: Option<Instant> = None;
        let mut prev_packet = None;
        let mut in_persistent_congestion = false;

        let space = &mut self.spaces[pn_space];
        space.loss_time = None;

        for (&packet, info) in space.sent_packets.range(0..largest_acked_packet) {
            if prev_packet != Some(packet.wrapping_sub(1)) {
                // An intervening packet was acknowledged
                persistent_congestion_start = None;
            }

            // Packets sent before now - loss_delay are deemed lost.
            // However, we avoid this subtraction as it can panic and there's no
            // saturating equivalent of this substraction operation with a Duration.
            let packet_too_old = now.saturating_duration_since(info.time_sent) >= loss_delay;
            if packet_too_old || largest_acked_packet >= packet + packet_threshold {
                if Some(packet) == in_flight_mtu_probe {
                    // Lost MTU probes are not included in `lost_packets`, because they should not
                    // trigger a congestion control response
                    lost_mtu_probe = in_flight_mtu_probe;
                } else {
                    lost_packets.push(packet);
                    largest_lost_sent = Some(info.time_sent);
                    size_of_lost_packets += u64::from(info.size);
                    if info.ack_eliciting && due_to_ack {
                        match persistent_congestion_start {
                            // Two ACK-eliciting packets lost more than congestion_period apart, with no
                            // ACKed packets in between
                            Some(start) if info.time_sent - start > congestion_period => {
                                in_persistent_congestion = true;
                            }
                            // Persistent congestion must start after the first RTT sample
                            None if self
                                .path
                                .first_packet_after_rtt_sample
                                .is_some_and(|x| x < (pn_space, packet)) =>
                            {
                                persistent_congestion_start = Some(info.time_sent);
                            }
                            _ => {}
                        }
                    }
                }
            } else {
                let next_loss_time = info.time_sent + loss_delay;
                space.loss_time = Some(
                    space
                        .loss_time
                        .map_or(next_loss_time, |x| cmp::min(x, next_loss_time)),
                );
                persistent_congestion_start = None;
            }

            prev_packet = Some(packet);
        }

        // OnPacketsLost
        if let Some(largest_lost_sent) = largest_lost_sent {
            let old_bytes_in_flight = self.path.in_flight.bytes;
            self.stats.path.lost_packets += lost_packets.len() as u64;
            self.stats.path.lost_bytes += size_of_lost_packets;
            trace!(
                "packets lost: {:?}, bytes lost: {}",
                lost_packets, size_of_lost_packets
            );

            for &packet in &lost_packets {
                let Some(info) = self.spaces[pn_space].take(packet) else {
                    continue;
                };
                self.remove_in_flight(&info);
                for frame in info.stream_frames {
                    self.streams.retransmit(frame);
                }
                self.spaces[pn_space].pending |= info.retransmits;
                self.path.mtud.on_non_probe_lost(packet, info.size);
            }

            if self.path.mtud.black_hole_detected(now) {
                self.stats.path.black_holes_detected += 1;
                self.path
                    .congestion
                    .on_mtu_update(self.path.mtud.current_mtu());
                self.datagrams().drop_oversized();
            }

            // Don't apply congestion penalty for lost ack-only packets
            let lost_ack_eliciting = old_bytes_in_flight != self.path.in_flight.bytes;

            if lost_ack_eliciting {
                self.stats.path.congestion_events += 1;
                self.path.congestion.on_congestion_event(
                    now,
                    largest_lost_sent,
                    in_persistent_congestion,
                    size_of_lost_packets,
                );
            }
        }

        if let Some(packet) = lost_mtu_probe {
            self.on_mtu_probe_lost(packet);
        }
    }

    fn on_mtu_probe_lost(&mut self, packet: u64) {
        if let Some(info) = self.spaces[SpaceId::Data].take(packet) {
            self.remove_in_flight(&info);
            self.path.mtud.on_probe_lost();
            self.stats.path.lost_plpmtud_probes += 1;
        }
    }

    fn loss_time_and_space(&self) -> Option<(Instant, SpaceId)> {
        SpaceId::iter()
            .filter_map(|id| Some((self.spaces[id].loss_time?, id)))
            .min_by_key(|&(time, _)| time)
    }

    fn pto_time_and_space(&self, now: Instant) -> Option<(Instant, SpaceId)> {
        let backoff = 2u32.pow(self.pto_count.min(MAX_BACKOFF_EXPONENT));
        let mut duration = self.path.rtt.pto_base() * backoff;

        let mut result = None;
        for space in SpaceId::iter() {
            if !self.spaces[space].has_in_flight() {
                continue;
            }
            if space == SpaceId::Data {
                // Skip ApplicationData until the handshake is confirmed.
                if !self.is_handshake_confirmed() {
                    break;
                }
                // Include max_ack_delay and backoff for ApplicationData.
                duration += self.ack_frequency.max_ack_delay_for_pto() * backoff;
            }
            let Some(last_ack_eliciting) = self.spaces[space].time_of_last_ack_eliciting_packet
            else {
                continue;
            };
            let pto = last_ack_eliciting + duration;
            if result.is_none_or(|(earliest_pto, _)| pto < earliest_pto) {
                result = Some((pto, space));
            }
        }
        if result.is_none() && !self.peer_completed_address_validation() {
            // The server may wait for a sign that it has the right address before it sends more
            let space = match self.highest_space {
                SpaceId::Initial => SpaceId::Initial,
                SpaceId::Handshake | SpaceId::Data => SpaceId::Handshake,
            };
            return Some((now + duration, space));
        }
        result
    }

    fn peer_completed_address_validation(&self) -> bool {
        if self.side.is_server() || self.state.is_closed() {
            return true;
        }
        // The server is guaranteed to have validated our address if any of our handshake or 1-RTT
        // packets are acknowledged or we've seen HANDSHAKE_DONE and discarded handshake keys.
        self.spaces[SpaceId::Handshake]
            .largest_acked_packet
            .is_some()
            || self.spaces[SpaceId::Data].largest_acked_packet.is_some()
            || self.is_handshake_confirmed()
    }

    fn set_loss_detection_timer(&mut self, now: Instant) {
        if self.state.is_closed() {
            // No loss detection takes place on closed connections, and `close_common` already
            // stopped time timer. Ensure we don't restart it inadvertently, e.g. in response to a
            // reordered packet being handled by state-insensitive code.
            return;
        }

        if let Some((loss_time, _)) = self.loss_time_and_space() {
            // Time threshold loss detection.
            self.timers.set(Timer::LossDetection, loss_time);
            return;
        }

        if self.anti_amplification_blocked() {
            // We wouldn't be able to send anything, so don't bother.
            self.timers.stop(Timer::LossDetection);
            return;
        }

        if self.path.in_flight.ack_eliciting == 0 && self.peer_completed_address_validation() {
            // There is nothing to detect lost, so no timer is set. However, the client needs to arm
            // the timer if the server might be blocked by the anti-amplification limit.
            self.timers.stop(Timer::LossDetection);
            return;
        }

        // Determine which PN space to arm PTO for.
        // Calculate PTO duration
        if let Some((timeout, _)) = self.pto_time_and_space(now) {
            self.timers.set(Timer::LossDetection, timeout);
        } else {
            self.timers.stop(Timer::LossDetection);
        }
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
    fn anti_amplification_blocked(&self) -> bool {
        self.path.amplification_budget() < from_usize(self.min_datagram_space())
    }

    /// Probe Timeout
    fn pto(&self, space: SpaceId) -> Duration {
        let max_ack_delay = match space {
            SpaceId::Initial | SpaceId::Handshake => Duration::ZERO,
            SpaceId::Data => self.ack_frequency.max_ack_delay_for_pto(),
        };
        self.path.rtt.pto_base() + max_ack_delay
    }

    fn on_packet_authenticated(
        &mut self,
        now: Instant,
        space_id: SpaceId,
        ecn: Option<EcnCodepoint>,
        packet: Option<u64>,
        spin: bool,
        is_1rtt: bool,
    ) {
        let Some(packet) = packet else {
            return;
        };
        self.total_authed_packets += 1;
        self.reset_keep_alive(now);
        self.reset_idle_timeout(now, space_id);
        self.permit_idle_reset = true;
        self.receiving_ecn |= ecn.is_some();
        if let Some(x) = ecn {
            let space = &mut self.spaces[space_id];
            space.ecn_counters += x;

            if x.is_ce() {
                space.pending_acks.set_immediate_ack_required();
            }
        }

        if self.side.is_server() {
            if self.spaces[SpaceId::Initial].crypto.is_some() && space_id == SpaceId::Handshake {
                // A server stops sending and processing Initial packets when it receives its first Handshake packet.
                self.discard_space(now, SpaceId::Initial);
            }
            if self.zero_rtt_crypto.is_some()
                && is_1rtt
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
            self.spin = self.side.is_client() ^ spin;
        }
    }

    fn reset_idle_timeout(&mut self, now: Instant, space: SpaceId) {
        let Some(timeout) = self.idle_timeout else {
            return;
        };
        if self.state.is_closed() {
            self.timers.stop(Timer::Idle);
            return;
        }
        let dt = cmp::max(timeout, 3 * self.pto(space));
        self.timers.set(Timer::Idle, now + dt);
    }

    fn reset_keep_alive(&mut self, now: Instant) {
        let interval = match self.config.keep_alive_interval {
            Some(x) if self.state.is_established() => x,
            _ => return,
        };
        self.timers.set(Timer::KeepAlive, now + interval);
    }

    fn reset_cid_retirement(&mut self) {
        if let Some(t) = self.local_cid_state.next_timeout() {
            self.timers.set(Timer::PushNewCid, t);
        }
    }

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

    fn init_0rtt(&mut self) {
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

    fn read_crypto(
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

    fn write_crypto(&mut self) {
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

    /// Switch to stronger cryptography during handshake
    fn upgrade_crypto(&mut self, space: SpaceId, crypto: Keys) {
        debug_assert!(
            self.spaces[space].crypto.is_none(),
            "already reached packet space {space:?}"
        );
        trace!("{:?} keys ready", space);
        if space == SpaceId::Data {
            // Precompute the first key update
            self.next_crypto = self.crypto.next_1rtt_keys();
        }

        self.spaces[space].crypto = Some(crypto);
        debug_assert!(space as usize > self.highest_space as usize);
        self.highest_space = space;
        if space == SpaceId::Data && self.side.is_client() {
            // Discard 0-RTT keys because 1-RTT keys are available.
            self.zero_rtt_crypto = None;
        }
    }

    fn discard_space(&mut self, now: Instant, space_id: SpaceId) {
        debug_assert_ne!(space_id, SpaceId::Data);
        trace!("discarding {:?} keys", space_id);
        if space_id == SpaceId::Initial {
            // No longer needed
            if let ConnectionSide::Client { token, .. } = &mut self.side {
                *token = Bytes::new();
            }
        }
        self.pto_count = 0;
        let space = &mut self.spaces[space_id];
        space.crypto = None;
        space.time_of_last_ack_eliciting_packet = None;
        space.loss_time = None;
        let sent_packets = mem::take(&mut space.sent_packets);
        for packet in sent_packets.into_values() {
            self.remove_in_flight(&packet);
        }
        self.set_loss_detection_timer(now);
    }

    /// Handles the packets after the first one, which had the connection ID `dst_cid`
    fn handle_coalesced(&mut self, arrival: Arrival, dst_cid: ConnectionId, data: BytesMut) {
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

    fn handle_decode(&mut self, arrival: Arrival, partial_decode: PartialDecode) {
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
        if let Some(decoded) = packet_crypto::unprotect_header(
            partial_decode,
            &self.spaces,
            self.zero_rtt_crypto.as_ref(),
            self.peer_params.stateless_reset_token,
        ) {
            self.handle_packet(arrival, decoded.packet, decoded.stateless_reset);
        }
    }

    fn handle_packet(&mut self, arrival: Arrival, packet: Option<Packet>, stateless_reset: bool) {
        let Arrival {
            now, remote, ecn, ..
        } = arrival;
        self.stats.udp_rx.ios += 1;
        if let Some(ref packet) = packet {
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

        let decrypted = packet.ok_or(None::<TransportError>).and_then(|mut packet| {
            let number = self.decrypt_packet(now, &mut packet)?;
            Ok((packet, number))
        });
        let result = match decrypted {
            _ if stateless_reset => {
                debug!("got stateless reset");
                Err(ConnectionError::Reset)
            }
            Err(Some(e)) => {
                warn!("illegal packet: {}", e);
                Err(e.into())
            }
            Err(None) => {
                debug!("failed to authenticate packet");
                self.authentication_failures += 1;
                let is_over_limit =
                    self.spaces[self.highest_space]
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
            Ok((packet, number)) => {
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
        if !self.state.is_closed() {
            let spin_bit = matches!(packet.header, Header::Short { spin: true, .. });
            self.on_packet_authenticated(
                now,
                packet.header.space(),
                ecn,
                number,
                spin_bit,
                packet.header.is_1rtt(),
            );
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
    fn finish_packet(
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
    fn discards(&mut self, header: &Header, number: Option<u64>) -> bool {
        if !header.is_protected() && (self.side.is_server() || !self.state.is_handshake()) {
            // Anybody can send these, so they say nothing about the peer
            debug!("discarding unexpected packet without protection");
            return true;
        }
        let is_duplicate = |n| self.spaces[header.space()].dedup.insert(n);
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

    fn process_decrypted_packet(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        number: Option<u64>,
        packet: Packet,
    ) -> Result<(), ConnectionError> {
        match self.state {
            State::Established => {
                match (packet.header.space(), number) {
                    (SpaceId::Data, Some(number)) => {
                        self.process_payload(now, remote, number, packet)?;
                    }
                    _ => self.process_early_payload(now, packet)?,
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
                let supported = packet
                    .payload
                    .chunks(4)
                    .any(|x| match <[u8; 4]>::try_from(x) {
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

    /// Starts over with the token of a Retry packet
    fn process_retry(&mut self, now: Instant, rem_cid: ConnectionId, packet: Packet) {
        if self.total_authed_packets > 0
                    || rem_cid == self.rem_cids.active()
                    || packet.payload.len() <= 16 // token + 16 byte tag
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

        let token_len = packet.payload.len() - 16;
        if let ConnectionSide::Client { token, .. } = &mut self.side {
            *token = packet.payload.freeze().split_to(token_len);
        }
        self.state = State::handshake(false);
    }

    /// Processes a Handshake packet while the handshake is not complete
    fn process_handshake_packet(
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
    fn process_initial_packet(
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
                code: TransportErrorCode::crypto(0x6d),
                frame: None,
                reason: "transport parameters missing".into(),
            })
    }

    /// Process an Initial or Handshake packet payload
    fn process_early_payload(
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
                self.streams.received_stop_sending(id, error_code)?;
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

    /// The peer no longer uses one of our connection IDs
    fn process_retire_connection_id(
        &mut self,
        now: Instant,
        sequence: u64,
    ) -> Result<(), TransportError> {
        let allow_more_cids = self
            .local_cid_state
            .on_cid_retirement(sequence, self.peer_params.issue_cids_limit())?;
        // The peer may not have got it yet
        self.spaces[SpaceId::Data]
            .pending
            .new_cids
            .retain(|cid| cid.sequence != sequence);
        self.endpoint_events
            .push_back(EndpointEventInner::RetireConnectionId(
                now,
                sequence,
                allow_more_cids,
            ));
        Ok(())
    }

    /// The peer offers another connection ID
    fn process_new_connection_id(&mut self, frame: NewConnectionId) -> Result<(), TransportError> {
        trace!(
            sequence = frame.sequence,
            id = %frame.id,
            retire_prior_to = frame.retire_prior_to,
        );
        if self.rem_cids.active().is_empty() {
            return Err(TransportError::PROTOCOL_VIOLATION(
                "NEW_CONNECTION_ID when CIDs aren't in use",
            ));
        }
        if frame.retire_prior_to > frame.sequence {
            return Err(TransportError::PROTOCOL_VIOLATION(
                "NEW_CONNECTION_ID retiring unissued CIDs",
            ));
        }

        match self.rem_cids.insert(frame) {
            Ok(None) => {}
            Ok(Some((retired, reset_token))) => {
                self.spaces[SpaceId::Data].pending.retire_cids(retired)?;
                self.set_reset_token(reset_token);
            }
            Err(InsertError::ExceedsLimit) => {
                return Err(TransportError::CONNECTION_ID_LIMIT_ERROR(""));
            }
            Err(InsertError::Conflict) => {
                return Err(TransportError::PROTOCOL_VIOLATION(
                    "NEW_CONNECTION_ID contradicts an earlier one",
                ));
            }
            Err(InsertError::Retired) => {
                trace!("discarding already-retired");
                // RETIRE_CONNECTION_ID might not have been previously sent if e.g. a
                // range of connection IDs larger than the active connection ID limit
                // was retired all at once via retire_prior_to.
                self.spaces[SpaceId::Data]
                    .pending
                    .retire_cids(frame.sequence..frame.sequence.saturating_add(1))?;
                return Ok(());
            }
        }

        if self.side.is_server() && self.rem_cids.active_seq() == 0 {
            // We're a server still using the initial remote CID for the client, so
            // let's switch immediately to enable clientside stateless resets.
            self.update_rem_cid();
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

    /// The peer wants to know whether a path works
    fn process_path_challenge(
        &mut self,
        number: u64,
        payload_len: usize,
        token: u64,
        remote: SocketAddr,
    ) {
        self.path_responses.push(PathResponse {
            packet: number,
            token,
            remote,
            // The datagram was at least as long as the payload of this packet
            is_expandable: payload_len.saturating_mul(3) >= usize::from(MIN_INITIAL_SIZE),
        });
        if remote == self.path.remote {
            // PATH_CHALLENGE on active path, possible off-path packet forwarding
            // attack. Send a non-probing packet to recover the active path.
            if self.peer_supports_ack_frequency() {
                self.immediate_ack();
            } else {
                self.ping();
            }
        }
    }

    /// The peer answers our `PATH_CHALLENGE`
    fn process_path_response(&mut self, now: Instant, token: u64, remote: SocketAddr) {
        if let Some(challenge) = self.path.challenge
            && challenge.token == token
            && remote == self.path.remote
        {
            self.path.validated = true;
            if challenge.is_small {
                trace!("validating whether the new path takes datagrams of full size");
                self.path.challenge = Some(Challenge::new(self.rng.random()));
                self.timers
                    .set(Timer::PathValidation, now + 3 * self.pto(SpaceId::Data));
                return;
            }
            trace!("new path validated");
            self.timers.stop(Timer::PathValidation);
            self.timers.stop(Timer::PathChallenge);
            self.path.challenge = None;
            if let Some((_, ref mut prev_path)) = self.prev_path {
                prev_path.challenge = None;
            }
        } else {
            debug!(token, "ignoring invalid PATH_RESPONSE");
        }
    }

    fn migrate(&mut self, now: Instant, remote: SocketAddr) {
        trace!(%remote, "migration initiated");
        self.path_counter = self.path_counter.wrapping_add(1);
        // Reset rtt/congestion state for new path unless it looks like a NAT rebinding.
        // Note that the congestion window will not grow until validation terminates. Helps mitigate
        // amplification attacks performed by spoofing source addresses.
        let mut new_path = if remote.is_ipv4() && remote.ip() == self.path.remote.ip() {
            PathData::from_previous(remote, &self.path, self.path_counter, now)
        } else {
            let peer_max_udp_payload_size =
                u16::try_from(self.peer_params.max_udp_payload_size.into_inner())
                    .unwrap_or(u16::MAX);
            PathData::new(
                remote,
                self.allow_mtud,
                Some(peer_max_udp_payload_size),
                self.path_counter,
                now,
                &self.config,
            )
        };
        new_path.challenge = Some(Challenge::new(self.rng.random()));
        let prev_pto = self.pto(SpaceId::Data);

        let mut prev = mem::replace(&mut self.path, new_path);
        self.datagrams().drop_oversized();
        // Don't clobber the original path if the previous one hasn't been validated yet
        if prev.challenge.is_none() {
            prev.challenge = Some(Challenge::new(self.rng.random()));
            // We haven't updated the remote CID yet, this captures the remote CID we were using on
            // the previous path.
            self.prev_path = Some((self.rem_cids.active(), prev));
        }

        self.timers.set(
            Timer::PathValidation,
            now + 3 * cmp::max(self.pto(SpaceId::Data), prev_pto),
        );
        self.refresh_reset_token();
    }

    /// Handle a change in the local address, i.e. an active migration
    pub fn local_address_changed(&mut self) {
        self.update_rem_cid();
        self.ping();
    }

    /// Switch to a previously unused remote connection ID, if possible
    fn update_rem_cid(&mut self) {
        let Some((reset_token, retired)) = self.rem_cids.next() else {
            return;
        };

        // Retire the current remote CID and any CIDs we had to skip.
        self.spaces[SpaceId::Data]
            .pending
            .retire_cids
            .extend(retired);
        self.set_reset_token(reset_token);
    }

    /// Tells the endpoint that a stateless reset now comes from the address of the current path
    fn refresh_reset_token(&mut self) {
        if let Some(reset_token) = self.peer_params.stateless_reset_token {
            self.set_reset_token(reset_token);
        }
    }

    fn set_reset_token(&mut self, reset_token: ResetToken) {
        self.endpoint_events
            .push_back(EndpointEventInner::ResetToken(
                self.path.remote,
                reset_token,
            ));
        self.peer_params.stateless_reset_token = Some(reset_token);
    }

    /// Issue an initial set of connection IDs to the peer upon connection
    fn issue_first_cids(&mut self, now: Instant) {
        if self.local_cid_state.cid_len() == 0 {
            return;
        }

        // Subtract 1 to account for the CID we supplied while handshaking
        let mut n = self.peer_params.issue_cids_limit() - 1;
        if let ConnectionSide::Server { server_config } = &self.side
            && server_config.has_preferred_address()
        {
            // We also sent a CID in the transport parameters
            n -= 1;
        }
        self.endpoint_events
            .push_back(EndpointEventInner::NeedIdentifiers(now, n));
    }

    fn populate_packet(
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
    fn try_populate_acks(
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

    fn close_common(&mut self) {
        trace!("connection closed");
        for &timer in &Timer::VALUES {
            self.timers.stop(timer);
        }
    }

    fn set_close_timer(&mut self, now: Instant) {
        self.timers
            .set(Timer::Close, now + 3 * self.pto(self.highest_space));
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

    fn decrypt_packet(
        &mut self,
        now: Instant,
        packet: &mut Packet,
    ) -> Result<Option<u64>, Option<TransportError>> {
        let result = packet_crypto::decrypt_packet_body(
            packet,
            &self.spaces,
            self.zero_rtt_crypto.as_ref(),
            self.key_phase,
            self.prev_crypto.as_ref(),
            self.next_crypto.as_ref(),
        )?;

        let Some(result) = result else {
            return Ok(None);
        };

        if result.outgoing_key_update_acked
            && let Some(prev) = self.prev_crypto.as_mut()
        {
            prev.end_packet = Some((result.number, now));
            self.set_key_discard_timer(now, packet.header.space());
        }

        if result.incoming_key_update {
            trace!("key update authenticated");
            self.update_keys(Some((result.number, now)), true);
            self.set_key_discard_timer(now, packet.header.space());
        }

        Ok(Some(result.number))
    }

    fn update_keys(&mut self, end_packet: Option<(u64, Instant)>, remote: bool) {
        trace!("executing key update");
        // Generate keys for the key phase after the one we're switching to, store them in
        // `next_crypto`, make the contents of `next_crypto` current, and move the current keys into
        // `prev_crypto`.
        let (Some(new), Some(current), Some(next)) = (
            self.crypto.next_1rtt_keys(),
            self.spaces[SpaceId::Data].crypto.as_mut(),
            self.next_crypto.as_mut(),
        ) else {
            error!("no keys to update before the end of the handshake");
            return;
        };
        self.key_phase_size = new
            .local
            .confidentiality_limit()
            .saturating_sub(KEY_UPDATE_MARGIN);
        let old = mem::replace(&mut current.packet, mem::replace(next, new));
        self.spaces[SpaceId::Data].sent_with_keys = 0;
        self.prev_crypto = Some(PrevCrypto {
            crypto: old,
            end_packet,
            update_unacked: remote,
        });
        self.key_phase = !self.key_phase;
    }

    const fn peer_supports_ack_frequency(&self) -> bool {
        self.peer_params.min_ack_delay.is_some()
    }

    /// Send an `IMMEDIATE_ACK` frame to the remote endpoint
    ///
    /// According to the spec, this will result in an error if the remote endpoint does not support
    /// the Acknowledgement Frequency extension
    pub(crate) fn immediate_ack(&mut self) {
        self.spaces[self.highest_space].immediate_ack_pending = true;
    }

    /// Decodes a packet, returning its decrypted payload, so it can be inspected in tests
    #[cfg(test)]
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
            !remaining.is_some(),
            "Packets should never be coalesced in tests"
        );

        let decrypted_header = packet_crypto::unprotect_header(
            first_decode.clone(),
            &self.spaces,
            self.zero_rtt_crypto.as_ref(),
            self.peer_params.stateless_reset_token,
        )?;

        let mut packet = decrypted_header.packet?;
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
    #[cfg(test)]
    pub(crate) const fn bytes_in_flight(&self) -> u64 {
        self.path.in_flight.bytes
    }

    /// Builds a datagram with one packet that holds `frames`, whatever they are
    #[cfg(test)]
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
    #[cfg(test)]
    pub(crate) const fn last_packet_number(&self) -> u64 {
        self.spaces.data.next_packet_number - 1
    }

    #[cfg(test)]
    pub(crate) fn has_loss_detection_timer(&self) -> bool {
        self.timers.get(Timer::LossDetection).is_some()
    }

    #[cfg(test)]
    pub(crate) const fn queued_connection_ids(&self) -> usize {
        self.spaces.data.pending.new_cids.len()
    }

    /// Pretends that `count` packets were sent with the current keys
    #[cfg(test)]
    pub(crate) const fn set_sent_with_keys(&mut self, count: u64) {
        self.spaces.data.sent_with_keys = count;
    }

    #[cfg(test)]
    pub(crate) const fn key_phase(&self) -> bool {
        self.key_phase
    }

    /// Number of bytes worth of non-ack-only packets that may be sent
    #[cfg(test)]
    pub(crate) fn congestion_window(&self) -> u64 {
        self.path
            .congestion
            .window()
            .saturating_sub(self.path.in_flight.bytes)
    }

    /// Whether no timers but keepalive, idle, rtt, pushnewcid, and key discard are running
    #[cfg(test)]
    pub(crate) fn is_idle(&self) -> bool {
        Timer::VALUES
            .iter()
            .filter(|&&t| !matches!(t, Timer::KeepAlive | Timer::PushNewCid | Timer::KeyDiscard))
            .filter_map(|&t| Some((t, self.timers.get(t)?)))
            .min_by_key(|&(_, time)| time)
            .is_none_or(|(timer, _)| timer == Timer::Idle)
    }

    /// Whether explicit congestion notification is in use on outgoing packets.
    #[cfg(test)]
    pub(crate) const fn using_ecn(&self) -> bool {
        self.path.sending_ecn
    }

    /// The number of received bytes in the current path
    #[cfg(test)]
    pub(crate) const fn total_recvd(&self) -> u64 {
        self.path.total_recvd
    }

    #[cfg(test)]
    pub(crate) fn active_local_cid_seq(&self) -> (u64, u64) {
        self.local_cid_state.active_seq()
    }

    /// Instruct the peer to replace previously issued CIDs by sending a `NEW_CONNECTION_ID` frame
    /// with updated `retire_prior_to` field set to `v`
    #[cfg(test)]
    pub(crate) fn rotate_local_cid(&mut self, v: u64, now: Instant) {
        let n = self.local_cid_state.assign_retire_seq(v);
        self.endpoint_events
            .push_back(EndpointEventInner::NeedIdentifiers(now, n));
    }

    /// Check the current active remote CID sequence
    #[cfg(test)]
    pub(crate) const fn active_rem_cid_seq(&self) -> u64 {
        self.rem_cids.active_seq()
    }

    /// Returns the detected maximum udp payload size for the current path
    #[cfg(test)]
    pub(crate) const fn path_mtu(&self) -> u16 {
        self.path.current_mtu()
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

    /// Update counters to account for a packet becoming acknowledged, lost, or abandoned
    fn remove_in_flight(&mut self, packet: &SentPacket) {
        // Look for the path that `packet` was sent on, from newest to oldest
        if !self.path.remove_in_flight(packet)
            && let Some((_, path)) = &mut self.prev_path
        {
            path.remove_in_flight(packet);
        }
    }

    /// Terminate the connection instantly, without sending a close packet
    fn kill(&mut self, reason: ConnectionError) {
        self.close_common();
        self.error = Some(reason);
        self.state = State::Drained;
        self.endpoint_events.push_back(EndpointEventInner::Drained);
    }

    /// Storage size required for the largest packet known to be supported by the current path
    ///
    /// Buffers passed to [`Connection::poll_transmit`] should be at least this large.
    pub const fn current_mtu(&self) -> u16 {
        self.path.current_mtu()
    }

    /// Size of non-frame data for a 1-RTT packet
    ///
    /// Quantifies space consumed by the QUIC header and AEAD tag. All other bytes in a packet are
    /// frames. Changes if the length of the remote connection ID changes, which is expected to be
    /// rare. If `pn` is specified, may additionally change unpredictably due to variations in
    /// latency and packet loss.
    fn predict_1rtt_overhead(&self, pn: Option<u64>) -> usize {
        // Without a number, the upper bound
        let pn_len = pn.map_or(4, |pn| {
            let largest_acked = self.spaces[SpaceId::Data].largest_acked_packet;
            PacketNumber::new(pn, largest_acked.unwrap_or(0)).len()
        });

        // 1 byte for flags
        1 + self.rem_cids.active().len() + pn_len + self.tag_len_1rtt()
    }

    fn tag_len_1rtt(&self) -> usize {
        let key = self.spaces[SpaceId::Data]
            .crypto
            .as_ref()
            .map(|crypto| &*crypto.packet.local)
            .or_else(|| self.zero_rtt_crypto.as_ref().map(|x| &*x.packet));
        // If neither Data nor 0-RTT keys are available, make a reasonable tag length guess. As of
        // this writing, all QUIC cipher suites use 16-byte tags. We could return `None` instead,
        // but that would needlessly prevent sending datagrams during 0-RTT.
        key.map_or(16, super::crypto::PacketKey::tag_len)
    }

    /// Mark the path as validated, and enqueue `NEW_TOKEN` frames to be sent as appropriate
    fn on_path_validated(&mut self) {
        self.path.validated = true;
        let ConnectionSide::Server { server_config } = &self.side else {
            return;
        };
        let new_tokens = &mut self.spaces[SpaceId::Data].pending.new_tokens;
        new_tokens.clear();
        for _ in 0..server_config.validation_token.sent {
            new_tokens.push(self.path.remote);
        }
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Connection")
            .field("handshake_cid", &self.handshake_cid)
            .finish_non_exhaustive()
    }
}

/// Fields of `Connection` specific to it being client-side or server-side
enum ConnectionSide {
    Client {
        /// Sent in every outgoing Initial packet. Always empty after Initial keys are discarded
        token: Bytes,
        token_store: Arc<dyn TokenStore>,
        server_name: String,
    },
    Server {
        server_config: Arc<ServerConfig>,
    },
}

impl ConnectionSide {
    fn remote_may_migrate(&self) -> bool {
        match self {
            Self::Server { server_config } => server_config.migration,
            Self::Client { .. } => false,
        }
    }

    fn is_client(&self) -> bool {
        self.side().is_client()
    }

    fn is_server(&self) -> bool {
        self.side().is_server()
    }

    const fn side(&self) -> Side {
        match *self {
            Self::Client { .. } => Side::Client,
            Self::Server { .. } => Side::Server,
        }
    }
}

impl From<SideArgs> for ConnectionSide {
    fn from(side: SideArgs) -> Self {
        match side {
            SideArgs::Client {
                token_store,
                server_name,
            } => Self::Client {
                token: token_store.take(&server_name).unwrap_or_default(),
                token_store,
                server_name,
            },
            SideArgs::Server {
                server_config,
                pref_addr_cid: _,
                path_validated: _,
            } => Self::Server { server_config },
        }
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

/// What [`Connection::new`] needs to know about one connection
pub(crate) struct NewConnection {
    pub(crate) version: u32,
    /// The connection ID to which the client sends its first packet
    pub(crate) init_cid: ConnectionId,
    pub(crate) loc_cid: ConnectionId,
    pub(crate) rem_cid: ConnectionId,
    pub(crate) addresses: FourTuple,
    pub(crate) now: Instant,
    pub(crate) crypto: Box<dyn crypto::Session>,
    pub(crate) config: Arc<TransportConfig>,
    pub(crate) side_args: SideArgs,
}

/// Parameters to `Connection::new` specific to it being client-side or server-side
pub(crate) enum SideArgs {
    Client {
        token_store: Arc<dyn TokenStore>,
        server_name: String,
    },
    Server {
        server_config: Arc<ServerConfig>,
        pref_addr_cid: Option<ConnectionId>,
        path_validated: bool,
    },
}

impl SideArgs {
    pub(crate) const fn pref_addr_cid(&self) -> Option<ConnectionId> {
        match *self {
            Self::Client { .. } => None,
            Self::Server { pref_addr_cid, .. } => pref_addr_cid,
        }
    }

    pub(crate) const fn path_validated(&self) -> bool {
        match *self {
            Self::Client { .. } => true,
            Self::Server { path_validated, .. } => path_validated,
        }
    }

    pub(crate) const fn side(&self) -> Side {
        match *self {
            Self::Client { .. } => Side::Client,
            Self::Server { .. } => Side::Server,
        }
    }
}

/// Reasons why a connection might be lost
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConnectionError {
    /// The peer doesn't implement any supported version
    #[error("peer doesn't implement any supported version")]
    VersionMismatch,
    /// The peer violated the QUIC specification as understood by this implementation
    #[error(transparent)]
    TransportError(#[from] TransportError),
    /// The peer's QUIC stack aborted the connection automatically
    #[error("aborted by peer: {0}")]
    ConnectionClosed(frame::ConnectionClose),
    /// The peer closed the connection
    #[error("closed by peer: {0}")]
    ApplicationClosed(frame::ApplicationClose),
    /// The peer is unable to continue processing this connection, usually due to having restarted
    #[error("reset by peer")]
    Reset,
    /// Communication with the peer has lapsed for longer than the negotiated idle timeout
    ///
    /// If neither side is sending keep-alives, a connection will time out after a long enough idle
    /// period even if the peer is still reachable. See also [`TransportConfig::max_idle_timeout()`]
    /// and [`TransportConfig::keep_alive_interval()`].
    #[error("timed out")]
    TimedOut,
    /// The local application closed the connection
    #[error("closed")]
    LocallyClosed,
    /// The connection could not be created because not enough of the CID space is available
    ///
    /// Try using longer connection IDs.
    #[error("CIDs exhausted")]
    CidsExhausted,
}

impl From<Close> for ConnectionError {
    fn from(x: Close) -> Self {
        match x {
            Close::Connection(reason) => Self::ConnectionClosed(reason),
            Close::Application(reason) => Self::ApplicationClosed(reason),
        }
    }
}

// For compatibility with API consumers
impl From<ConnectionError> for io::Error {
    fn from(x: ConnectionError) -> Self {
        use ConnectionError::{
            ApplicationClosed, CidsExhausted, ConnectionClosed, LocallyClosed, Reset, TimedOut,
            TransportError, VersionMismatch,
        };
        let kind = match x {
            TimedOut => io::ErrorKind::TimedOut,
            Reset => io::ErrorKind::ConnectionReset,
            ApplicationClosed(_) | ConnectionClosed(_) => io::ErrorKind::ConnectionAborted,
            TransportError(_) | VersionMismatch | LocallyClosed | CidsExhausted => {
                io::ErrorKind::Other
            }
        };
        Self::new(kind, x)
    }
}

#[derive(Clone)]
pub(crate) enum State {
    Handshake(state::Handshake),
    Established,
    Closed(state::Closed),
    Draining,
    /// Waiting for application to call close so we can dispose of the resources
    Drained,
}

impl State {
    const fn handshake(rem_cid_set: bool) -> Self {
        Self::Handshake(state::Handshake {
            rem_cid_set,
            expected_token: Bytes::new(),
            client_hello: None,
        })
    }

    fn closed<R: Into<Close>>(reason: R) -> Self {
        Self::Closed(state::Closed {
            reason: reason.into(),
        })
    }

    /// The state of a connection in which a packet of the peer caused `error`
    fn after_error(error: ConnectionError) -> Self {
        match error {
            ConnectionError::ApplicationClosed(reason) => Self::closed(reason),
            ConnectionError::ConnectionClosed(reason) => Self::closed(reason),
            ConnectionError::Reset
            | ConnectionError::TransportError(TransportError {
                code: TransportErrorCode::AEAD_LIMIT_REACHED,
                ..
            })
            // Not caused by packets, and in each of these the peer is not told
            | ConnectionError::TimedOut
            | ConnectionError::LocallyClosed
            | ConnectionError::CidsExhausted => Self::Drained,
            ConnectionError::TransportError(err) => {
                debug!("closing connection due to transport error: {}", err);
                Self::closed(err)
            }
            ConnectionError::VersionMismatch => Self::Draining,
        }
    }

    const fn is_handshake(&self) -> bool {
        matches!(*self, Self::Handshake(_))
    }

    const fn is_established(&self) -> bool {
        matches!(*self, Self::Established)
    }

    const fn is_closed(&self) -> bool {
        matches!(*self, Self::Closed(_) | Self::Draining | Self::Drained)
    }

    const fn is_drained(&self) -> bool {
        matches!(*self, Self::Drained)
    }
}

/// How far a connection was closed before it got a packet
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StateBefore {
    Open,
    Closed,
    Drained,
}

impl StateBefore {
    const fn of(state: &State) -> Self {
        match state {
            State::Handshake(_) | State::Established => Self::Open,
            State::Closed(_) | State::Draining => Self::Closed,
            State::Drained => Self::Drained,
        }
    }
}

mod state {
    use super::{Bytes, Close};

    #[derive(Clone)]
    pub(crate) struct Handshake {
        /// Whether the remote CID has been set by the peer yet
        ///
        /// Always set for servers
        pub(super) rem_cid_set: bool,
        /// Stateless retry token received in the first Initial by a server.
        ///
        /// Must be present in every Initial. Always empty for clients.
        pub(super) expected_token: Bytes,
        /// First cryptographic message
        ///
        /// Only set for clients
        pub(super) client_hello: Option<Bytes>,
    }

    #[derive(Clone)]
    pub(crate) struct Closed {
        pub(super) reason: Close,
    }
}

/// Events of interest to the application
#[derive(Debug)]
pub enum Event {
    /// The connection's handshake data is ready
    HandshakeDataReady,
    /// The connection was successfully established
    Connected,
    /// The connection was lost
    ///
    /// Emitted if the peer closes the connection or an error is encountered.
    ConnectionLost {
        /// Reason that the connection was closed
        reason: ConnectionError,
    },
    /// Stream events
    Stream(StreamEvent),
    /// One or more application datagrams have been received
    DatagramReceived,
    /// One or more application datagrams have been sent after blocking
    DatagramsUnblocked,
}

/// The time that the peer says it held back an acknowledgment
const fn ack_delay(delay: u64, exponent: u64) -> Duration {
    Duration::from_micros(delay.saturating_mul(1 << exponent))
}

const fn get_max_ack_delay(params: &TransportParameters) -> Duration {
    Duration::from_micros(params.max_ack_delay.0 * 1000)
}

/// An authenticated 1-RTT packet that arrived before the end of the handshake
struct EarlyPacket {
    remote: SocketAddr,
    ecn: Option<EcnCodepoint>,
    number: Option<u64>,
    packet: Packet,
}

/// How many [`EarlyPacket`]s a connection keeps
const MAX_EARLY_1RTT_PACKETS: usize = 16;

/// How many packets a client keeps until it has their keys
const MAX_UNDECRYPTABLE_PACKETS: usize = 4;

// Prevents overflow and improves behavior in extreme circumstances
const MAX_BACKOFF_EXPONENT: u32 = 16;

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

/// Length of the cryptographic tag of a packet (RFC 9001 section 5.3)
const TAG_LEN: usize = 16;

/// The space that a datagram with a 1-RTT packet needs: flags, connection ID, packet number and
/// tag, a `PATH_CHALLENGE` and a short ACK
const MIN_1RTT_DATAGRAM_SPACE: usize = 1 + MAX_CID_SIZE + 4 + TAG_LEN + 9 + 11;

/// Largest amount of space that could be occupied by a Handshake or 0-RTT packet's header
///
/// Excludes packet-type-specific fields such as packet number or Initial token
// https://www.rfc-editor.org/rfc/rfc9000.html#name-0-rtt: flags + version + dcid len + dcid +
// scid len + scid + length + pn
const MAX_HANDSHAKE_OR_0RTT_HEADER_SIZE: usize =
    1 + 4 + 1 + MAX_CID_SIZE + 1 + MAX_CID_SIZE + VarInt::from_u32(u16::MAX as u32).size() + 4;

/// Perform key updates this many packets before the AEAD confidentiality limit.
///
/// Chosen arbitrarily, intended to be large enough to prevent spurious connection loss.
const KEY_UPDATE_MARGIN: u64 = 10_000;

#[derive(Default)]
struct SentFrames {
    retransmits: ThinRetransmits,
    largest_acked: Option<u64>,
    stream_frames: StreamMetaVec,
    /// Whether the packet contains non-retransmittable frames (like datagrams)
    non_retransmits: bool,
    requires_padding: bool,
    /// Whether the packet goes to another address than that of the current path, which is done
    /// without ECN
    is_off_path: bool,
}

impl SentFrames {
    /// Returns whether the packet contains only ACKs
    fn is_ack_only(&self, streams: &StreamsState) -> bool {
        self.largest_acked.is_some()
            && !self.non_retransmits
            && self.stream_frames.is_empty()
            && self.retransmits.is_empty(streams)
    }
}

/// Compute the negotiated idle timeout based on local and remote `max_idle_timeout` transport parameters.
///
/// According to the definition of `max_idle_timeout`, a value of `0` means the timeout is disabled; see <https://www.rfc-editor.org/rfc/rfc9000#section-18.2-4.4.1.>
///
/// According to the negotiation procedure, either the minimum of the timeouts or one specified is used as the negotiated value; see <https://www.rfc-editor.org/rfc/rfc9000#section-10.1-2.>
///
/// Returns the negotiated idle timeout as a `Duration`, or `None` when both endpoints have opted out of idle timeout.
#[cfg(test)]
fn packet_number_filter(config: &TransportConfig, rng: &mut StdRng) -> PacketNumberFilter {
    if config.deterministic_packet_numbers {
        PacketNumberFilter::disabled()
    } else {
        PacketNumberFilter::new(rng)
    }
}

#[cfg(not(test))]
fn packet_number_filter(_config: &TransportConfig, rng: &mut StdRng) -> PacketNumberFilter {
    PacketNumberFilter::new(rng)
}

fn negotiate_max_idle_timeout(x: Option<VarInt>, y: Option<VarInt>) -> Option<Duration> {
    match (x, y) {
        (Some(VarInt(0)) | None, Some(VarInt(0)) | None) => None,
        (Some(VarInt(0)) | None, Some(y)) => Some(Duration::from_millis(y.0)),
        (Some(x), Some(VarInt(0)) | None) => Some(Duration::from_millis(x.0)),
        (Some(x), Some(y)) => Some(Duration::from_millis(cmp::min(x, y).0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::PacketNumber;

    #[test]
    fn large_initial_token_leaves_room_for_close() {
        let config = crate::tests::util::client_config();
        // With 40 bytes of header overhead, a 16-byte tag, and a 35-byte ACK,
        // a 1084-byte token leaves exactly ConnectionClose::SIZE_BOUND bytes.
        for (token_len, ack_fits) in [
            (1083, true),
            (1084, true),
            (1085, false),
            (1100, false),
            // Exactly enough frame space for CONNECTION_CLOSE alone.
            (1119, false),
        ] {
            config
                .token_store
                .insert("localhost", vec![0; token_len].into());
            let mut endpoint =
                crate::Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
            let now = Instant::now();
            let (_, mut conn) = endpoint
                .connect(
                    now,
                    config.clone(),
                    "[::1]:4433".parse().unwrap(),
                    "localhost",
                )
                .unwrap();
            let keys = conn
                .crypto
                .initial_keys(&conn.initial_dst_cid, Side::Server);
            let space = &mut conn.spaces[SpaceId::Initial];
            for pn in (0..32).step_by(2) {
                space.pending_acks.insert_one(pn, now);
                space.dedup.insert(pn);
                space
                    .pending_acks
                    .packet_received(now, pn, true, &space.dedup);
            }
            conn.close(now, 0u32.into(), Bytes::new());
            let mut buf = Vec::new();
            assert!(conn.poll_transmit(now, 1, &mut buf).is_some());
            assert!(buf.len() <= 1200);
            assert!(!conn.close);

            let (packet, rest) = PartialDecode::new(
                buf.as_slice().into(),
                &FixedLengthConnectionIdParser::new(0),
                crate::DEFAULT_SUPPORTED_VERSIONS,
                false,
            )
            .unwrap();
            assert!(rest.is_none());
            let mut packet = packet.finish(Some(&*keys.header.remote)).unwrap();
            assert_eq!(packet.header_data.len(), 40 + token_len);
            keys.packet
                .remote
                .decrypt(0, &packet.header_data, &mut packet.payload)
                .unwrap();
            let mut frames = frame::Iter::new(packet.payload.freeze())
                .unwrap()
                .map(Result::unwrap)
                .filter(|frame| !matches!(frame, Frame::Padding));
            if ack_fits {
                assert!(
                    matches!(frames.next(), Some(Frame::Ack(_))),
                    "token {token_len}"
                );
            }
            assert!(
                matches!(
                    frames.next(),
                    Some(Frame::Close(Close::Connection(frame::ConnectionClose {
                        error_code: TransportErrorCode::APPLICATION_ERROR,
                        ..
                    })))
                ),
                "token {token_len}"
            );
            assert!(frames.next().is_none());
        }
    }

    /// RFC 9000 section 17.2.2: Initial packets of a server have no token.
    #[test]
    fn client_discards_initial_with_token() {
        let config = crate::tests::util::client_config();
        let mut endpoint =
            crate::Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let remote = "[::1]:4433".parse().unwrap();
        let (_, mut conn) = endpoint
            .connect(Instant::now(), config, remote, "localhost")
            .unwrap();
        for (number, token) in [(0, &b"token"[..]), (1, b"")] {
            let header = Header::Initial(InitialHeader {
                dst_cid: conn.handshake_cid,
                src_cid: ConnectionId::new(&[1; 8]),
                token: Bytes::from_static(token),
                number: PacketNumber::new(number, 0),
                version: conn.version,
            });
            assert_eq!(conn.discards(&header, Some(number)), !token.is_empty());
        }
    }

    fn client(now: Instant) -> Connection {
        let mut endpoint =
            crate::Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let config = crate::tests::util::client_config();
        let remote = "[::1]:4433".parse().unwrap();
        endpoint
            .connect(now, config, remote, "localhost")
            .unwrap()
            .1
    }

    /// Sends a `PING` in an Initial packet
    fn send_ping(conn: &mut Connection, now: Instant) {
        conn.spaces[SpaceId::Initial].ping_pending = true;
        assert!(conn.poll_transmit(now, 1, &mut Vec::new()).is_some());
    }

    /// Acknowledges the last `count` Initial packets
    fn acknowledge(conn: &mut Connection, now: Instant, count: u8, ecn: Option<frame::EcnCounts>) {
        let ack = frame::Ack {
            largest: conn.spaces[SpaceId::Initial].next_packet_number - 1,
            delay: 0,
            additional: vec![count - 1].into(),
            ecn,
        };
        conn.on_ack_received(now, SpaceId::Initial, &ack).unwrap();
    }

    /// RFC 9002 section 5.1: there is no RTT sample without the time the largest acknowledged
    /// packet was sent.
    #[test]
    fn no_rtt_sample_without_largest_acknowledged_packet() {
        let start = Instant::now();
        let mut conn = client(start);
        send_ping(&mut conn, start);
        let count = u8::try_from(conn.spaces[SpaceId::Initial].next_packet_number).unwrap();
        let rtt = Duration::from_millis(10);
        acknowledge(&mut conn, start + rtt, count, None);
        let later = start + Duration::from_secs(10);
        for _ in 0..2 {
            send_ping(&mut conn, later);
        }
        // As happens to packets with nothing but acknowledgments
        let space = &mut conn.spaces[SpaceId::Initial];
        let largest = space.next_packet_number - 1;
        space.take(largest).unwrap();
        acknowledge(&mut conn, later + rtt, 2, None);
        assert_eq!(conn.path.rtt.conservative(), rtt);
    }

    /// RFC 9000 section 13.4.2.1: the peer reports ECN for each packet that was sent with it.
    #[test]
    fn missing_ecn_counts_stop_ecn() {
        for (ect0, is_valid) in [(3, true), (2, false)] {
            let now = Instant::now();
            let mut conn = client(now);
            while conn.spaces[SpaceId::Initial].next_packet_number < 3 {
                send_ping(&mut conn, now);
            }
            let ecn = frame::EcnCounts {
                ect0,
                ..frame::EcnCounts::ZERO
            };
            acknowledge(&mut conn, now, 3, Some(ecn));
            assert_eq!(conn.path.sending_ecn, is_valid, "{ect0}");
        }
    }

    /// RFC 9002 section 6.2.2: discarding keys resets the backoff.
    #[test]
    fn discarded_keys_reset_backoff() {
        let now = Instant::now();
        let mut conn = client(now);
        conn.pto_count = 3;
        conn.discard_space(now, SpaceId::Initial);
        assert_eq!(conn.pto_count, 0);
    }

    /// RFC 9000 section 19.3: the delay is a number of 62 bits, which is then multiplied.
    #[test]
    fn long_ack_delay() {
        assert_eq!(ack_delay(5, 3), Duration::from_micros(40));
        assert_eq!(ack_delay(1 << 61, 3), Duration::from_micros(u64::MAX));
        assert_eq!(
            ack_delay((1 << 62) - 1, 20),
            Duration::from_micros(u64::MAX)
        );
    }

    #[test]
    fn negotiate_max_idle_timeout_commutative() {
        let test_params = [
            (None, None, None),
            (None, Some(VarInt(0)), None),
            (None, Some(VarInt(2)), Some(Duration::from_millis(2))),
            (Some(VarInt(0)), Some(VarInt(0)), None),
            (
                Some(VarInt(2)),
                Some(VarInt(0)),
                Some(Duration::from_millis(2)),
            ),
            (
                Some(VarInt(1)),
                Some(VarInt(4)),
                Some(Duration::from_millis(1)),
            ),
        ];

        for (left, right, result) in test_params {
            assert_eq!(negotiate_max_idle_timeout(left, right), result);
            assert_eq!(negotiate_max_idle_timeout(right, left), result);
        }
    }
}
