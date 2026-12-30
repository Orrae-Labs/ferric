use std::{
    collections::hash_map,
    fmt,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use bytes::BytesMut;
use rand::{
    Rng, RngExt, SeedableRng,
    rngs::{StdRng, SysRng},
};
use rustc_hash::FxHashMap;
use slab::Slab;
use tracing::{debug, error, trace, warn};

use crate::{
    Instant, MAX_CID_SIZE, MIN_INITIAL_SIZE, RESET_MIN_UNPREDICTABLE_LEN, RESET_TOKEN_SIZE,
    ResetToken, Side, Transmit,
    cast::from_usize,
    cid_generator::ConnectionIdGenerator,
    coding::BufMutExt,
    config::{ClientConfig, EndpointConfig, ServerConfig},
    connection::{Connection, NewConnection, SideArgs},
    packet::{FIXED_BIT, FixedLengthConnectionIdParser, Header, PacketDecodeError, PartialDecode},
    shared::{
        ConnectionEvent, ConnectionEventInner, ConnectionId, DatagramConnectionEvent, EcnCodepoint,
        EndpointEvent, EndpointEventInner, FourTuple, IssuedCid,
    },
    transport_parameters::TransportParameters,
};

mod accept;
mod error;
mod incoming;
mod index;

use accept::IncomingBuffer;
use index::{ConnectionIndex, RouteDatagramTo};

pub use error::{AcceptError, ConnectError, RetryError};
pub use incoming::Incoming;

/// The main entry point to the library
///
/// This object performs no I/O whatsoever. Instead, it consumes incoming packets and
/// connection-generated events via `handle` and `handle_event`.
pub struct Endpoint {
    rng: StdRng,
    index: ConnectionIndex,
    connections: Slab<ConnectionMeta>,
    local_cid_generator: Box<dyn ConnectionIdGenerator>,
    config: Arc<EndpointConfig>,
    server_config: Option<Arc<ServerConfig>>,
    /// Whether the underlying UDP socket promises not to fragment packets
    allow_mtud: bool,
    /// Time at which a stateless reset was most recently sent
    last_stateless_reset: Option<Instant>,
    /// Buffered Initial and 0-RTT messages for pending incoming connections
    incoming_buffers: Slab<IncomingBuffer>,
    all_incoming_buffers_total_bytes: u64,
}

impl Endpoint {
    /// Create a new endpoint
    ///
    /// `allow_mtud` enables path MTU detection when requested by `Connection` configuration for
    /// better performance. This requires that outgoing packets are never fragmented, which can be
    /// achieved via e.g. the `IPV6_DONTFRAG` socket option.
    ///
    /// # Panics
    ///
    /// If the operating system gives no random numbers and there is no seed.
    #[expect(
        clippy::expect_used,
        reason = "connection IDs and tokens must not be predictable, so nothing works without random numbers"
    )]
    pub fn new(
        config: Arc<EndpointConfig>,
        server_config: Option<Arc<ServerConfig>>,
        allow_mtud: bool,
    ) -> Self {
        let rng = config.rng_seed.map_or_else(
            || {
                StdRng::try_from_rng(&mut SysRng)
                    .expect("failed to seed random number generator from system")
            },
            StdRng::from_seed,
        );
        Self {
            rng,
            index: ConnectionIndex::default(),
            connections: Slab::new(),
            local_cid_generator: (config.connection_id_generator_factory.as_ref())(),
            config,
            server_config,
            allow_mtud,
            last_stateless_reset: None,
            incoming_buffers: Slab::new(),
            all_incoming_buffers_total_bytes: 0,
        }
    }

    /// Replace the server configuration, affecting new incoming connections only
    ///
    /// Pending incoming connections retain the configuration active when they first arrived.
    pub fn set_server_config(&mut self, server_config: Option<Arc<ServerConfig>>) {
        self.server_config = server_config;
    }

    /// Process `EndpointEvent`s emitted from related `Connection`s
    ///
    /// In turn, processing this event may return a `ConnectionEvent` for the same `Connection`.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "an event is for one call, and taking it makes that clear"
    )]
    pub fn handle_event(
        &mut self,
        handle: ConnectionHandle,
        event: EndpointEvent,
    ) -> Option<ConnectionEvent> {
        use EndpointEventInner::{Drained, NeedIdentifiers, ResetToken, RetireConnectionId};
        match event.0 {
            NeedIdentifiers { now, count } => {
                return self.send_new_identifiers(now, handle, count);
            }
            ResetToken(remote, token) => {
                let meta = self.connections.get_mut(handle.0)?;
                if let Some(old) = meta.reset_token.replace((remote, token)) {
                    self.index.connection_reset_tokens.remove(old.0, old.1);
                }
                if self
                    .index
                    .connection_reset_tokens
                    .insert(remote, token, handle)
                {
                    warn!("duplicate reset token");
                }
            }
            RetireConnectionId {
                now,
                sequence,
                allow_more_cids,
            } => {
                if let Some(cid) = self
                    .connections
                    .get_mut(handle.0)?
                    .loc_cids
                    .remove(&sequence)
                {
                    trace!("peer retired CID {}: {}", sequence, cid);
                    self.index.retire(cid);
                    if allow_more_cids {
                        return self.send_new_identifiers(now, handle, 1);
                    }
                }
            }
            Drained => {
                if let Some(conn) = self.connections.try_remove(handle.0) {
                    self.index.remove(&conn);
                } else {
                    // This indicates a bug in downstream code, which could cause spurious
                    // connection loss instead of this error if the CID was (re)allocated prior to
                    // the illegal call.
                    error!(id = handle.0, "unknown connection drained");
                }
            }
        }
        None
    }

    /// Process an incoming UDP datagram
    pub fn handle(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        local_ip: Option<IpAddr>,
        ecn: Option<EcnCodepoint>,
        data: BytesMut,
        buf: &mut Vec<u8>,
    ) -> Option<DatagramEvent> {
        // Partially decode packet or short-circuit if unable
        let datagram_len = data.len();
        let event = match PartialDecode::new(
            data,
            &FixedLengthConnectionIdParser::new(self.local_cid_generator.cid_len()),
            &self.config.supported_versions,
            self.config.grease_quic_bit,
        ) {
            Ok((first_decode, remaining)) => DatagramConnectionEvent {
                now,
                remote,
                ecn,
                first_decode,
                remaining,
            },
            Err(PacketDecodeError::UnsupportedVersion {
                src_cid,
                dst_cid,
                version,
            }) => {
                let answered = self.negotiate_version(datagram_len, src_cid, dst_cid, version, buf);
                return answered.then(|| {
                    DatagramEvent::Response(Transmit {
                        destination: remote,
                        ecn: None,
                        size: buf.len(),
                        segment_size: None,
                        src_ip: local_ip,
                    })
                });
            }
            Err(e) => {
                trace!("malformed header: {}", e);
                return None;
            }
        };

        let addresses = FourTuple { remote, local_ip };
        let dst_cid = event.first_decode.dst_cid();

        if let Some(route_to) = self.index.get(&addresses, &event.first_decode) {
            // Handle packet on existing connection
            match route_to {
                RouteDatagramTo::Incoming(incoming_idx) => {
                    let incoming_buffer = self.incoming_buffers.get_mut(incoming_idx)?;
                    let config = &incoming_buffer.server_config;

                    if incoming_buffer
                        .total_bytes
                        .checked_add(datagram_len as u64)
                        .is_some_and(|bytes| bytes <= config.incoming_buffer_size)
                        && self
                            .all_incoming_buffers_total_bytes
                            .checked_add(datagram_len as u64)
                            .is_some_and(|bytes| bytes <= config.incoming_buffer_size_total)
                    {
                        incoming_buffer.datagrams.push(event);
                        incoming_buffer.total_bytes += datagram_len as u64;
                        self.all_incoming_buffers_total_bytes += datagram_len as u64;
                    }

                    None
                }
                RouteDatagramTo::Connection(handle) => Some(DatagramEvent::ConnectionEvent(
                    handle,
                    ConnectionEvent(ConnectionEventInner::Datagram(event)),
                )),
            }
        } else if event.first_decode.initial_header().is_some() {
            // Potentially create a new connection

            self.handle_first_packet(datagram_len, event, addresses, buf)
        } else if event.first_decode.has_long_header() {
            debug!(
                "ignoring non-initial packet for unknown connection {}",
                dst_cid
            );
            None
        } else if !event.first_decode.is_initial()
            && self.local_cid_generator.validate(dst_cid).is_err()
        {
            debug!("dropping packet with invalid CID");
            None
        } else if dst_cid.is_empty() {
            trace!("dropping unrecognized short packet without ID");
            None
        } else {
            // If we got this far, we're receiving a seemingly valid packet for an unknown
            // connection. Send a stateless reset if possible.
            self.stateless_reset(now, datagram_len, addresses, *dst_cid, buf)
                .map(DatagramEvent::Response)
        }
    }

    /// Writes a Version Negotiation packet if the datagram deserves one, and returns whether it did
    fn negotiate_version(
        &mut self,
        datagram_len: usize,
        client_cid: ConnectionId,
        server_cid: ConnectionId,
        version: u32,
        buf: &mut Vec<u8>,
    ) -> bool {
        if self.server_config.is_none() {
            debug!("dropping packet with unsupported version");
            return false;
        }
        // RFC 9000 §5.2.2: "Servers MUST drop smaller packets that specify unsupported
        // versions." Responding to short packets would let a spoofed source elicit a
        // Version Negotiation packet larger than the datagram that triggered it.
        if datagram_len < usize::from(MIN_INITIAL_SIZE) {
            debug!("dropping short packet with unsupported version");
            return false;
        }
        trace!("sending version negotiation");
        // Negotiate versions
        Header::VersionNegotiate {
            random: self.rng.random::<u8>() | FIXED_BIT,
            src_cid: server_cid,
            dst_cid: client_cid,
        }
        .encode(buf);
        // Grease with a reserved version
        buf.write::<u32>(match version {
            RESERVED_VERSION => OTHER_RESERVED_VERSION,
            _ => RESERVED_VERSION,
        });
        for &version in &self.config.supported_versions {
            buf.write(version);
        }
        true
    }

    fn stateless_reset(
        &mut self,
        now: Instant,
        inciting_dgram_len: usize,
        addresses: FourTuple,
        dst_cid: ConnectionId,
        buf: &mut Vec<u8>,
    ) -> Option<Transmit> {
        /// Resets with at least this much padding can't possibly be distinguished from real packets
        const IDEAL_MIN_PADDING_LEN: usize = RESET_MIN_UNPREDICTABLE_LEN + MAX_CID_SIZE;

        if self
            .last_stateless_reset
            .is_some_and(|last| last + self.config.min_reset_interval > now)
        {
            debug!("ignoring unexpected packet within minimum stateless reset interval");
            return None;
        }

        // Prevent amplification attacks and reset loops by ensuring we pad to at most 1 byte
        // smaller than the inciting packet.
        let max_padding_len = match inciting_dgram_len.checked_sub(RESET_TOKEN_SIZE) {
            Some(headroom) if headroom > RESET_MIN_UNPREDICTABLE_LEN => headroom - 1,
            _ => {
                debug!(
                    "ignoring unexpected {} byte packet: not larger than minimum stateless reset size",
                    inciting_dgram_len
                );
                return None;
            }
        };

        debug!(
            "sending stateless reset for {} to {}",
            dst_cid, addresses.remote
        );
        self.last_stateless_reset = Some(now);
        let padding_len = if max_padding_len <= IDEAL_MIN_PADDING_LEN {
            max_padding_len
        } else {
            self.rng
                .random_range(IDEAL_MIN_PADDING_LEN..max_padding_len)
        };
        buf.reserve(padding_len + RESET_TOKEN_SIZE);
        buf.resize(padding_len, 0);
        self.rng.fill_bytes(buf);
        if let Some(first) = buf.first_mut() {
            *first = FIXED_BIT | (*first >> 2);
        }
        buf.extend_from_slice(&ResetToken::new(&*self.config.reset_key, dst_cid));

        debug_assert!(buf.len() < inciting_dgram_len);

        Some(Transmit {
            destination: addresses.remote,
            ecn: None,
            size: buf.len(),
            segment_size: None,
            src_ip: addresses.local_ip,
        })
    }

    /// Initiate a connection
    ///
    /// # Errors
    ///
    /// If `remote` or `server_name` is not valid, the version is not supported, or no connection
    /// IDs are left.
    pub fn connect(
        &mut self,
        now: Instant,
        config: ClientConfig,
        remote: SocketAddr,
        server_name: &str,
    ) -> Result<(ConnectionHandle, Connection), ConnectError> {
        if self.cids_exhausted() {
            return Err(ConnectError::CidsExhausted);
        }
        if remote.port() == 0 || remote.ip().is_unspecified() {
            return Err(ConnectError::InvalidRemoteAddress(remote));
        }
        if !self.config.supported_versions.contains(&config.version) {
            return Err(ConnectError::UnsupportedVersion);
        }

        let remote_id = (config.initial_dst_cid_provider)();
        trace!(initial_dcid = %remote_id);

        let handle = ConnectionHandle(self.connections.vacant_key());
        let loc_cid = self.new_cid(handle);
        let params = TransportParameters::new(
            &config.transport,
            &self.config,
            self.local_cid_generator.as_ref(),
            loc_cid,
            None,
            &mut self.rng,
        );
        let tls = config
            .crypto
            .start_session(config.version, server_name, &params)
            .inspect_err(|_| {
                // Remove just issued connection id
                self.index.connection_ids.remove(&loc_cid);
            })?;

        let conn = self.add_connection(
            handle,
            NewConnection {
                version: config.version,
                init_cid: remote_id,
                loc_cid,
                rem_cid: remote_id,
                addresses: FourTuple {
                    remote,
                    local_ip: None,
                },
                now,
                crypto: tls,
                config: config.transport,
                side_args: SideArgs::Client {
                    token_store: config.token_store,
                    server_name: server_name.into(),
                },
            },
        );
        Ok((handle, conn))
    }

    fn send_new_identifiers(
        &mut self,
        now: Instant,
        handle: ConnectionHandle,
        num: u64,
    ) -> Option<ConnectionEvent> {
        if !self.connections.contains(handle.0) {
            error!(id = handle.0, "unknown connection asked for connection IDs");
            return None;
        }
        let mut ids = vec![];
        for _ in 0..num {
            let id = self.new_cid(handle);
            let meta = self.connections.get_mut(handle.0)?;
            let sequence = meta.cids_issued;
            meta.cids_issued += 1;
            meta.loc_cids.insert(sequence, id);
            ids.push(IssuedCid {
                sequence,
                id,
                reset_token: ResetToken::new(&*self.config.reset_key, id),
            });
        }
        Some(ConnectionEvent(ConnectionEventInner::NewIdentifiers(
            ids, now,
        )))
    }

    /// Generate a connection ID for `handle`
    fn new_cid(&mut self, handle: ConnectionHandle) -> ConnectionId {
        loop {
            let cid = self.local_cid_generator.generate_cid();
            if cid.is_empty() {
                // Zero-length CID; nothing to track
                debug_assert_eq!(self.local_cid_generator.cid_len(), 0);
                return cid;
            }
            if let hash_map::Entry::Vacant(e) = self.index.connection_ids.entry(cid) {
                e.insert(handle);
                break cid;
            }
        }
    }

    fn add_connection(&mut self, handle: ConnectionHandle, new: NewConnection) -> Connection {
        let mut rng_seed = [0; 32];
        self.rng.fill_bytes(&mut rng_seed);
        let (init_cid, loc_cid, addresses) = (new.init_cid, new.loc_cid, new.addresses);
        let side = new.side_args.side();
        let pref_addr_cid = new.side_args.pref_addr_cid();
        let conn = Connection::new(
            self.config.clone(),
            new,
            self.local_cid_generator.as_ref(),
            self.allow_mtud,
            rng_seed,
        );

        let mut cids_issued = 0;
        let mut loc_cids = FxHashMap::default();

        loc_cids.insert(cids_issued, loc_cid);
        cids_issued += 1;

        if let Some(cid) = pref_addr_cid {
            debug_assert_eq!(cids_issued, 1, "preferred address cid seq must be 1");
            loc_cids.insert(cids_issued, cid);
            cids_issued += 1;
        }

        let id = self.connections.insert(ConnectionMeta {
            init_cid,
            cids_issued,
            loc_cids,
            addresses,
            side,
            reset_token: None,
        });
        debug_assert_eq!(id, handle.0, "connection handle allocation out of sync");

        self.index.insert_conn(addresses, loc_cid, handle, side);

        conn
    }

    /// Access the configuration used by this endpoint
    #[must_use]
    pub fn config(&self) -> &EndpointConfig {
        &self.config
    }

    /// Number of connections that are currently open
    #[must_use]
    pub fn open_connections(&self) -> usize {
        self.connections.len()
    }

    #[cfg(test)]
    pub(crate) fn known_connections(&self) -> usize {
        let x = self.connections.len();
        debug_assert_eq!(x, self.index.connection_ids_initial.len());
        // Not all connections have known reset tokens
        debug_assert!(x >= self.index.connection_reset_tokens.0.len());
        // Not all connections have unique remotes, and 0-length CIDs might not be in use.
        debug_assert!(x >= self.index.incoming_connection_remotes.len());
        debug_assert!(x >= self.index.outgoing_connection_remotes.len());
        x
    }

    #[cfg(test)]
    pub(crate) fn known_cids(&self) -> usize {
        self.index.connection_ids.len()
    }

    /// Whether we've used up 3/4 of the available CID space
    ///
    /// We leave some space unused so that `new_cid` can be relied upon to finish quickly. We don't
    /// bother to check when CID longer than 4 bytes are used because 2^40 connections is a lot.
    fn cids_exhausted(&self) -> bool {
        let cid_len = self.local_cid_generator.cid_len();
        if cid_len == 0 || cid_len > 4 {
            return false;
        }
        let available = 1u64 << (cid_len * 8);
        available - from_usize(self.index.connection_ids.len()) < available / 4
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.debug_struct("Endpoint")
            .field("rng", &self.rng)
            .field("index", &self.index)
            .field("connections", &self.connections)
            .field("config", &self.config)
            .field("server_config", &self.server_config)
            // incoming_buffers too large
            .field("incoming_buffers.len", &self.incoming_buffers.len())
            .field(
                "all_incoming_buffers_total_bytes",
                &self.all_incoming_buffers_total_bytes,
            )
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct ConnectionMeta {
    init_cid: ConnectionId,
    /// Number of local connection IDs that have been issued in `NEW_CONNECTION_ID` frames.
    cids_issued: u64,
    loc_cids: FxHashMap<u64, ConnectionId>,
    /// Remote/local addresses the connection began with
    ///
    /// Only needed to support connections with zero-length CIDs, which cannot migrate, so we don't
    /// bother keeping it up to date.
    addresses: FourTuple,
    side: Side,
    /// Reset token provided by the peer for the CID we're currently sending to, and the address
    /// being sent to
    reset_token: Option<(SocketAddr, ResetToken)>,
}

/// Internal identifier for a `Connection` currently associated with an endpoint
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct ConnectionHandle(pub usize);

/// Versions of the form 0x?a?a?a?a, which make sure that clients ignore those they do not know
/// (RFC 9000 section 15)
const RESERVED_VERSION: u32 = 0x0a1a_2a3a;
const OTHER_RESERVED_VERSION: u32 = 0x0a1a_2a4a;

impl From<ConnectionHandle> for usize {
    fn from(handle: ConnectionHandle) -> Self {
        handle.0
    }
}

/// Event resulting from processing a single datagram
pub enum DatagramEvent {
    /// The datagram is redirected to its `Connection`
    ConnectionEvent(ConnectionHandle, ConnectionEvent),
    /// The datagram may result in starting a new `Connection`
    NewConnection(Incoming),
    /// Response generated directly by the endpoint
    Response(Transmit),
}
