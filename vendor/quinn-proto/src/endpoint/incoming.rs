//! A connection that a client asks for, before the application decided about it

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
};

use bytes::BytesMut;
use tracing::warn;

use crate::{
    Instant,
    crypto::Keys,
    packet::InitialPacket,
    shared::{ConnectionId, EcnCodepoint, FourTuple},
    token::IncomingToken,
};

/// An incoming connection for which the server has not yet begun its part of the handshake.
pub struct Incoming {
    pub(super) received_at: Instant,
    pub(super) addresses: FourTuple,
    pub(super) ecn: Option<EcnCodepoint>,
    pub(super) datagram_len: usize,
    pub(super) packet: InitialPacket,
    pub(super) rest: Option<BytesMut>,
    pub(super) crypto: Keys,
    pub(super) token: IncomingToken,
    /// Key in `Endpoint::incoming_buffers`
    pub(super) buffer_idx: usize,
    pub(super) improper_drop_warner: IncomingImproperDropWarner,
}

impl Incoming {
    /// The local IP address which was used when the peer established the connection
    ///
    /// This has the same behavior as [`Connection::local_ip`](crate::Connection::local_ip).
    pub const fn local_ip(&self) -> Option<IpAddr> {
        self.addresses.local_ip
    }

    /// The peer's UDP address
    pub const fn remote_address(&self) -> SocketAddr {
        self.addresses.remote
    }

    /// Whether the socket address that is initiating this connection has been validated
    ///
    /// This means that the sender of the initial packet has proved that they can receive traffic
    /// sent to `self.remote_address()`.
    ///
    /// If `self.remote_address_validated()` is false, `self.may_retry()` is guaranteed to be true.
    /// The inverse is not guaranteed.
    pub const fn remote_address_validated(&self) -> bool {
        self.token.validated
    }

    /// Whether it is legal to respond with a retry packet
    ///
    /// If `self.remote_address_validated()` is false, `self.may_retry()` is guaranteed to be true.
    /// The inverse is not guaranteed.
    pub const fn may_retry(&self) -> bool {
        self.token.retry_src_cid.is_none()
    }

    /// The original destination connection ID sent by the client
    pub const fn orig_dst_cid(&self) -> &ConnectionId {
        &self.token.orig_dst_cid
    }
}

impl fmt::Debug for Incoming {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Incoming")
            .field("addresses", &self.addresses)
            .field("ecn", &self.ecn)
            // packet doesn't implement debug
            // rest is too big and not meaningful enough
            .field("token", &self.token)
            .field("buffer_idx", &self.buffer_idx)
            // improper drop warner contains no information
            .finish_non_exhaustive()
    }
}

pub(super) struct IncomingImproperDropWarner {
    pub(super) armed: bool,
}

impl IncomingImproperDropWarner {
    pub(super) const fn dismiss(&mut self) {
        self.armed = false;
    }
}

impl Drop for IncomingImproperDropWarner {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        warn!(
            "quinn_proto::Incoming dropped without passing to Endpoint::accept/refuse/retry/ignore \
               (may cause memory leak and eventual inability to accept new connections)"
        );
    }
}
