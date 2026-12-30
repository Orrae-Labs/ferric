//! Which connection a datagram is for

use std::{collections::HashMap, net::SocketAddr};

use rustc_hash::FxHashMap;

use super::{ConnectionHandle, ConnectionMeta};
use crate::{
    RESET_TOKEN_SIZE, ResetToken, Side,
    packet::PartialDecode,
    shared::{ConnectionId, FourTuple},
};

/// Part of protocol state incoming datagrams can be routed to
#[derive(Copy, Clone, Debug)]
pub(super) enum RouteDatagramTo {
    Incoming(usize),
    Connection(ConnectionHandle),
}

/// Maps packets to existing connections
#[derive(Default, Debug)]
pub(super) struct ConnectionIndex {
    /// Identifies connections based on the initial DCID the peer utilized
    ///
    /// Uses a standard `HashMap` to protect against hash collision attacks.
    ///
    /// Used by the server, not the client.
    pub(super) connection_ids_initial: HashMap<ConnectionId, RouteDatagramTo>,
    /// Identifies connections based on locally created CIDs
    ///
    /// Uses a cheaper hash function since keys are locally created
    pub(super) connection_ids: FxHashMap<ConnectionId, ConnectionHandle>,
    /// Identifies incoming connections with zero-length CIDs
    ///
    /// Uses a standard `HashMap` to protect against hash collision attacks.
    pub(super) incoming_connection_remotes: HashMap<FourTuple, ConnectionHandle>,
    /// Identifies outgoing connections with zero-length CIDs
    ///
    /// We don't yet support explicit source addresses for client connections, and zero-length CIDs
    /// require a unique four-tuple, so at most one client connection with zero-length local CIDs
    /// may be established per remote. We must omit the local address from the key because we don't
    /// necessarily know what address we're sending from, and hence receiving at.
    ///
    /// Uses a standard `HashMap` to protect against hash collision attacks.
    pub(super) outgoing_connection_remotes: HashMap<SocketAddr, ConnectionHandle>,
    /// Reset tokens provided by the peer for the CID each connection is currently sending to
    ///
    /// Incoming stateless resets do not have correct CIDs, so we need this to identify the correct
    /// recipient, if any.
    pub(super) connection_reset_tokens: ResetTokenTable,
}

impl ConnectionIndex {
    /// Associate an incoming connection with its initial destination CID
    pub(super) fn insert_initial_incoming(&mut self, dst_cid: ConnectionId, incoming_key: usize) {
        if dst_cid.is_empty() {
            return;
        }
        self.connection_ids_initial
            .insert(dst_cid, RouteDatagramTo::Incoming(incoming_key));
    }

    /// Remove an association with an initial destination CID
    pub(super) fn remove_initial(&mut self, dst_cid: ConnectionId) {
        if dst_cid.is_empty() {
            return;
        }
        let removed = self.connection_ids_initial.remove(&dst_cid);
        debug_assert!(removed.is_some());
    }

    /// Associate a connection with its initial destination CID
    pub(super) fn insert_initial(&mut self, dst_cid: ConnectionId, connection: ConnectionHandle) {
        if dst_cid.is_empty() {
            return;
        }
        self.connection_ids_initial
            .insert(dst_cid, RouteDatagramTo::Connection(connection));
    }

    /// Associate a connection with its first locally-chosen destination CID if used, or otherwise
    /// its current 4-tuple
    pub(super) fn insert_conn(
        &mut self,
        addresses: FourTuple,
        dst_cid: ConnectionId,
        connection: ConnectionHandle,
        side: Side,
    ) {
        match dst_cid.len() {
            0 => match side {
                Side::Server => {
                    self.incoming_connection_remotes
                        .insert(addresses, connection);
                }
                Side::Client => {
                    self.outgoing_connection_remotes
                        .insert(addresses.remote, connection);
                }
            },
            _ => {
                self.connection_ids.insert(dst_cid, connection);
            }
        }
    }

    /// Discard a connection ID
    pub(super) fn retire(&mut self, dst_cid: ConnectionId) {
        self.connection_ids.remove(&dst_cid);
    }

    /// Remove all references to a connection
    pub(super) fn remove(&mut self, conn: &ConnectionMeta) {
        if conn.side.is_server() {
            self.remove_initial(conn.init_cid);
        }
        for cid in conn.loc_cids.values() {
            self.connection_ids.remove(cid);
        }
        self.incoming_connection_remotes.remove(&conn.addresses);
        self.outgoing_connection_remotes
            .remove(&conn.addresses.remote);
        if let Some((remote, token)) = conn.reset_token {
            self.connection_reset_tokens.remove(remote, token);
        }
    }

    /// Find the existing connection that `datagram` should be routed to, if any
    pub(super) fn get(
        &self,
        addresses: &FourTuple,
        datagram: &PartialDecode,
    ) -> Option<RouteDatagramTo> {
        if !datagram.dst_cid().is_empty()
            && let Some(&handle) = self.connection_ids.get(datagram.dst_cid())
        {
            return Some(RouteDatagramTo::Connection(handle));
        }
        if (datagram.is_initial() || datagram.is_0rtt())
            && let Some(&handle) = self.connection_ids_initial.get(datagram.dst_cid())
        {
            return Some(handle);
        }
        if datagram.dst_cid().is_empty() {
            if let Some(&handle) = self.incoming_connection_remotes.get(addresses) {
                return Some(RouteDatagramTo::Connection(handle));
            }
            if let Some(&handle) = self.outgoing_connection_remotes.get(&addresses.remote) {
                return Some(RouteDatagramTo::Connection(handle));
            }
        }
        let token = datagram.data().last_chunk::<RESET_TOKEN_SIZE>()?;
        self.connection_reset_tokens
            .get(addresses.remote, *token)
            .copied()
            .map(RouteDatagramTo::Connection)
    }
}

/// Reset Tokens which are associated with peer socket addresses
///
/// The standard `HashMap` is used since both `SocketAddr` and `ResetToken` are
/// peer generated and might be usable for hash collision attacks.
#[derive(Default, Debug)]
pub(super) struct ResetTokenTable(
    pub(super) HashMap<SocketAddr, HashMap<ResetToken, ConnectionHandle>>,
);

impl ResetTokenTable {
    pub(super) fn insert(
        &mut self,
        remote: SocketAddr,
        token: ResetToken,
        handle: ConnectionHandle,
    ) -> bool {
        self.0
            .entry(remote)
            .or_default()
            .insert(token, handle)
            .is_some()
    }

    pub(super) fn remove(&mut self, remote: SocketAddr, token: ResetToken) {
        use std::collections::hash_map::Entry;
        match self.0.entry(remote) {
            Entry::Vacant(_) => {}
            Entry::Occupied(mut e) => {
                e.get_mut().remove(&token);
                if e.get().is_empty() {
                    e.remove_entry();
                }
            }
        }
    }

    pub(super) fn get(
        &self,
        remote: SocketAddr,
        token: [u8; RESET_TOKEN_SIZE],
    ) -> Option<&ConnectionHandle> {
        self.0.get(&remote)?.get(&ResetToken::from(token))
    }
}
