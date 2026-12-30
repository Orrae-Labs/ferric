use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use parking_lot::Mutex;
use proto::{ConnectionHandle, Dir, EndpointEvent, StreamId};
use tokio::sync::{Notify, mpsc, oneshot};

use super::{connecting::HandshakeOutcome, state::State};
use crate::{
    ConnectionEvent,
    runtime::{AsyncUdpSocket, Runtime},
};

/// The channels between a connection, its endpoint and its [`Connecting`]
pub(super) struct Channels {
    pub(super) conn_events: mpsc::UnboundedReceiver<ConnectionEvent>,
    pub(super) endpoint_events: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
    pub(super) on_handshake_data: oneshot::Sender<()>,
    pub(super) on_outcome: oneshot::Sender<HandshakeOutcome>,
}

#[derive(Debug)]
pub(crate) struct ConnectionRef(Arc<ConnectionInner>);

impl ConnectionRef {
    pub(super) fn new(
        handle: ConnectionHandle,
        conn: proto::Connection,
        channels: Channels,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        Self(Arc::new(ConnectionInner {
            state: Mutex::new(State::new(handle, conn, channels, socket, runtime)),
            shared: Shared::default(),
        }))
    }

    pub(super) fn stable_id(&self) -> usize {
        &raw const *self.0 as usize
    }
}

impl Clone for ConnectionRef {
    fn clone(&self) -> Self {
        self.shared.ref_count.fetch_add(1, Ordering::Relaxed);
        Self(self.0.clone())
    }
}

impl Drop for ConnectionRef {
    fn drop(&mut self) {
        if self.shared.ref_count.fetch_sub(1, Ordering::Relaxed) > 1 {
            return;
        }

        let conn = &mut *self.state.lock();

        if !conn.inner.is_closed() && conn.error.is_none() {
            // If the driver is alive, it's just it and us, so we'd better shut it down. If it's
            // not, we can't do any harm. If there were any streams being opened, then either
            // the connection will be closed for an unrelated reason or a fresh reference will
            // be constructed for the newly opened stream.
            conn.implicit_close(&self.shared);
        }
    }
}

impl std::ops::Deref for ConnectionRef {
    type Target = ConnectionInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// A stream of a connection, for its use in one direction
#[derive(Debug, Clone)]
pub(crate) struct StreamHandle {
    pub(crate) conn: ConnectionRef,
    pub(crate) id: StreamId,
    /// Whether it was opened before the end of the handshake
    pub(crate) is_0rtt: bool,
}

impl StreamHandle {
    /// Whether the server refused the 0-RTT data that the stream was a part of
    ///
    /// The client starts its streams again then, so `id` can belong to another one by now.
    pub(crate) fn is_refused(&self, conn: &State) -> bool {
        self.is_0rtt
            && conn.inner.side().is_client()
            && !conn.inner.is_handshaking()
            && !conn.inner.accepted_0rtt()
    }
}

#[derive(Debug)]
pub(crate) struct ConnectionInner {
    pub(crate) state: Mutex<State>,
    pub(crate) shared: Shared,
}

/// One [`Notify`] for each direction of streams
#[derive(Debug, Default)]
pub(super) struct NotifyPerDir {
    bi: Notify,
    uni: Notify,
}

impl NotifyPerDir {
    pub(super) const fn of(&self, dir: Dir) -> &Notify {
        match dir {
            Dir::Bi => &self.bi,
            Dir::Uni => &self.uni,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Shared {
    /// Notified when new streams may be locally initiated due to an increase in stream ID flow
    /// control budget
    pub(super) stream_budget_available: NotifyPerDir,
    /// Notified when the peer has initiated a new stream
    pub(super) stream_incoming: NotifyPerDir,
    pub(super) datagram_received: Notify,
    pub(super) datagrams_unblocked: Notify,
    pub(super) closed: Notify,
    /// Number of live handles that can be used to initiate or handle I/O; excludes the driver
    pub(super) ref_count: AtomicUsize,
}
