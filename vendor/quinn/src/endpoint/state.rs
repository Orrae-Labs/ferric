use std::{
    io,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use proto::{ConnectionHandle, EndpointEvent};
use tokio::sync::mpsc;

use super::{EndpointStats, handle::Shared, receiver::RecvState};
use crate::{
    ConnectionEvent,
    runtime::{AsyncUdpSocket, Runtime},
    udp_transmit,
};

/// How many events of connections an endpoint handles before other tasks have their turn
///
/// This helps ensure we don't starve anything when the CPU is slower than the link.
/// Value is selected by picking a low number which didn't degrade throughput in benchmarks.
const IO_LOOP_BOUND: usize = 160;

#[derive(Debug)]
pub(crate) struct State {
    pub(super) socket: Arc<dyn AsyncUdpSocket>,
    /// The socket before the last [`rebind`](crate::Endpoint::rebind), which receives until the
    /// first packet of a connection arrives on the new one
    pub(super) prev_socket: Option<Arc<dyn AsyncUdpSocket>>,
    pub(super) inner: proto::Endpoint,
    pub(super) receiver: RecvState,
    pub(super) driver: Option<Waker>,
    pub(super) is_ipv6: bool,
    pub(super) events: mpsc::UnboundedReceiver<(ConnectionHandle, EndpointEvent)>,
    pub(super) runtime: Arc<dyn Runtime>,
    pub(super) stats: EndpointStats,
}

impl State {
    pub(super) fn refuse(&mut self, incoming: proto::Incoming) {
        self.stats.refused_handshakes += 1;
        let mut response_buffer = Vec::new();
        let transmit = self.inner.refuse(incoming, &mut response_buffer);
        respond(&transmit, &response_buffer, &*self.socket);
    }

    #[cfg(all(test, feature = "runtime-tokio"))]
    pub(crate) fn waiting_attempts(&self) -> usize {
        self.receiver.connections.incoming.len()
    }

    pub(super) fn drive_recv(&mut self, cx: &mut Context) -> Result<bool, io::Error> {
        let get_time = || self.runtime.now();
        self.receiver.recv_limiter.start_cycle(get_time);
        if let Some(socket) = &self.prev_socket {
            // The old socket may only end itself, so its progress does not matter.
            let progress =
                self.receiver
                    .poll_socket(cx, &mut self.inner, &**socket, &*self.runtime);
            if progress.is_err() {
                self.prev_socket = None;
            }
        }
        let progress =
            self.receiver
                .poll_socket(cx, &mut self.inner, &*self.socket, &*self.runtime);
        self.receiver.recv_limiter.finish_cycle(get_time);
        let progress = progress?;
        if progress.received_connection_packet {
            // One peer knows the new address. What others still send to the old one is lost, until
            // they learn the new one from the PING that each connection sends after a rebind.
            self.prev_socket = None;
        }
        Ok(progress.keep_going)
    }

    pub(super) fn handle_events(&mut self, cx: &mut Context, shared: &Shared) -> bool {
        for _ in 0..IO_LOOP_BOUND {
            let (handle, event) = match self.events.poll_recv(cx) {
                Poll::Ready(Some(event)) => event,
                // It does not end, as `receiver.connections` owns a sender
                Poll::Ready(None) | Poll::Pending => return false,
            };

            if event.is_drained() {
                self.receiver.connections.remove(handle);
                if self.receiver.connections.is_empty() {
                    shared.idle.notify_waiters();
                }
            }
            let Some(event) = self.inner.handle_event(handle, event) else {
                continue;
            };
            self.receiver
                .connections
                .notify(handle, ConnectionEvent::Proto(event));
        }

        true
    }
}

impl Drop for State {
    fn drop(&mut self) {
        for incoming in self.receiver.connections.incoming.drain(..) {
            self.inner.ignore(incoming);
        }
    }
}

pub(super) fn respond(
    transmit: &proto::Transmit,
    response_buffer: &[u8],
    socket: &dyn AsyncUdpSocket,
) {
    // Send if there's kernel buffer space; otherwise, drop it
    //
    // As an endpoint-generated packet, we know this is an
    // immediate, stateless response to an unconnected peer,
    // one of:
    //
    // - A version negotiation response due to an unknown version
    // - A `CLOSE` due to a malformed or unwanted connection attempt
    // - A stateless reset due to an unrecognized connection
    // - A `Retry` packet due to a connection attempt when
    //   `use_retry` is set
    //
    // In each case, a well-behaved peer can be trusted to retry a
    // few times, which is guaranteed to produce the same response
    // from us. Repeated failures might at worst cause a peer's new
    // connection attempt to time out, which is acceptable if we're
    // under such heavy load that there's never room for this code
    // to transmit. This is morally equivalent to the packet getting
    // lost due to congestion further along the link, which
    // similarly relies on peer retries for recovery.
    drop(socket.try_send(&udp_transmit(transmit, response_buffer)));
}
