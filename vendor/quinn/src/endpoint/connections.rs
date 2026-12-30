use std::{collections::VecDeque, sync::Arc, time::Instant};

use bytes::{Bytes, BytesMut};
use proto::{ConnectionHandle, DatagramEvent, EndpointEvent};
use rustc_hash::FxHashMap;
use tokio::sync::mpsc;
use udp::RecvMeta;

use super::state::respond;
use crate::{
    ConnectionEvent, VarInt,
    connection::Connecting,
    runtime::{AsyncUdpSocket, Runtime},
};

#[derive(Debug)]
pub(super) struct ConnectionSet {
    /// The channels to the connections; `None` once nothing drives the endpoint any more
    pub(super) senders: Option<FxHashMap<ConnectionHandle, mpsc::UnboundedSender<ConnectionEvent>>>,
    /// Stored to give out clones to new `ConnectionInners`
    sender: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
    /// Set if the endpoint has been manually closed
    pub(super) close: Option<(VarInt, Bytes)>,
    /// The attempts to connect that the application has not taken yet
    pub(super) incoming: VecDeque<proto::Incoming>,
}

impl ConnectionSet {
    pub(super) fn new(sender: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>) -> Self {
        Self {
            senders: Some(FxHashMap::default()),
            sender,
            close: None,
            incoming: VecDeque::new(),
        }
    }

    /// Passes the datagrams in `received`, for which `meta` stands, to those that they are for
    ///
    /// Tells whether one was for a connection that exists.
    pub(super) fn route(
        &mut self,
        received: &[u8],
        meta: &RecvMeta,
        now: Instant,
        endpoint: &mut proto::Endpoint,
        socket: &dyn AsyncUdpSocket,
    ) -> bool {
        let mut is_for_connection = false;
        let mut datagrams = BytesMut::from(received);
        let stride = if meta.stride == 0 {
            meta.len
        } else {
            meta.stride
        };
        while !datagrams.is_empty() {
            let datagram = datagrams.split_to(stride.min(datagrams.len()));
            let mut response_buffer = Vec::new();
            match endpoint.handle(
                now,
                meta.addr,
                meta.dst_ip,
                meta.ecn.map(proto_ecn),
                datagram,
                &mut response_buffer,
            ) {
                Some(DatagramEvent::NewConnection(incoming)) => {
                    if self.close.is_none() {
                        self.incoming.push_back(incoming);
                    } else {
                        let transmit = endpoint.refuse(incoming, &mut response_buffer);
                        respond(&transmit, &response_buffer, socket);
                    }
                }
                Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                    is_for_connection = true;
                    self.notify(handle, ConnectionEvent::Proto(event));
                }
                Some(DatagramEvent::Response(transmit)) => {
                    respond(&transmit, &response_buffer, socket);
                }
                None => {}
            }
        }
        is_for_connection
    }

    /// Whether the endpoint takes new connections
    pub(super) const fn can_start(&self) -> bool {
        self.senders.is_some() && self.close.is_none()
    }

    pub(super) fn senders(&self) -> impl Iterator<Item = &mpsc::UnboundedSender<ConnectionEvent>> {
        self.senders.iter().flat_map(FxHashMap::values)
    }

    pub(super) fn insert(
        &mut self,
        handle: ConnectionHandle,
        conn: proto::Connection,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: &Arc<dyn Runtime>,
    ) -> Connecting {
        let (sender, events) = mpsc::unbounded_channel();
        if let Some((error_code, ref reason)) = self.close {
            notify(
                &sender,
                ConnectionEvent::Close {
                    error_code,
                    reason: reason.clone(),
                },
            );
        }
        // Without a driver, the closed channel ends the connection before it sends anything.
        if let Some(senders) = &mut self.senders {
            senders.insert(handle, sender);
        }
        Connecting::new(handle, conn, self.sender.clone(), events, socket, runtime)
    }

    /// Passes `event` to the connection of `handle`
    pub(super) fn notify(&self, handle: ConnectionHandle, event: ConnectionEvent) {
        if let Some(sender) = self.senders.as_ref().and_then(|all| all.get(&handle)) {
            notify(sender, event);
        }
    }

    pub(super) fn remove(&mut self, handle: ConnectionHandle) {
        if let Some(senders) = &mut self.senders {
            senders.remove(&handle);
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.senders.as_ref().is_none_or(FxHashMap::is_empty)
    }
}

/// Passes `event` to a connection
///
/// A connection that was dropped and not yet cleaned up does not need it.
pub(super) fn notify(sender: &mpsc::UnboundedSender<ConnectionEvent>, event: ConnectionEvent) {
    drop(sender.send(event));
}

#[inline]
const fn proto_ecn(ecn: udp::EcnCodepoint) -> proto::EcnCodepoint {
    match ecn {
        udp::EcnCodepoint::Ect0 => proto::EcnCodepoint::Ect0,
        udp::EcnCodepoint::Ect1 => proto::EcnCodepoint::Ect1,
        udp::EcnCodepoint::Ce => proto::EcnCodepoint::Ce,
    }
}
