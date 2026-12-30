use std::{
    any::Any,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use proto::{ConnectionError, ConnectionHandle, EndpointEvent};
use tokio::sync::{mpsc, oneshot};
use tracing::{Instrument, Span};

use super::{
    Connection,
    driver::ConnectionDriver,
    handle::{Channels, ConnectionRef},
    state::no_error,
};
use crate::{
    ConnectionEvent,
    runtime::{AsyncUdpSocket, Runtime},
};

/// In-progress connection attempt future
#[derive(Debug)]
pub struct Connecting {
    conn: Option<ConnectionRef>,
    outcome: oneshot::Receiver<HandshakeOutcome>,
    handshake_data_ready: Option<oneshot::Receiver<()>>,
}

impl Connecting {
    pub(crate) fn new(
        handle: ConnectionHandle,
        conn: proto::Connection,
        endpoint_events: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
        conn_events: mpsc::UnboundedReceiver<ConnectionEvent>,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: &Arc<dyn Runtime>,
    ) -> Self {
        let (on_handshake_data_send, on_handshake_data_recv) = oneshot::channel();
        let (on_outcome_send, on_outcome_recv) = oneshot::channel();
        let conn = ConnectionRef::new(
            handle,
            conn,
            Channels {
                conn_events,
                endpoint_events,
                on_handshake_data: on_handshake_data_send,
                on_outcome: on_outcome_send,
            },
            socket,
            runtime.clone(),
        );

        let driver = ConnectionDriver::new(conn.clone());
        runtime.spawn(Box::pin(
            async {
                if let Err(e) = driver.await {
                    tracing::error!("I/O error: {e}");
                }
            }
            .instrument(Span::current()),
        ));

        Self {
            conn: Some(conn),
            outcome: on_outcome_recv,
            handshake_data_ready: Some(on_handshake_data_recv),
        }
    }

    /// Convert into a 0-RTT or 0.5-RTT connection at the cost of weakened security
    ///
    /// Returns `Ok` immediately if the local endpoint is able to attempt sending 0/0.5-RTT data.
    /// If so, the returned [`Connection`] can be used to send application data without waiting for
    /// the rest of the handshake to complete, at the cost of weakened cryptographic security
    /// guarantees. The returned [`ZeroRttAccepted`] future resolves when the handshake does
    /// complete, at which point subsequently opened streams and written data will have full
    /// cryptographic protection.
    ///
    /// ## Outgoing
    ///
    /// For outgoing connections, the initial attempt to convert to a [`Connection`] which sends
    /// 0-RTT data will proceed if the [`crypto::ClientConfig`][crate::crypto::ClientConfig]
    /// attempts to resume a previous TLS session. However, **the remote endpoint may not actually
    /// _accept_ the 0-RTT data**--yet still accept the connection attempt in general. This
    /// possibility is conveyed through the [`ZeroRttAccepted`] future--when the handshake
    /// completes, it resolves to true if the 0-RTT data was accepted and false if it was rejected.
    /// If it was rejected, the existence of streams opened and other application data sent prior
    /// to the handshake completing will not be conveyed to the remote application, and local
    /// operations on them will return `ZeroRttRejected` errors.
    ///
    /// A server may reject 0-RTT data at its discretion, but accepting 0-RTT data requires the
    /// relevant resumption state to be stored in the server, which servers may limit or lose for
    /// various reasons including not persisting resumption state across server restarts.
    ///
    /// If manually providing a [`crypto::ClientConfig`][crate::crypto::ClientConfig], check your
    /// implementation's docs for 0-RTT pitfalls.
    ///
    /// ## Incoming
    ///
    /// For incoming connections, conversion to 0.5-RTT will always fully succeed. `into_0rtt` will
    /// always return `Ok` and the [`ZeroRttAccepted`] will always resolve to true.
    ///
    /// If manually providing a [`crypto::ServerConfig`][crate::crypto::ServerConfig], check your
    /// implementation's docs for 0-RTT pitfalls.
    ///
    /// ## Security
    ///
    /// On outgoing connections, this enables transmission of 0-RTT data, which is vulnerable to
    /// replay attacks, and should therefore never invoke non-idempotent operations.
    ///
    /// On incoming connections, this enables transmission of 0.5-RTT data, which may be sent
    /// before TLS client authentication has occurred, and should therefore not be used to send
    /// data for which client authentication is being used.
    ///
    /// # Errors
    ///
    /// Gives `self` back for a client that has no keys for 0-RTT.
    pub fn into_0rtt(mut self) -> Result<(Connection, ZeroRttAccepted), Self> {
        let is_ok = {
            let state = self.conn().state.lock();
            state.inner.has_0rtt() || state.inner.side().is_server()
        };
        match self.conn.take() {
            Some(conn) if is_ok => Ok((Connection(conn), ZeroRttAccepted(self.outcome))),
            conn => Err(Self { conn, ..self }),
        }
    }

    /// Parameters negotiated during the handshake
    ///
    /// The dynamic type returned is determined by the configured
    /// [`Session`](proto::crypto::Session). For the default `rustls` session, the return value can
    /// be [`downcast`](Box::downcast) to a
    /// [`crypto::rustls::HandshakeData`](crate::crypto::rustls::HandshakeData).
    ///
    /// # Errors
    ///
    /// The reason of the end, if the connection ends before the handshake data is there.
    pub async fn handshake_data(&mut self) -> Result<Box<dyn Any>, ConnectionError> {
        // Taking &mut self allows us to use a single oneshot channel rather than dealing with
        // potentially many tasks waiting on the same event. It's a bit of a hack, but keeps things
        // simple.
        if let Some(ready) = &mut self.handshake_data_ready {
            // The sender goes away without a message only together with the connection, whose
            // error then tells more. The receiver stays here until then, so that this function
            // can be called again when its future was dropped.
            drop(ready.await);
            self.handshake_data_ready = None;
        }
        let state = self.conn().state.lock();
        state
            .inner
            .crypto_session()
            .handshake_data()
            .ok_or_else(|| state.close_reason())
    }

    /// The local IP address which was used when the peer established
    /// the connection
    ///
    /// This can be different from the address the endpoint is bound to, in case
    /// the endpoint is bound to a wildcard address like `0.0.0.0` or `::`.
    ///
    /// This will return `None` for clients, or when the platform does not expose this
    /// information. See [`quinn_udp::RecvMeta::dst_ip`](udp::RecvMeta::dst_ip) for a list of
    /// supported platforms when using [`quinn_udp`](udp) for I/O, which is the default.
    ///
    /// Will panic if called after `poll` has returned `Ready`.
    #[must_use]
    pub fn local_ip(&self) -> Option<IpAddr> {
        self.conn().state.lock().inner.local_ip()
    }

    /// The peer's UDP address
    ///
    /// Will panic if called after `poll` has returned `Ready`.
    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.conn().state.lock().inner.remote_address()
    }

    #[expect(
        clippy::expect_used,
        reason = "only `poll` empties it, and a future that is done must not be used again"
    )]
    const fn conn(&self) -> &ConnectionRef {
        self.conn.as_ref().expect("used after yielding Ready")
    }
}

impl Future for Connecting {
    type Output = Result<Connection, ConnectionError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        // A second poll after `Ready` panics here, as the receiver does not allow it either
        Pin::new(&mut self.outcome).poll(cx).map(|outcome| {
            if !matches!(outcome, Ok(HandshakeOutcome::Connected { .. })) {
                return Err(self.conn().state.lock().close_reason());
            }
            self.conn.take().map(Connection).ok_or_else(no_error)
        })
    }
}

/// How a handshake ended
#[derive(Debug)]
pub(super) enum HandshakeOutcome {
    Connected {
        accepted_0rtt: bool,
    },
    /// The connection ended first
    Lost,
}

/// Future that completes when a connection is fully established
///
/// For clients, the resulting value indicates if 0-RTT was accepted. For servers, the resulting
/// value is meaningless.
pub struct ZeroRttAccepted(oneshot::Receiver<HandshakeOutcome>);

impl Future for ZeroRttAccepted {
    type Output = bool;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx).map(|outcome| {
            matches!(
                outcome,
                Ok(HandshakeOutcome::Connected {
                    accepted_0rtt: true
                })
            )
        })
    }
}
