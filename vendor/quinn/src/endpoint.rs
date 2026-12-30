use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    io,
    io::IoSliceMut,
    mem,
    net::{SocketAddr, SocketAddrV6},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use crate::runtime::default_runtime;
use crate::{
    runtime::{AsyncUdpSocket, Runtime},
    udp_transmit,
};
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use pin_project_lite::pin_project;
use proto::{
    ClientConfig, ConnectError, ConnectionError, ConnectionHandle, DatagramEvent, EndpointEvent,
    ServerConfig,
};
use rustc_hash::FxHashMap;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::{Notify, futures::Notified, mpsc};
use tracing::{Instrument, Span};
use udp::{BATCH_SIZE, RecvMeta};

use crate::{
    ConnectionEvent, EndpointConfig, VarInt, connection::Connecting, incoming::Incoming,
    work_limiter::WorkLimiter,
};

/// A QUIC endpoint.
///
/// An endpoint corresponds to a single UDP socket, may host many connections, and may act as both
/// client and server for different connections.
///
/// May be cloned to obtain another handle to the same endpoint.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub(crate) inner: EndpointRef,
    pub(crate) default_client_config: Option<ClientConfig>,
    runtime: Arc<dyn Runtime>,
}

impl Endpoint {
    /// Helper to construct an endpoint for use with outgoing connections only
    ///
    /// Note that `addr` is the *local* address to bind to, which should usually be a wildcard
    /// address like `0.0.0.0:0` or `[::]:0`, which allow communication with any reachable IPv4 or
    /// IPv6 address respectively from an OS-assigned port.
    ///
    /// If an IPv6 address is provided, attempts to make the socket dual-stack so as to allow
    /// communication with both IPv4 and IPv6 addresses. As such, calling `Endpoint::client` with
    /// the address `[::]:0` is a reasonable default to maximize the ability to connect to other
    /// address. For example:
    ///
    /// ```
    /// quinn::Endpoint::client((std::net::Ipv6Addr::UNSPECIFIED, 0).into());
    /// ```
    ///
    /// Some environments may not allow creation of dual-stack sockets, in which case an IPv6
    /// client will only be able to connect to IPv6 servers. An IPv4 client is never dual-stack.
    ///
    /// # Errors
    ///
    /// If the socket cannot be bound or set up, or outside of an async runtime.
    pub fn client(addr: SocketAddr) -> io::Result<Self> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6()
            && let Err(e) = socket.set_only_v6(false)
        {
            tracing::debug!(%e, "unable to make socket dual-stack");
        }
        socket.bind(&addr.into())?;
        let runtime = current_runtime()?;
        Self::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            runtime.wrap_udp_socket(socket.into())?,
            runtime,
        )
    }

    /// Returns relevant stats from this Endpoint
    #[must_use]
    pub fn stats(&self) -> EndpointStats {
        self.inner.state.lock().stats
    }

    /// Helper to construct an endpoint for use with both incoming and outgoing connections
    ///
    /// Platform defaults for dual-stack sockets vary. For example, any socket bound to a wildcard
    /// IPv6 address on Windows will not by default be able to communicate with IPv4
    /// addresses. Portable applications should bind an address that matches the family they wish to
    /// communicate within.
    ///
    /// # Errors
    ///
    /// If the socket cannot be bound or set up, or outside of an async runtime.
    pub fn server(config: ServerConfig, addr: SocketAddr) -> io::Result<Self> {
        let socket = std::net::UdpSocket::bind(addr)?;
        let runtime = current_runtime()?;
        Self::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(config),
            runtime.wrap_udp_socket(socket)?,
            runtime,
        )
    }

    /// Construct an endpoint with arbitrary configuration and socket
    ///
    /// # Errors
    ///
    /// If the socket cannot be set up.
    pub fn new(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: std::net::UdpSocket,
        runtime: Arc<dyn Runtime>,
    ) -> io::Result<Self> {
        let socket = runtime.wrap_udp_socket(socket)?;
        Self::new_with_abstract_socket(config, server_config, socket, runtime)
    }

    /// Construct an endpoint with arbitrary configuration and pre-constructed abstract socket
    ///
    /// Useful when `socket` has additional state (e.g. sidechannels) attached for which shared
    /// ownership is needed.
    ///
    /// # Errors
    ///
    /// If the local address of the socket is not known.
    pub fn new_with_abstract_socket(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
    ) -> io::Result<Self> {
        let addr = socket.local_addr()?;
        let allow_mtud = !socket.may_fragment();
        let inner = EndpointRef::new(
            socket,
            proto::Endpoint::new(
                Arc::new(config),
                server_config.map(Arc::new),
                allow_mtud,
                None,
            ),
            addr.is_ipv6(),
            runtime.clone(),
        );
        let driver = EndpointDriver(inner.clone());
        runtime.spawn(Box::pin(
            async {
                if let Err(e) = driver.await {
                    tracing::error!("I/O error: {}", e);
                }
            }
            .instrument(Span::current()),
        ));
        Ok(Self {
            inner,
            default_client_config: None,
            runtime,
        })
    }

    /// Get the next incoming connection attempt from a client
    ///
    /// Yields [`Incoming`]s, or `None` if the endpoint is [`close`](Self::close)d. [`Incoming`]
    /// can be `await`ed to obtain the final [`Connection`](crate::Connection), or used to e.g.
    /// filter connection attempts or force address validation, or converted into an intermediate
    /// `Connecting` future which can be used to e.g. send 0.5-RTT data.
    #[must_use]
    pub fn accept(&self) -> Accept<'_> {
        Accept {
            endpoint: self,
            notify: self.inner.shared.incoming.notified(),
        }
    }

    /// Set the client configuration used by `connect`
    pub fn set_default_client_config(&mut self, config: ClientConfig) {
        self.default_client_config = Some(config);
    }

    /// Connect to a remote endpoint
    ///
    /// `server_name` must be covered by the certificate presented by the server. This prevents a
    /// connection from being intercepted by an attacker with a valid certificate for some other
    /// server.
    ///
    /// May fail immediately due to configuration errors, or in the future if the connection could
    /// not be established.
    ///
    /// # Errors
    ///
    /// If there is no default configuration, and as [`connect_with()`](Self::connect_with).
    pub fn connect(&self, addr: SocketAddr, server_name: &str) -> Result<Connecting, ConnectError> {
        let config = match &self.default_client_config {
            Some(config) => config.clone(),
            None => return Err(ConnectError::NoDefaultClientConfig),
        };

        self.connect_with(config, addr, server_name)
    }

    /// Connect to a remote endpoint using a custom configuration.
    ///
    /// See [`connect()`] for details.
    ///
    /// [`connect()`]: Endpoint::connect
    ///
    /// # Errors
    ///
    /// If the endpoint is closing, if it cannot reach `addr`, or if the TLS library refuses
    /// `server_name` or `config`.
    pub fn connect_with(
        &self,
        config: ClientConfig,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<Connecting, ConnectError> {
        let mut endpoint = self.inner.state.lock();
        if !endpoint.receiver.connections.can_start() {
            return Err(ConnectError::EndpointStopping);
        }
        if addr.is_ipv6() && !endpoint.is_ipv6 {
            return Err(ConnectError::InvalidRemoteAddress(addr));
        }
        let addr = if endpoint.is_ipv6 {
            SocketAddr::V6(ensure_ipv6(addr))
        } else {
            addr
        };

        let (handle, conn) =
            endpoint
                .inner
                .connect(self.runtime.now(), config, addr, server_name)?;

        let socket = endpoint.socket.clone();
        endpoint.stats.outgoing_handshakes += 1;
        Ok(endpoint
            .receiver
            .connections
            .insert(handle, conn, socket, &self.runtime))
    }

    /// Switch to a new UDP socket
    ///
    /// See [`Endpoint::rebind_abstract()`] for details.
    ///
    /// # Errors
    ///
    /// If the socket cannot be set up.
    pub fn rebind(&self, socket: std::net::UdpSocket) -> io::Result<()> {
        self.rebind_abstract(self.runtime.wrap_udp_socket(socket)?)
    }

    /// Switch to a new UDP socket
    ///
    /// Allows the endpoint's address to be updated live, affecting all active connections. Incoming
    /// connections and connections to servers unreachable from the new address will be lost.
    ///
    /// On error, the old UDP socket is retained.
    ///
    /// # Errors
    ///
    /// If the local address of the socket is not known.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "no connection may start with the old socket before all others have the new one"
    )]
    pub fn rebind_abstract(&self, socket: Arc<dyn AsyncUdpSocket>) -> io::Result<()> {
        let addr = socket.local_addr()?;
        let mut inner = self.inner.state.lock();
        inner.prev_socket = Some(mem::replace(&mut inner.socket, socket));
        inner.is_ipv6 = addr.is_ipv6();

        // Update connection socket references
        for sender in inner.receiver.connections.senders() {
            notify(sender, ConnectionEvent::Rebind(inner.socket.clone()));
        }
        if let Some(driver) = inner.driver.take() {
            // Ensure the driver can register for wake-ups from the new socket
            driver.wake();
        }

        Ok(())
    }

    /// Replace the server configuration, affecting new incoming connections only
    ///
    /// Useful for e.g. refreshing TLS certificates without disrupting existing connections.
    pub fn set_server_config(&self, server_config: Option<ServerConfig>) {
        self.inner
            .state
            .lock()
            .inner
            .set_server_config(server_config.map(Arc::new));
    }

    /// Get the local `SocketAddr` the underlying socket is bound to
    ///
    /// # Errors
    ///
    /// If the socket does not tell its address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.state.lock().socket.local_addr()
    }

    /// Get the number of connections that are currently open
    #[must_use]
    pub fn open_connections(&self) -> usize {
        self.inner.state.lock().inner.open_connections()
    }

    /// Close all of this endpoint's connections immediately and cease accepting new connections.
    ///
    /// Attempts to connect that [`accept()`](Self::accept) has not returned yet are refused.
    ///
    /// See [`Connection::close()`] for details.
    ///
    /// [`Connection::close()`]: crate::Connection::close
    #[expect(
        clippy::significant_drop_tightening,
        reason = "no connection may start before all others were told to close"
    )]
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        let reason = Bytes::copy_from_slice(reason);
        let mut endpoint = self.inner.state.lock();
        endpoint.receiver.connections.close = Some((error_code, reason.clone()));
        for sender in endpoint.receiver.connections.senders() {
            notify(
                sender,
                ConnectionEvent::Close {
                    error_code,
                    reason: reason.clone(),
                },
            );
        }
        while let Some(incoming) = endpoint.receiver.connections.incoming.pop_front() {
            endpoint.refuse(incoming);
        }
        self.inner.shared.incoming.notify_waiters();
    }

    /// Wait for all connections on the endpoint to be cleanly shut down
    ///
    /// Waiting for this condition before exiting ensures that a good-faith effort is made to notify
    /// peers of recent connection closes, whereas exiting immediately could force them to wait out
    /// the idle timeout period.
    ///
    /// Does not proactively close existing connections or cause incoming connections to be
    /// rejected. Consider calling [`close()`] if that is desired.
    ///
    /// [`close()`]: Endpoint::close
    pub async fn wait_idle(&self) {
        loop {
            {
                let endpoint = &mut *self.inner.state.lock();
                if endpoint.receiver.connections.is_empty() {
                    break;
                }
                // Construct future while lock is held to avoid race
                self.inner.shared.idle.notified()
            }
            .await;
        }
    }
}

fn current_runtime() -> io::Result<Arc<dyn Runtime>> {
    default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))
}

/// Statistics on [Endpoint] activity
#[non_exhaustive]
#[derive(Debug, Default, Copy, Clone)]
pub struct EndpointStats {
    /// Cummulative number of Quic handshakes accepted by this [Endpoint]
    pub accepted_handshakes: u64,
    /// Cummulative number of Quic handshakees sent from this [Endpoint]
    pub outgoing_handshakes: u64,
    /// Cummulative number of Quic handshakes refused on this [Endpoint]
    pub refused_handshakes: u64,
    /// Cummulative number of Quic handshakes ignored on this [Endpoint]
    pub ignored_handshakes: u64,
}

/// A future that drives IO on an endpoint
///
/// This task functions as the switch point between the UDP socket object and the
/// `Endpoint` responsible for routing datagrams to their owning `Connection`.
/// In order to do so, it also facilitates the exchange of different types of events
/// flowing between the `Endpoint` and the tasks managing `Connection`s. As such,
/// running this task is necessary to keep the endpoint's connections running.
///
/// `EndpointDriver` futures terminate when all clones of the `Endpoint` have been dropped, or when
/// an I/O error occurs.
#[must_use = "endpoint drivers must be spawned for I/O to occur"]
#[derive(Debug)]
pub(crate) struct EndpointDriver(pub(crate) EndpointRef);

impl Future for EndpointDriver {
    type Output = Result<(), io::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        let mut endpoint = self.0.state.lock();
        match &mut endpoint.driver {
            Some(waker) => waker.clone_from(cx.waker()),
            none @ None => *none = Some(cx.waker().clone()),
        }

        let mut keep_going = false;
        keep_going |= endpoint.drive_recv(cx)?;
        keep_going |= endpoint.handle_events(cx, &self.0.shared);

        if !endpoint.receiver.connections.incoming.is_empty() {
            self.0.shared.incoming.notify_waiters();
        }

        if self.0.shared.ref_count.load(Ordering::Relaxed) == 0
            && endpoint.receiver.connections.is_empty()
        {
            Poll::Ready(Ok(()))
        } else {
            drop(endpoint);
            // If there is more work to do schedule the endpoint task again.
            // `wake_by_ref()` is called outside the lock to minimize
            // lock contention on a multithreaded runtime.
            if keep_going {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }
}

impl Drop for EndpointDriver {
    fn drop(&mut self) {
        let mut endpoint = self.0.state.lock();
        // Without its channel, each connection learns that the endpoint has ended.
        let senders = endpoint.receiver.connections.senders.take();
        self.0.shared.incoming.notify_waiters();
        drop((endpoint, senders));
        self.0.shared.idle.notify_waiters();
    }
}

#[derive(Debug)]
pub(crate) struct EndpointInner {
    pub(crate) state: Mutex<State>,
    pub(crate) shared: Shared,
}

impl EndpointInner {
    pub(crate) fn accept(
        &self,
        incoming: proto::Incoming,
        server_config: Option<Arc<ServerConfig>>,
    ) -> Result<Connecting, ConnectionError> {
        let mut state = self.state.lock();
        let mut response_buffer = Vec::new();
        let now = state.runtime.now();
        match state
            .inner
            .accept(incoming, now, &mut response_buffer, server_config)
        {
            Ok((handle, conn)) => {
                state.stats.accepted_handshakes += 1;
                let socket = state.socket.clone();
                let runtime = state.runtime.clone();
                Ok(state
                    .receiver
                    .connections
                    .insert(handle, conn, socket, &runtime))
            }
            Err(error) => {
                let socket = state.socket.clone();
                drop(state);
                if let Some(transmit) = error.response {
                    respond(&transmit, &response_buffer, &*socket);
                }
                Err(error.cause)
            }
        }
    }

    pub(crate) fn refuse(&self, incoming: proto::Incoming) {
        self.state.lock().refuse(incoming);
    }

    pub(crate) fn retry(&self, incoming: proto::Incoming) -> Result<(), proto::RetryError> {
        let mut state = self.state.lock();
        let mut response_buffer = Vec::new();
        let transmit = state.inner.retry(incoming, &mut response_buffer)?;
        let socket = state.socket.clone();
        drop(state);
        respond(&transmit, &response_buffer, &*socket);
        Ok(())
    }

    pub(crate) fn ignore(&self, incoming: proto::Incoming) {
        let mut state = self.state.lock();
        state.stats.ignored_handshakes += 1;
        state.inner.ignore(incoming);
    }
}

#[derive(Debug)]
pub(crate) struct State {
    socket: Arc<dyn AsyncUdpSocket>,
    /// During an active migration, `abandoned_socket` receives traffic
    /// until the first packet arrives on the new socket.
    prev_socket: Option<Arc<dyn AsyncUdpSocket>>,
    inner: proto::Endpoint,
    receiver: RecvState,
    driver: Option<Waker>,
    is_ipv6: bool,
    events: mpsc::UnboundedReceiver<(ConnectionHandle, EndpointEvent)>,
    runtime: Arc<dyn Runtime>,
    stats: EndpointStats,
}

#[derive(Debug)]
pub(crate) struct Shared {
    incoming: Notify,
    idle: Notify,
    /// Number of live handles that can be used to initiate or handle I/O; excludes the driver
    ref_count: AtomicUsize,
}

impl State {
    fn refuse(&mut self, incoming: proto::Incoming) {
        self.stats.refused_handshakes += 1;
        let mut response_buffer = Vec::new();
        let transmit = self.inner.refuse(incoming, &mut response_buffer);
        respond(&transmit, &response_buffer, &*self.socket);
    }

    #[cfg(test)]
    pub(crate) fn waiting_attempts(&self) -> usize {
        self.receiver.connections.incoming.len()
    }

    fn drive_recv(&mut self, cx: &mut Context) -> Result<bool, io::Error> {
        let get_time = || self.runtime.now();
        self.receiver.recv_limiter.start_cycle(get_time);
        if let Some(socket) = &self.prev_socket {
            // We don't care about the `PollProgress` from old sockets.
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
            // Traffic has arrived on self.socket, therefore there is no need for the abandoned
            // one anymore. TODO: Account for multiple outgoing connections.
            self.prev_socket = None;
        }
        Ok(progress.keep_going)
    }

    fn handle_events(&mut self, cx: &mut Context, shared: &Shared) -> bool {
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

fn respond(transmit: &proto::Transmit, response_buffer: &[u8], socket: &dyn AsyncUdpSocket) {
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

#[inline]
const fn proto_ecn(ecn: udp::EcnCodepoint) -> proto::EcnCodepoint {
    match ecn {
        udp::EcnCodepoint::Ect0 => proto::EcnCodepoint::Ect0,
        udp::EcnCodepoint::Ect1 => proto::EcnCodepoint::Ect1,
        udp::EcnCodepoint::Ce => proto::EcnCodepoint::Ce,
    }
}

#[derive(Debug)]
struct ConnectionSet {
    /// The channels to the connections; `None` once nothing drives the endpoint any more
    senders: Option<FxHashMap<ConnectionHandle, mpsc::UnboundedSender<ConnectionEvent>>>,
    /// Stored to give out clones to new `ConnectionInners`
    sender: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
    /// Set if the endpoint has been manually closed
    close: Option<(VarInt, Bytes)>,
    /// The attempts to connect that the application has not taken yet
    incoming: VecDeque<proto::Incoming>,
}

impl ConnectionSet {
    /// Passes the datagrams in `received`, for which `meta` stands, to those that they are for
    ///
    /// Tells whether one was for a connection that exists.
    fn route(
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
    const fn can_start(&self) -> bool {
        self.senders.is_some() && self.close.is_none()
    }

    fn senders(&self) -> impl Iterator<Item = &mpsc::UnboundedSender<ConnectionEvent>> {
        self.senders.iter().flat_map(FxHashMap::values)
    }

    fn insert(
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
    fn notify(&self, handle: ConnectionHandle, event: ConnectionEvent) {
        if let Some(sender) = self.senders.as_ref().and_then(|all| all.get(&handle)) {
            notify(sender, event);
        }
    }

    fn remove(&mut self, handle: ConnectionHandle) {
        if let Some(senders) = &mut self.senders {
            senders.remove(&handle);
        }
    }

    fn is_empty(&self) -> bool {
        self.senders.as_ref().is_none_or(FxHashMap::is_empty)
    }
}

/// Passes `event` to a connection
///
/// A connection that was dropped and not yet cleaned up does not need it.
fn notify(sender: &mpsc::UnboundedSender<ConnectionEvent>, event: ConnectionEvent) {
    drop(sender.send(event));
}

const fn ensure_ipv6(addr: SocketAddr) -> SocketAddrV6 {
    match addr {
        SocketAddr::V6(addr) => addr,
        SocketAddr::V4(addr) => SocketAddrV6::new(addr.ip().to_ipv6_mapped(), addr.port(), 0, 0),
    }
}

pin_project! {
    /// Future produced by [`Endpoint::accept`]
    pub struct Accept<'a> {
        endpoint: &'a Endpoint,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for Accept<'_> {
    type Output = Option<Incoming>;
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the lock is held until the wake-up is registered, so that none is missed"
    )]
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let mut endpoint = this.endpoint.inner.state.lock();
        if endpoint.receiver.connections.senders.is_none() {
            return Poll::Ready(None);
        }
        if let Some(incoming) = endpoint.receiver.connections.incoming.pop_front() {
            // Release the mutex lock on endpoint so cloning it doesn't deadlock
            drop(endpoint);
            let incoming = Incoming::new(incoming, this.endpoint.inner.clone());
            return Poll::Ready(Some(incoming));
        }
        if endpoint.receiver.connections.close.is_some() {
            return Poll::Ready(None);
        }
        loop {
            match this.notify.as_mut().poll(ctx) {
                // `state` lock ensures we didn't race with readiness
                Poll::Pending => return Poll::Pending,
                // Spurious wakeup, get a new future
                Poll::Ready(()) => this
                    .notify
                    .set(this.endpoint.inner.shared.incoming.notified()),
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct EndpointRef(Arc<EndpointInner>);

impl EndpointRef {
    pub(crate) fn new(
        socket: Arc<dyn AsyncUdpSocket>,
        inner: proto::Endpoint,
        is_ipv6: bool,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        let (sender, events) = mpsc::unbounded_channel();
        let receiver = RecvState::new(sender, socket.max_receive_segments(), &inner);
        Self(Arc::new(EndpointInner {
            shared: Shared {
                incoming: Notify::new(),
                idle: Notify::new(),
                ref_count: AtomicUsize::new(0),
            },
            state: Mutex::new(State {
                socket,
                prev_socket: None,
                inner,
                is_ipv6,
                events,
                driver: None,
                receiver,
                runtime,
                stats: EndpointStats::default(),
            }),
        }))
    }
}

impl Clone for EndpointRef {
    fn clone(&self) -> Self {
        self.0.shared.ref_count.fetch_add(1, Ordering::Relaxed);
        Self(self.0.clone())
    }
}

impl Drop for EndpointRef {
    fn drop(&mut self) {
        if self.shared.ref_count.fetch_sub(1, Ordering::Relaxed) > 1 {
            return;
        }

        let endpoint = &mut *self.0.state.lock();
        // If the driver is about to be on its own, ensure it can shut down if the last
        // connection is gone.
        if let Some(task) = endpoint.driver.take() {
            task.wake();
        }
    }
}

impl std::ops::Deref for EndpointRef {
    type Target = EndpointInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// How many events of connections an endpoint handles before other tasks have their turn
///
/// This helps ensure we don't starve anything when the CPU is slower than the link.
/// Value is selected by picking a low number which didn't degrade throughput in benchmarks.
const IO_LOOP_BOUND: usize = 160;

/// The maximum amount of time that should be spent in `recvmsg()` calls per endpoint iteration
///
/// 50us are chosen so that an endpoint iteration with a 50us sendmsg limit blocks
/// the runtime for a maximum of about 100us.
/// Going much lower does not yield any noticeable difference, since a single `recvmmsg`
/// batch of size 32 was observed to take 30us on some systems.
const RECV_TIME_BOUND: Duration = Duration::from_micros(50);

/// The longest datagram, whatever the configuration permits
const MAX_UDP_PAYLOAD_SIZE: u64 = 64 * 1024;

/// State directly involved in handling incoming packets
struct RecvState {
    connections: ConnectionSet,
    recv_buf: Box<[u8]>,
    recv_limiter: WorkLimiter,
    /// How many calls to receive failed since one succeeded
    recv_errors: usize,
}

/// How many calls to receive may fail, with none that succeeds, before the endpoint gives up
///
/// A failure can be a passing one, such as a lack of memory. An endpoint that ends takes all its
/// connections with it.
const MAX_RECV_ERRORS: usize = 64;

impl RecvState {
    fn new(
        sender: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
        max_receive_segments: usize,
        endpoint: &proto::Endpoint,
    ) -> Self {
        let recv_buf = vec![
            0;
            endpoint
                .config()
                .get_max_udp_payload_size()
                .min(MAX_UDP_PAYLOAD_SIZE) as usize
                * max_receive_segments
                * BATCH_SIZE
        ];
        Self {
            connections: ConnectionSet {
                senders: Some(FxHashMap::default()),
                sender,
                close: None,
                incoming: VecDeque::new(),
            },
            recv_buf: recv_buf.into(),
            recv_limiter: WorkLimiter::new(RECV_TIME_BOUND),
            recv_errors: 0,
        }
    }

    fn poll_socket(
        &mut self,
        cx: &mut Context,
        endpoint: &mut proto::Endpoint,
        socket: &dyn AsyncUdpSocket,
        runtime: &dyn Runtime,
    ) -> Result<PollProgress, io::Error> {
        let mut received_connection_packet = false;
        let mut metas = [RecvMeta::default(); BATCH_SIZE];
        let mut bufs: [IoSliceMut; BATCH_SIZE] = {
            let mut chunks = self
                .recv_buf
                .chunks_mut(self.recv_buf.len() / BATCH_SIZE)
                .map(IoSliceMut::new);

            // There are BATCH_SIZE chunks, so none of the buffers is empty
            std::array::from_fn(|_| chunks.next().unwrap_or_else(|| IoSliceMut::new(&mut [])))
        };
        loop {
            match socket.poll_recv(cx, &mut bufs, &mut metas) {
                Poll::Ready(Ok(count)) => {
                    // Connections send meanwhile. With the time of an earlier batch, a packet could
                    // be acknowledged before it was sent.
                    let now = runtime.now();
                    self.recv_errors = 0;
                    // A call that gave no datagrams, as they were for others, is work too
                    self.recv_limiter.record_work(count.max(1));
                    for (meta, buf) in metas.iter().zip(bufs.iter()).take(count) {
                        let Some(received) = buf.get(..meta.len) else {
                            tracing::error!("the socket reported more bytes than its buffer has");
                            continue;
                        };
                        received_connection_packet |= self
                            .connections
                            .route(received, meta, now, endpoint, socket);
                    }
                }
                Poll::Pending => {
                    return Ok(PollProgress {
                        received_connection_packet,
                        keep_going: false,
                    });
                }
                // Ignore ECONNRESET as it's undefined in QUIC and may be injected by an
                // attacker
                Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionReset => {
                    self.recv_limiter.record_work(1);
                }
                Poll::Ready(Err(e)) => {
                    self.recv_errors += 1;
                    if self.recv_errors > MAX_RECV_ERRORS {
                        return Err(e);
                    }
                    tracing::debug!("failed to receive: {e}");
                    self.recv_limiter.record_work(1);
                }
            }
            if !self.recv_limiter.allow_work(|| runtime.now()) {
                return Ok(PollProgress {
                    received_connection_packet,
                    keep_going: true,
                });
            }
        }
    }
}

impl fmt::Debug for RecvState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("RecvState")
            .field("connections", &self.connections)
            // recv_buf too large
            .field("recv_limiter", &self.recv_limiter)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct PollProgress {
    /// Whether a datagram was routed to an existing connection
    received_connection_packet: bool,
    /// Whether datagram handling was interrupted early by the work limiter for fairness
    keep_going: bool,
}
