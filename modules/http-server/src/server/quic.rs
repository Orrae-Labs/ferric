use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};

use arc_swap::ArcSwap;
use ferric_core::listeners::HeldPort;
use ferric_core::runtime::Runtime;
use ferric_core::shutdown::{ClientWork, shutdown_requested};
use ferric_observability::CompositeEventSink;
use ferric_observability::sampler::TraceSampler;
use ferric_tls::ech::StoredEchKeys;
use quinn::Incoming;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use zincio_http::{Http3, Http3Options, HttpProtocol};

use crate::client_auth::ClientAuthPolicy;
use crate::handler::ConnectionSecurity;
use crate::server::common::{
    ConfigArcSwap, ConnectionCountGuard, ConnectionSetup, HttpConnectionOptions, abort_grace_over,
    build_request_handler, emit_error, normalize_host_for_lookup, resolve_http_connection_options,
    resolve_observability_sink,
};
use crate::server::native_sockets::{
    ConnectionAddr, HttpConnection, Transport, TransportErrorKind, connection_error_attrs,
    emit_connection_error_metric, report_transport_error,
};
use crate::server::quic_tls::{HostHandshake, HostSelector, QuicHostMap, tls_without_certificate};
use crate::server::tls_resolve::ip_key;
use crate::util::quinn_mt::{QuinnMTRuntime, quinn_mt_endpoints};

/// How many requests a client can have open on one connection.
const MAX_REQUESTS: u32 = 100;

/// Three are for HTTP/3, and the others for WebTransport sessions.
const MAX_UNI_STREAMS: u32 = 100;

/// How many bytes of WebTransport datagrams wait in each direction. Older ones make room
/// for new ones.
const DATAGRAM_BUFFER: usize = 256 * 1024;

/// The largest UDP payload to receive, and to try to send. Networks between containers
/// and jumbo frames allow more than Ethernet does. The buffer of a socket grows with it,
/// but only takes memory for what has come.
const MAX_UDP_PAYLOAD: u16 = 4096;

/// The most data in bytes that waits on one stream to be sent. With much less, a response
/// runs out of data before Ferric can write more.
const STREAM_UNSENT_WINDOW: u64 = 256 * 1024;

/// The most data in bytes that a connection keeps until the client has confirmed it. Most
/// of it is for data on its way.
const CONNECTION_SEND_WINDOW: u64 = 24 * 1024 * 1024;

/// The most data in bytes that one stream can have waiting to be read. An
/// upload gets at most this much through in one round trip.
const STREAM_RECEIVE_WINDOW: u32 = 512 * 1024;

/// The same for all streams of a connection together.
///
/// The headers of requests count too, as all data on streams does (RFC 9000
/// Section 4.1). Were this less than what all requests can have, uploads that
/// nobody reads could stop every other request. The rest is for the control
/// and QPACK streams.
const CONNECTION_RECEIVE_WINDOW: u32 = MAX_REQUESTS * STREAM_RECEIVE_WINDOW + 4 * 1024 * 1024;

/// The application error code for a connection that ends without an error (RFC 9114
/// section 8.1).
const H3_NO_ERROR: quinn::VarInt = quinn::VarInt::from_u32(0x100);

/// How long a stop of the server waits for the last packets of its connections. The
/// clients need not confirm them.
const CLOSE_GRACE: std::time::Duration = std::time::Duration::from_millis(200);

/// The TLS of the hosts that serve HTTP/3.
pub(super) struct QuicTlsResolver {
    hosts: Arc<QuicHostMap>,
    by_ip: HashMap<IpAddr, Arc<quinn::ServerConfig>>,
    fallback: Arc<quinn::ServerConfig>,
}

impl QuicTlsResolver {
    /// Builds one QUIC configuration for each address that has entries, as
    /// quinn needs the configuration before the SNI hostname is known. `hosts` have to
    /// use the keys `ech` too.
    ///
    /// # Errors
    ///
    /// Returns an error when the TLS configuration cannot be built.
    pub(super) fn new(
        hosts: QuicHostMap,
        ech: Option<&StoredEchKeys>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let hosts = Arc::new(hosts);
        let without_certificate = Arc::new(tls_without_certificate()?);
        let config = |ip| {
            Arc::new(quic_server_config(Arc::new(HostSelector::new(
                Arc::clone(&hosts),
                ip,
                Arc::clone(&without_certificate),
                ech.cloned(),
            ))))
        };
        Ok(Self {
            by_ip: hosts.ips().map(|ip| (ip, config(Some(ip)))).collect(),
            fallback: config(None),
            hosts,
        })
    }

    #[inline]
    fn resolve(&self, local_ip: IpAddr) -> Arc<quinn::ServerConfig> {
        Arc::clone(self.by_ip.get(&ip_key(local_ip)).unwrap_or(&self.fallback))
    }

    /// The policy of a handshake that names `hostname`. `None` if it fails for
    /// lack of a certificate.
    pub(super) fn client_auth(
        &self,
        local_ip: Option<IpAddr>,
        hostname: Option<&str>,
    ) -> Option<&Arc<ClientAuthPolicy>> {
        let host = self.hosts.lookup(local_ip, hostname)?;
        Some(host.client_auth())
    }
}

fn quic_server_config(crypto: Arc<dyn quinn::crypto::ServerConfig>) -> quinn::ServerConfig {
    let mut server_config = quinn::ServerConfig::with_crypto(crypto);
    server_config.transport_config(Arc::new(transport_config()));
    server_config
}

/// The settings of every connection. Each accepted connection gets them from
/// the server configuration it is accepted with, not from its endpoint.
fn transport_config() -> quinn::TransportConfig {
    let mut transport_config = quinn::TransportConfig::default();
    transport_config
        .max_concurrent_bidi_streams(MAX_REQUESTS.into())
        .stream_receive_window(STREAM_RECEIVE_WINDOW.into())
        .receive_window(CONNECTION_RECEIVE_WINDOW.into())
        .max_concurrent_uni_streams(MAX_UNI_STREAMS.into())
        // Without these two, many less urgent responses fill the buffers of the connection,
        // and an urgent one has to wait for them.
        .stream_unsent_window(STREAM_UNSENT_WINDOW)
        .send_window(CONNECTION_SEND_WINDOW)
        // The host that decides about WebTransport is only known later.
        .datagram_receive_buffer_size(Some(DATAGRAM_BUFFER))
        .datagram_send_buffer_size(DATAGRAM_BUFFER);
    // Use BBR to optimize for high-latency network links
    transport_config
        .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    // See https://blog.litespeedtech.com/2020/10/19/improve-performance-with-dplpmtud/
    // Quinn already supports DPLPMTUD, but we set an upper bound to avoid fragmentation,
    // and because LiteSpeed's benchmarks demonstrate faster timing with upper bound
    // of 4096 vs. the default of 1472.
    let mut mtu_config = quinn::MtuDiscoveryConfig::default();
    mtu_config.upper_bound(MAX_UDP_PAYLOAD);
    transport_config.mtu_discovery_config(Some(mtu_config));
    transport_config
}

/// A UDP socket that does not serve connections yet.
pub(super) struct BoundQuicListener {
    address: SocketAddr,
    socket: std::net::UdpSocket,
}

impl BoundQuicListener {
    /// # Errors
    ///
    /// Returns the error of creating or binding the socket.
    pub(super) fn bind(address: SocketAddr) -> io::Result<Self> {
        let socket = bind_udp_socket(address)?;
        Ok(Self { address, socket })
    }

    pub(super) const fn address(&self) -> SocketAddr {
        self.address
    }
}

/// What the endpoints of a listener share with its handle.
#[derive(Clone, Default)]
struct QuicListenerState {
    cancel_token: CancellationToken,
    /// Whether new connections are refused.
    is_refusing: Arc<AtomicBool>,
    /// The open connections. It is closed, so that waiting for it ends when
    /// there are none.
    connections: TaskTracker,
}

/// A running listener. Dropping it stops its endpoints once their connections
/// have ended.
#[derive(Default)]
pub(super) struct QuicListenerHandle(QuicListenerState);

impl QuicListenerHandle {
    /// Starts one quinn endpoint for `bound` on every primary runtime thread,
    /// and waits until all of them are set up.
    ///
    /// # Errors
    ///
    /// Returns the first error of setting up an endpoint on a primary thread.
    /// No endpoint is left then, as one that is missing on a thread would lose
    /// the connections that are routed to it.
    pub(super) fn start(
        bound: &BoundQuicListener,
        held_port: &Arc<HeldPort>,
        config: &ConfigArcSwap,
        runtime: &Runtime,
    ) -> io::Result<Self> {
        let listener = Self::default();
        listener.0.connections.close();
        start_endpoints(bound, held_port, config, &listener.0, runtime)?;
        ferric_core::log_info!("HTTP/3 server listening on {}", bound.address);
        Ok(listener)
    }

    fn refuse_connections(&self, is_refusing: bool) {
        self.0.is_refusing.store(is_refusing, Ordering::Relaxed);
    }
}

impl Drop for QuicListenerHandle {
    fn drop(&mut self) {
        self.0.cancel_token.cancel();
    }
}

#[derive(Default)]
enum Http3Phase {
    #[default]
    Stopped,
    Serving(Arc<QuicListenerHandle>),
    /// HTTP/3 is off, but connections are open. They need the UDP sockets, and a
    /// second listener on the port would get their datagrams.
    Draining(Arc<QuicListenerHandle>),
}

/// HTTP/3 on one address and port, which reloads turn on and off while the port
/// serves TCP.
#[derive(Default)]
pub(super) struct Http3Port {
    phase: ArcSwap<Http3Phase>,
}

impl Http3Port {
    pub(super) fn is_serving(&self) -> bool {
        matches!(**self.phase.load(), Http3Phase::Serving(_))
    }

    pub(super) fn is_stopped(&self) -> bool {
        matches!(**self.phase.load(), Http3Phase::Stopped)
    }

    pub(super) fn serve(&self, listener: QuicListenerHandle) {
        self.phase
            .store(Arc::new(Http3Phase::Serving(Arc::new(listener))));
    }

    /// Turns a listener that has not stopped on or off.
    pub(super) fn set_enabled(&self, enabled: bool) {
        self.phase.rcu(|phase| match &**phase {
            Http3Phase::Serving(listener) if !enabled => {
                listener.refuse_connections(true);
                Arc::new(Http3Phase::Draining(Arc::clone(listener)))
            }
            Http3Phase::Draining(listener) if enabled => {
                listener.refuse_connections(false);
                Arc::new(Http3Phase::Serving(Arc::clone(listener)))
            }
            Http3Phase::Stopped | Http3Phase::Serving(_) | Http3Phase::Draining(_) => {
                Arc::clone(phase)
            }
        });
    }

    /// Stops a listener that is off once its connections have ended, unless it
    /// is turned on before.
    pub(super) async fn stop_when_drained(self: Arc<Self>) {
        let phase = self.phase.load_full();
        let Http3Phase::Draining(listener) = &*phase else {
            return;
        };
        listener.0.connections.wait().await;
        self.phase
            .compare_and_swap(&phase, Arc::new(Http3Phase::Stopped));
    }

    /// Stops the listener. Its open connections go on until a reload signal.
    pub(super) fn stop(&self) {
        self.phase.store(Arc::new(Http3Phase::Stopped));
    }
}

/// Fans the socket of `bound` out to one independent quinn endpoint per primary
/// (per-CPU) thread. [`QuinnMTRuntime`] routes each datagram to the endpoint
/// that owns the connection.
///
/// # Errors
///
/// Returns the first error of setting up an endpoint.
fn start_endpoints(
    bound: &BoundQuicListener,
    held_port: &Arc<HeldPort>,
    config: &ConfigArcSwap,
    listener: &QuicListenerState,
    runtime: &Runtime,
) -> io::Result<()> {
    let address = bound.address;
    // One endpoint is pinned to each primary thread, so the number of endpoints
    // must match the thread count.
    let endpoints = quinn_mt_endpoints(runtime.primary_thread_count());
    let (outcome_tx, outcomes) = mpsc::channel::<io::Result<()>>();

    for (primary_thread, endpoint) in runtime.primary_threads().zip(endpoints) {
        let udp_socket = bound.socket.try_clone().map_err(|error| {
            io::Error::other(format!(
                "Failed to clone UDP socket for HTTP/3 endpoint {}: {error}",
                primary_thread.index()
            ))
        })?;
        let quinn_runtime = Arc::new(QuinnMTRuntime::new(zincio_quinn::ZincioRuntime, endpoint));
        let config = config.clone();
        let listener = listener.clone();
        let held_port = Arc::clone(held_port);
        let outcome_tx = outcome_tx.clone();

        primary_thread.spawn(move || {
            let config = config.clone();
            let listener = listener.clone();
            let held_port = Arc::clone(&held_port);
            let outcome_tx = outcome_tx.clone();
            let udp_socket = udp_socket.try_clone();
            let quinn_runtime = quinn_runtime.clone();
            Box::pin(async move {
                // The endpoint registers its socket with the runtime of
                // the thread that polls this future, so it is built here.
                let endpoint = udp_socket
                    .map_err(|err| io::Error::other(format!("Cannot listen to HTTP/3 port: {err}")))
                    .and_then(|udp_socket| build_endpoint(udp_socket, quinn_runtime));
                // Nobody waits any more after the error of another endpoint.
                match endpoint {
                    Ok(endpoint) => {
                        let _start_has_failed = outcome_tx.send(Ok(()));
                        // `start` would wait for a thread that has ended as long as this lives.
                        drop(outcome_tx);
                        run_endpoint(held_port, endpoint, config, listener, address).await;
                    }
                    Err(error) => {
                        let _start_has_failed = outcome_tx.send(Err(error));
                    }
                }
            })
        });
    }

    // A thread that has ended drops its sender without an outcome.
    drop(outcome_tx);
    for _ in runtime.primary_threads() {
        outcomes.recv().map_err(|_| {
            io::Error::other("a primary runtime thread ended before its HTTP/3 endpoint started")
        })??;
    }
    Ok(())
}

/// Builds the quinn endpoint of one primary thread on `udp_socket`. Its
/// default server configuration has no certificate; connections are
/// accepted with the configuration chosen per local IP.
fn build_endpoint(
    udp_socket: std::net::UdpSocket,
    quinn_runtime: Arc<QuinnMTRuntime<zincio_quinn::ZincioRuntime>>,
) -> io::Result<quinn::Endpoint> {
    let tls = tls_without_certificate()
        .map_err(|error| io::Error::other(format!("Failed to create the TLS config: {error}")))?;
    let server_config = quic_server_config(Arc::new(tls));

    let mut endpoint_config = quinn::EndpointConfig::default();
    endpoint_config
        .max_udp_payload_size(MAX_UDP_PAYLOAD)
        .map_err(io::Error::other)?;
    let cid_runtime = Arc::clone(&quinn_runtime);
    endpoint_config.cid_generator(move || Box::new(cid_runtime.cid_generator()));

    quinn::Endpoint::new(
        endpoint_config,
        Some(server_config),
        udp_socket,
        quinn_runtime,
    )
    .map_err(|err| io::Error::other(format!("Cannot listen to HTTP/3 port: {err}")))
}

/// Accepts connections on one endpoint until the listener is cancelled or the
/// server stops, then waits for the endpoint's connections to close. Parameters are dropped in
/// reverse order, so `_held_port` outlives the socket.
#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
)]
#[inline]
async fn run_endpoint(
    _held_port: Arc<HeldPort>,
    endpoint: quinn::Endpoint,
    config: ConfigArcSwap,
    listener: QuicListenerState,
    address: SocketAddr,
) {
    let _client_work = ClientWork::begin();
    while let Some(incoming) = tokio::select! {
        // A server that stops lets no client in, however late this starts.
        biased;
        () = shutdown_requested() => None,
        () = listener.cancel_token.cancelled() => None,
        incoming = endpoint.accept() => incoming,
    } {
        if listener.is_refusing.load(Ordering::Relaxed) {
            incoming.refuse();
            continue;
        }
        let open_connection = listener.connections.token();
        let server_config = config.load_full();
        let Some(quic_resolver) = server_config.quic_tls_resolver.clone() else {
            incoming.refuse();
            continue;
        };
        let client_work = ClientWork::begin();
        zincio::spawn_detached(async move {
            let _client_work = client_work;
            let _open_connection = open_connection;
            let _conn_guard = ConnectionCountGuard::new();
            serve_quic_connection(incoming, server_config, &quic_resolver, address).await;
        });
    }

    let closed_by_stop = async {
        shutdown_requested().await;
        let refuse_connections = async {
            while let Some(incoming) = endpoint.accept().await {
                incoming.refuse();
            }
        };
        tokio::select! {
            () = refuse_connections => {}
            () = listener.connections.wait() => {}
        }
        endpoint.close(H3_NO_ERROR, b"the server stops");
        zincio::time::sleep(CLOSE_GRACE).await;
    };
    tokio::select! {
        () = endpoint.wait_idle() => {}
        () = closed_by_stop => {}
    }
}

/// Completes the QUIC handshake of one incoming connection and serves it
/// as HTTP/3.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve_quic_connection(
    incoming: Incoming,
    server_config: Arc<super::common::HttpServerConfig>,
    quic_resolver: &QuicTlsResolver,
    address: SocketAddr,
) {
    let local_ip = incoming.local_ip().unwrap_or_else(|| address.ip());
    let local_addr = SocketAddr::new(local_ip, address.port());

    let conn_addr = ConnectionAddr::Quic {
        remote_address: incoming.remote_address(),
        local_address: local_addr,
    };
    let ip_observability = resolve_observability_sink(
        &server_config.observability_resolver,
        Some(local_addr.ip()),
        None,
        &CompositeEventSink::with_sampler(
            vec![],
            Some(TraceSampler::new(&server_config.trace_sampling)),
        ),
    );

    let setup = ConnectionSetup::start(server_config.connection_setup_timeout);
    let tls_config = quic_resolver.resolve(local_ip);
    let (connection, handshake) = match accept_quic(incoming, tls_config, &setup).await {
        Ok(accepted) => accepted,
        Err(FailedHandshake { server_name, error }) => {
            let hinted_hostname = server_name.as_deref().and_then(normalize_host_for_lookup);
            let observability = resolve_observability_sink(
                &server_config.observability_resolver,
                Some(local_addr.ip()),
                hinted_hostname.as_deref(),
                &ip_observability,
            );
            report_failed_handshake(&observability, &conn_addr, &error);
            return;
        }
    };

    let peer_identity = connection.peer_identity().and_then(|data| {
        data.downcast_ref::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            .filter(|v| !v.is_empty())
            .cloned()
    });
    let hinted_hostname = handshake
        .server_name
        .as_deref()
        .and_then(normalize_host_for_lookup);

    let tls_observability = resolve_observability_sink(
        &server_config.observability_resolver,
        Some(local_addr.ip()),
        hinted_hostname.as_deref(),
        &ip_observability,
    );
    let connection_options = resolve_http_connection_options(
        &server_config.http_connection_options_resolver,
        Some(local_addr.ip()),
        hinted_hostname.as_deref(),
    );
    let http_connection = HttpConnection {
        conn_addr,
        server_config,
        hinted_hostname,
        security: ConnectionSecurity::Tls {
            server_name: handshake.server_name,
            client_auth: handshake.client_auth,
            peer_identity,
            params: None,
        },
        connection_options,
        connection_observability: tls_observability,
        http3: None,
    };
    handle_http3_connection(connection, http_connection).await;
}

struct FailedHandshake {
    /// The SNI hostname, if a host has a certificate for it.
    server_name: Option<String>,
    error: io::Error,
}

/// Completes the QUIC handshake of one incoming connection.
///
/// # Errors
///
/// Returns an error when the client goes away, takes longer than `setup`
/// allows, or cannot agree with the server.
#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
)]
async fn accept_quic(
    incoming: Incoming,
    server_config: Arc<quinn::ServerConfig>,
    setup: &ConnectionSetup,
) -> Result<(quinn::Connection, HostHandshake), FailedHandshake> {
    let unnamed = |error| FailedHandshake {
        server_name: None,
        error,
    };
    let mut connecting = incoming
        .accept_with(server_config)
        .map_err(|error| unnamed(error.into()))?;
    let handshake = async {
        let data = connecting.handshake_data().await?;
        data.downcast::<HostHandshake>()
            .map_err(|_| io::Error::other("the handshake was not done by a host"))
    };
    let handshake = *setup.run(handshake).await.map_err(unnamed)?;
    let connection = async { Ok(connecting.await?) };
    match setup.run(connection).await {
        Ok(connection) => Ok((connection, handshake)),
        Err(error) => Err(FailedHandshake {
            server_name: handshake.server_name,
            error,
        }),
    }
}

fn report_failed_handshake(
    observability: &CompositeEventSink,
    conn_addr: &ConnectionAddr,
    error: &io::Error,
) {
    let client = match conn_addr {
        ConnectionAddr::Tcp { remote_address, .. }
        | ConnectionAddr::Quic { remote_address, .. } => {
            let client_ip = remote_address.ip().to_canonical();
            format!(" (client: {client_ip}:{})", remote_address.port())
        }
        ConnectionAddr::Unix { .. } => String::new(),
    };
    emit_error(
        observability,
        format!("Failed to accept HTTP/3 connection{client}: {error}"),
        connection_error_attrs(conn_addr, error, "quic_accept_error"),
    );
    emit_connection_error_metric(observability, Transport::Quic, "http3_accept");
}

#[inline]
fn bind_udp_socket(address: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let listener_socket2 = socket2::Socket::new(
        if address.is_ipv6() {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        },
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;

    // The address is not reused: two sockets would share the datagrams.
    super::tcp::accept_ipv4(&listener_socket2, address);

    listener_socket2.bind(&address.into())?;

    Ok(listener_socket2.into())
}

#[inline]
fn build_http3_options(connection_options: &HttpConnectionOptions) -> Http3Options {
    let mut options = Http3Options::default();
    if let Some(qpack_max_table_capacity) = connection_options.h3.qpack_max_table_capacity {
        options = options.qpack_max_table_capacity(qpack_max_table_capacity);
    }
    if let Some(qpack_blocked_streams) = connection_options.h3.qpack_blocked_streams {
        options = options.qpack_blocked_streams(qpack_blocked_streams);
    }
    if let Some(max_field_section_size) = connection_options.h3.max_field_section_size {
        options = options.max_field_section_size(Some(max_field_section_size));
    }
    options
        .enable_connect_protocol(connection_options.h3.enable_connect_protocol)
        .webtransport(connection_options.h3.webtransport)
}

/// Serves HTTP/3 on an established QUIC connection until it ends.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn handle_http3_connection(conn: quinn::Connection, connection: HttpConnection) {
    let (handler_state, driver) = connection.into_parts();
    let graceful_shutdown = handler_state.graceful_shutdown.clone();
    let stream_error_observability = handler_state.connection_observability.clone();
    let stream_error_addr = driver.conn_addr.clone();
    let connection_future = Http3::new(
        zincio_http::quinn::Connection::new(conn.clone()),
        build_http3_options(&driver.connection_options),
    )
    .graceful_shutdown_token(graceful_shutdown.clone())
    .stream_error_callback(move |error: std::io::Error| {
        report_transport_error(
            &stream_error_observability,
            &stream_error_addr,
            &error,
            "HTTP/3",
            TransportErrorKind::Stream,
        );
    })
    .handle(build_request_handler(handler_state.clone()));
    let connection_future = async {
        let mut connection_future = std::pin::pin!(connection_future);
        tokio::select! {
            biased;
            result = &mut connection_future => result,
            () = abort_grace_over() => {
                // A stream that is dropped before this would look complete to the client.
                conn.close(H3_NO_ERROR, b"the server stops");
                Ok(())
            }
        }
    };
    Box::pin(driver.run(
        connection_future,
        &graceful_shutdown,
        &handler_state.connection_observability,
        "HTTP/3",
    ))
    .await;
}

#[cfg(test)]
mod tests {
    use parking_lot::Mutex;
    use rustls::server::{ClientHello, ResolvesServerCert};
    use rustls::sign::CertifiedKey;

    use super::*;
    use crate::server::quic_tls::QuicHost;

    /// A host whose certificate comes from `cert_resolver`.
    fn host(cert_resolver: Arc<dyn ResolvesServerCert>) -> Arc<QuicHost> {
        let tls = ferric_tls::builder::server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(cert_resolver);
        let host = QuicHost::new(
            &tls,
            &ferric_core::config::ServerConfigurationBlock::default(),
            Arc::default(),
            None,
        );
        Arc::new(host.unwrap())
    }

    /// Records that it was asked for a certificate, and has none.
    #[derive(Debug)]
    struct Recorder(&'static str, Arc<Mutex<Option<&'static str>>>);

    impl ResolvesServerCert for Recorder {
        fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            *self.1.lock() = Some(self.0);
            None
        }
    }

    // Requirement: HTTP/3 uses the certificate of the host block that serves
    // the request, like TLS over TCP. An address with a block of its own still
    // serves the hostnames that are not tied to an address.
    #[tokio::test]
    async fn certificate_is_chosen_by_local_ip_and_sni() {
        let used = Arc::new(Mutex::new(None));
        let host = |name| host(Arc::new(Recorder(name, Arc::clone(&used))));
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let mut hosts = QuicHostMap::new();
        hosts.insert(Some(ip), None, host("ip"));
        hosts.insert(Some(ip), Some("both.test"), host("ip and hostname"));
        hosts.insert(None, Some("host.test"), host("hostname"));
        hosts.insert(None, None, host("root"));
        let quic_resolver = QuicTlsResolver::new(hosts, None).unwrap();

        let server = quinn::Endpoint::server(
            quic_server_config(Arc::new(tls_without_certificate().unwrap())),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let mut client_tls = ferric_tls::builder::client_config_builder()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
        )));

        for (local_ip, sni, expected) in [
            ("192.0.2.1", "other.test", "ip"),
            ("::ffff:192.0.2.1", "other.test", "ip"),
            ("192.0.2.1", "both.test", "ip and hostname"),
            ("192.0.2.1", "host.test", "hostname"),
            ("192.0.2.2", "host.test", "hostname"),
            ("192.0.2.2", "both.test", "root"),
        ] {
            let connecting = client.connect(server.local_addr().unwrap(), sni).unwrap();
            let (client_result, server_result) = tokio::join!(connecting, async {
                let incoming = server.accept().await.unwrap();
                let tls_config = quic_resolver.resolve(local_ip.parse().unwrap());
                incoming.accept_with(tls_config).unwrap().await
            });
            assert!(client_result.is_err() && server_result.is_err());
            assert_eq!(used.lock().take(), Some(expected), "{local_ip} {sni}");
        }
    }

    // Requirement: `start` returns the error of an endpoint that cannot be set
    // up, however late it comes. Dropping the handle stops the endpoints. The
    // control is the same without the socket that is not a UDP one.
    #[cfg(unix)]
    #[test]
    fn an_endpoint_that_cannot_be_set_up_fails_the_start() {
        use ferric_core::loader::ModuleLoader as _;
        use std::net::UdpSocket;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixDatagram;
        use std::time::{Duration, Instant};

        let registry = crate::loader::BasicHttpModuleLoader::default()
            .register_stages(ferric_core::registry::RegistryBuilder::new())
            .build();
        let module = crate::server::BasicHttpModule::new(
            &registry,
            &[],
            &Arc::default(),
            crate::server::TcpPort::Explicit { port: 443 },
            &[],
            &Arc::default(),
        )
        .unwrap();
        for is_broken in [false, true] {
            let mut runtime =
                Runtime::new(&ferric_core::runtime::RuntimeSettings::default()).unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            let address = socket.local_addr().unwrap();
            let socket = if is_broken {
                drop(socket);
                UdpSocket::from(OwnedFd::from(UnixDatagram::unbound().unwrap()))
            } else {
                socket
            };
            // The endpoints are built after this.
            runtime.spawn_primary_task(|| {
                std::thread::sleep(Duration::from_millis(100));
                Box::pin(async {})
            });

            let bound = BoundQuicListener { address, socket };
            let held_port = Arc::new(HeldPort::new(address.port()));
            let started = QuicListenerHandle::start(&bound, &held_port, &module.config, &runtime);
            drop(bound);

            assert_eq!(started.is_err(), is_broken);
            if let Ok(listener) = started {
                assert!(UdpSocket::bind(address).is_err(), "nothing listens");
                drop(listener);
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            while let Err(error) = UdpSocket::bind(address) {
                assert!(Instant::now() < deadline, "still in use: {error}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// Always answers with the same certificate.
    #[derive(Debug)]
    struct OneCert(Arc<CertifiedKey>);

    impl ResolvesServerCert for OneCert {
        fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    /// Connects a client to a server with a [`QuicTlsResolver`]. Returns the
    /// connection as each of them sees it.
    async fn connect() -> (quinn::Connection, quinn::Connection) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der());
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let certified =
            CertifiedKey::from_der(vec![cert_der.clone()], key.unwrap(), &provider).unwrap();
        let mut hosts = QuicHostMap::new();
        hosts.insert(None, None, host(Arc::new(OneCert(Arc::new(certified)))));
        let quic_resolver = QuicTlsResolver::new(hosts, None).unwrap();
        let server = quinn::Endpoint::server(
            Arc::unwrap_or_clone(quic_resolver.fallback),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut client_tls = ferric_tls::builder::client_config_builder()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut client_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
        ));
        let mut transport = quinn::TransportConfig::default();
        transport.send_window(u64::MAX);
        client_config.transport_config(Arc::new(transport));
        let connecting = client
            .connect_with(client_config, server.local_addr().unwrap(), "localhost")
            .unwrap();
        tokio::join!(async { connecting.await.unwrap() }, async {
            server.accept().await.unwrap().await.unwrap()
        })
    }

    // Requirement: what each request can have waiting to be read is limited,
    // and requests that use all of it leave room for the last one that the
    // client may open.
    #[tokio::test]
    async fn unread_requests_leave_room_for_another() {
        let short = std::time::Duration::from_millis(200);
        let long = std::time::Duration::from_secs(10);
        let (connection, _server_connection) = connect().await;

        let data = vec![0; STREAM_RECEIVE_WINDOW as usize];
        // Keeps the streams open.
        let mut streams = Vec::new();
        for number in 1..=MAX_REQUESTS {
            let (mut stream, receive) = connection.open_bi().await.unwrap();
            tokio::time::timeout(long, stream.write_all(&data))
                .await
                .unwrap_or_else(|_| panic!("no room for request {number}"))
                .unwrap();
            streams.push((stream, receive));
        }
        let (stream, _) = &mut streams[0];
        let more = tokio::time::timeout(short, stream.write(b"x")).await;
        assert!(more.is_err(), "a request over its limit");
        let more = tokio::time::timeout(short, connection.open_bi()).await;
        assert!(more.is_err(), "a request over the limit of requests");
    }

    // Requirement: accepted connections use BBR, and look for an MTU of up to
    // 4096 bytes, whatever the endpoint has as its default.
    #[tokio::test]
    async fn accepted_connections_have_the_transport_settings() {
        let (_connection, server_connection) = connect().await;
        let congestion = server_connection.congestion_state().into_any();
        assert!(congestion.is::<quinn::congestion::Bbr>());

        let config = quic_server_config(Arc::new(tls_without_certificate().unwrap()));
        let transport = format!("{:?}", config.transport);
        assert!(transport.contains("upper_bound: 4096"), "{transport}");
    }
}
