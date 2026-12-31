use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use ferric_core::shutdown::shutdown_requested;
use ferric_observability::{
    CompositeEventSink, Event, LevelGuard, LogAttributeValue, Measurement, MetricAttributeValue,
    MetricEvent, UnsignedOrFloat,
};
use ferric_tls::TlsConnectionParams;
use ferric_tls::observability::{EchOutcome, HandshakeResult};
use tokio_util::sync::CancellationToken;
use zincio_http::{Http1, Http1Options, Http2, Http2Options, HttpProtocol, RequestRejection};

use crate::handler::{ConnectionSecurity, RejectedConnection, bad_request_handler};

use super::common::{
    HttpConnectionOptions, HttpServerConfig, RequestHandlerFuture, RequestHandlerState,
    SETUP_GRACE_AT_STOP, build_request_handler, emit_error, resolve_host_control_plane_metadata,
    resolve_host_control_plane_span_links,
};
use super::fair_io::{FairIo, Socket};
use super::quic::Http3Port;
use crate::client_auth::ClientAuthPolicy;

// Backlog size of -1 is supported on macOS, *BSD and Windows (Winsock)
#[cfg(any(
    windows,
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
pub(super) const DEFAULT_SOCKET_BACKLOG: i32 = -1;
#[cfg(not(any(
    windows,
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
pub(super) const DEFAULT_SOCKET_BACKLOG: i32 = 4096;

/// The transport a connection arrived on, with its endpoints.
#[derive(Clone, Debug)]
pub(super) enum ConnectionAddr {
    Tcp {
        remote_address: SocketAddr,
        local_address: SocketAddr,
    },
    Quic {
        remote_address: SocketAddr,
        local_address: SocketAddr,
    },
    #[cfg_attr(
        not(any(unix, test)),
        expect(
            dead_code,
            reason = "only the Unix listener creates Unix socket connections"
        )
    )]
    Unix { unix_socket_path: PathBuf },
}

impl ConnectionAddr {
    pub(super) const fn local_ip(&self) -> Option<std::net::IpAddr> {
        match self {
            Self::Tcp { local_address, .. } | Self::Quic { local_address, .. } => {
                Some(local_address.ip())
            }
            Self::Unix { .. } => None,
        }
    }

    const fn transport(&self) -> Transport {
        match self {
            Self::Tcp { .. } => Transport::Tcp,
            Self::Quic { .. } => Transport::Quic,
            Self::Unix { .. } => Transport::Unix,
        }
    }
}

#[inline]
pub(super) fn emit_connection_error_metric(
    observability: &CompositeEventSink,
    transport: Transport,
    stage: &'static str,
) {
    observability.emit(Event::Metric(MetricEvent {
        name: "ferric.http.server.connection_errors",
        attributes: vec![
            (
                "network.transport",
                MetricAttributeValue::StaticStr(transport.as_str()),
            ),
            (
                "ferric.connection.stage",
                MetricAttributeValue::StaticStr(stage),
            ),
        ],
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some("{error}"),
        description: Some("Number of connection lifecycle errors by transport and stage."),
        trace_context: None,
    }));
}

/// How long an HTTP/1 client may pause in the middle of a request body.
const HTTP1_BODY_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// How long an HTTP/1 client may take nothing of a response. The kernel takes nothing for a while
/// if a slow client has much to catch up with, so this is longer.
const HTTP1_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(5);

/// How long a request may still take after its HTTP/1 client has stopped sending. Most such clients
/// have left, but some wait for the response.
const HTTP1_CLIENT_END_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

#[inline]
fn build_http1_options(connection_options: &HttpConnectionOptions) -> Http1Options {
    Http1Options::default()
        .enable_early_hints(connection_options.h1_enable_early_hints)
        .body_read_timeout(Some(HTTP1_BODY_READ_TIMEOUT))
        .write_timeout(Some(HTTP1_WRITE_TIMEOUT))
        .client_end_timeout(Some(HTTP1_CLIENT_END_TIMEOUT))
}

#[inline]
fn build_http2_options(connection_options: &HttpConnectionOptions) -> Http2Options {
    let mut options = Http2Options::default();
    if let Some(initial_window_size) = connection_options.h2.initial_window_size {
        options = options.initial_stream_window_size(initial_window_size);
    }
    if let Some(max_frame_size) = connection_options.h2.max_frame_size {
        options = options.max_frame_size(max_frame_size);
    }
    if let Some(max_concurrent_streams) = connection_options.h2.max_concurrent_streams {
        options = options.max_concurrent_streams(max_concurrent_streams);
    }
    if let Some(max_header_list_size) = connection_options.h2.max_header_list_size {
        options = options.max_header_list_size(max_header_list_size);
    }
    options = options.enable_connect_protocol(connection_options.h2.enable_connect_protocol);
    options
}

#[inline]
fn build_bad_request_handler(
    state: std::rc::Rc<RequestHandlerState>,
) -> impl Fn(RequestRejection) -> RequestHandlerFuture {
    move |rejection| {
        let state = std::rc::Rc::clone(&state);
        Box::pin(async move {
            let request_observability = state.connection_observability.clone();
            Ok(bad_request_handler(
                rejection,
                RejectedConnection {
                    local_address: state.local_address,
                    remote_address: state.remote_address,
                    unix_socket_path: state.unix_socket_path.clone(),
                    error_pipeline: &state.error_pipeline,
                    events: request_observability,
                    control_plane_metadata: state.host_control_plane_metadata.clone(),
                    control_plane_span_links: state.host_control_plane_span_links.clone(),
                },
            )
            .await)
        })
    }
}

/// What a completed TLS handshake negotiated.
pub(super) struct NegotiatedTls {
    server_name: Option<String>,
    client_auth: Arc<ClientAuthPolicy>,
    /// The client certificate chain, when the client sent one.
    pub(super) peer_identity: Option<Vec<rustls::pki_types::CertificateDer<'static>>>,
    /// Whether ALPN selected HTTP/2.
    pub(super) http2: bool,
    pub(super) params: TlsConnectionParams,
    /// `None` if Encrypted Client Hello is off.
    ech: Option<EchOutcome>,
}

/// A failed TLS handshake, to log and count.
pub(super) struct HandshakeFailure<'a> {
    pub(super) observability: &'a CompositeEventSink,
    pub(super) transport: Transport,
    pub(super) message: String,
    pub(super) attrs: Vec<(&'static str, LogAttributeValue)>,
    /// The SNI hostname.
    pub(super) server_name: Option<&'a str>,
    pub(super) duration: std::time::Duration,
}

/// Whether a handshake failed because the server has no usable certificate.
///
/// rustls 0.23 reports this only as `General`. In a server, this variant has
/// nothing but errors of the server's own configuration.
fn is_server_fault(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .and_then(|error| error.downcast_ref::<rustls::Error>())
        .is_some_and(|error| matches!(error, rustls::Error::General(_)))
}

/// Logs a failed TLS handshake and records the error and handshake metrics.
/// When the server is at fault, the resolver's background error (for example a
/// failed certificate fetch) is added as the possible cause.
pub(super) fn report_handshake_failure(
    mut failure: HandshakeFailure<'_>,
    error: &std::io::Error,
    resolver: &dyn ferric_tls::TlsResolver,
) {
    if is_server_fault(error)
        && let Some(possible_cause) = resolver.get_tls_background_error(failure.server_name)
    {
        failure.message.push_str("\nPossible cause: ");
        failure.message.push_str(&possible_cause);
        failure.attrs.push((
            "ferric.error.possible_cause",
            LogAttributeValue::String(possible_cause),
        ));
    }
    let observability = failure.observability;
    let host = failure.server_name.unwrap_or("_global");
    emit_error(observability, failure.message, failure.attrs);
    emit_connection_error_metric(observability, failure.transport, "tls_handshake");
    ferric_tls::observability::emit_handshake_duration(
        observability,
        host,
        failure.duration,
        "unknown",
        "unknown",
        HandshakeResult::Error,
    );
    ferric_tls::observability::emit_handshake_total(
        observability,
        host,
        HandshakeResult::Error,
        None,
    );
}

/// Counts a TLS connection as active until it is dropped.
#[must_use = "the connection counts as active only until this is dropped"]
pub(super) struct ActiveTlsConnection {
    _level: LevelGuard,
}

impl ActiveTlsConnection {
    fn new(observability: &CompositeEventSink, host: &str) -> Self {
        Self {
            _level: ferric_tls::observability::hold_active_connection(observability, host),
        }
    }
}

/// Records a completed handshake and counts the connection as active.
pub(super) fn record_handshake_success(
    observability: &CompositeEventSink,
    host: &str,
    duration: std::time::Duration,
    negotiated: &NegotiatedTls,
) -> ActiveTlsConnection {
    ferric_tls::observability::emit_handshake_duration(
        observability,
        host,
        duration,
        &negotiated.params.protocol_version,
        &negotiated.params.cipher_suite,
        HandshakeResult::Success,
    );
    ferric_tls::observability::emit_handshake_total(
        observability,
        host,
        HandshakeResult::Success,
        negotiated.ech,
    );
    ActiveTlsConnection::new(observability, host)
}

impl NegotiatedTls {
    /// `client_auth` is the policy that the handshake was done with, and `has_ech` tells
    /// whether Encrypted Client Hello is on.
    pub(super) fn from_connection(
        connection: &rustls::ServerConnection,
        client_auth: &Arc<ClientAuthPolicy>,
        has_ech: bool,
    ) -> Self {
        Self {
            server_name: connection.server_name().map(ToOwned::to_owned),
            client_auth: Arc::clone(client_auth),
            ech: has_ech.then(|| connection.ech_status().into()),
            peer_identity: connection
                .peer_certificates()
                .filter(|c| !c.is_empty())
                .map(<[rustls::pki_types::CertificateDer<'_>]>::to_vec),
            http2: connection.alpn_protocol() == Some(b"h2".as_slice()),
            params: TlsConnectionParams {
                protocol_version: connection
                    .protocol_version()
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .replace('_', "."),
                cipher_suite: connection
                    .negotiated_cipher_suite()
                    .map(|cs| cs.suite())
                    .and_then(|cs| cs.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
            },
        }
    }
}

impl From<NegotiatedTls> for ConnectionSecurity {
    fn from(negotiated: NegotiatedTls) -> Self {
        Self::Tls {
            server_name: negotiated.server_name,
            client_auth: negotiated.client_auth,
            peer_identity: negotiated.peer_identity,
            params: Some(negotiated.params),
        }
    }
}

/// An accepted connection, after any PROXY header and TLS handshake, and
/// everything it is served with.
pub(super) struct HttpConnection {
    pub conn_addr: ConnectionAddr,
    /// The server configuration current when the connection was accepted.
    pub server_config: Arc<HttpServerConfig>,
    /// Hostname from TLS SNI, normalized for lookups.
    pub hinted_hostname: Option<String>,
    pub security: ConnectionSecurity,
    pub connection_options: HttpConnectionOptions,
    pub connection_observability: CompositeEventSink,
    /// Whose HTTP/3 the responses advertise, if any.
    pub http3: Option<Arc<Http3Port>>,
}

#[derive(Clone, Copy)]
pub(super) enum Transport {
    Tcp,
    Unix,
    Quic,
}

impl Transport {
    /// The `network.transport` metric attribute.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Unix => "unix",
            Self::Quic => "quic",
        }
    }

    /// The `error.type` log attribute for a connection or stream (`kind`)
    /// error.
    const fn error_type(self, kind: TransportErrorKind) -> &'static str {
        match (self, kind) {
            (Self::Tcp, TransportErrorKind::Stream) => "tcp_stream_error",
            (Self::Unix, TransportErrorKind::Stream) => "unix_stream_error",
            (Self::Quic, TransportErrorKind::Stream) => "quic_stream_error",
            (Self::Tcp, TransportErrorKind::Connection) => "tcp_connection_error",
            (Self::Unix, TransportErrorKind::Connection) => "unix_connection_error",
            (Self::Quic, TransportErrorKind::Connection) => "quic_connection_error",
        }
    }
}

/// Whether an error ended the whole connection or one stream of it.
#[derive(Clone, Copy)]
pub(super) enum TransportErrorKind {
    Connection,
    Stream,
}

impl TransportErrorKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Connection => "connection",
            Self::Stream => "stream",
        }
    }
}

/// How long a client has after a reload to send the first request of a
/// connection that it opened before.
const FIRST_REQUEST_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Tells the connections of a configuration that a reload has replaced it, or
/// has removed their listener.
#[derive(Default)]
pub(super) struct ReloadSignal {
    token: CancellationToken,
    /// When a connection without a request has to end. Set before `token` is
    /// cancelled.
    first_request_deadline: OnceLock<Instant>,
}

impl ReloadSignal {
    pub(super) fn send(&self) {
        self.first_request_deadline
            .get_or_init(|| Instant::now() + FIRST_REQUEST_GRACE);
        self.token.cancel();
    }

    pub(super) fn is_sent(&self) -> bool {
        self.token.is_cancelled()
    }

    /// Whether the time for a first request is over.
    fn is_grace_over(&self) -> bool {
        self.first_request_deadline
            .get()
            .is_some_and(|deadline| *deadline <= Instant::now())
    }

    /// Waits for the reload and returns the deadline for a first request.
    async fn received(&self) -> Instant {
        self.token.cancelled().await;
        *self.first_request_deadline.get_or_init(Instant::now)
    }
}

/// What drives a connection once its request handler state is built.
pub(super) struct ConnectionDriver {
    pub(super) conn_addr: ConnectionAddr,
    pub(super) connection_options: HttpConnectionOptions,
    reload: Arc<ReloadSignal>,
    request_received: CancellationToken,
    /// Set if the protocol can announce its last response while the client may still send a
    /// request ([`Http1::last_response_token`]).
    last_response: Option<CancellationToken>,
}

impl HttpConnection {
    /// Splits the connection into the shared request handler state and what
    /// drives the connection.
    pub(super) fn into_parts(self) -> (std::rc::Rc<RequestHandlerState>, ConnectionDriver) {
        let Self {
            conn_addr,
            server_config,
            hinted_hostname,
            security,
            connection_options,
            connection_observability,
            http3,
        } = self;
        let (local_address, remote_address, unix_socket_path) = match &conn_addr {
            ConnectionAddr::Tcp {
                remote_address,
                local_address,
            }
            | ConnectionAddr::Quic {
                remote_address,
                local_address,
            } => (Some(*local_address), Some(*remote_address), None),
            ConnectionAddr::Unix { unix_socket_path } => {
                (None, None, Some(unix_socket_path.clone()))
            }
        };
        let observability_resolver = Arc::clone(&server_config.observability_resolver);
        let host_control_plane_metadata = resolve_host_control_plane_metadata(
            &observability_resolver,
            conn_addr.local_ip(),
            hinted_hostname.as_deref(),
        );
        let host_control_plane_span_links = resolve_host_control_plane_span_links(
            &observability_resolver,
            conn_addr.local_ip(),
            hinted_hostname.as_deref(),
        );
        let connection_trace_sampler = connection_observability.trace_sampler().cloned();
        let request_received = CancellationToken::new();
        let state = std::rc::Rc::new(RequestHandlerState {
            pipeline: Arc::clone(&server_config.pipeline),
            file_pipeline: Arc::clone(&server_config.file_pipeline),
            error_pipeline: Arc::clone(&server_config.error_pipeline),
            config_resolver: Arc::clone(&server_config.config_resolver),
            connection_observability,
            observability_resolver,
            trace_settings_resolver: Arc::clone(&server_config.trace_settings_resolver),
            quic_tls_resolver: server_config.quic_tls_resolver.clone(),
            connection_options_resolver: Arc::clone(
                &server_config.http_connection_options_resolver,
            ),
            connection_trace_sampler,
            local_address,
            remote_address,
            unix_socket_path,
            hinted_hostname,
            security,
            before_tls_pipeline: Arc::clone(&server_config.before_tls_pipeline),
            https_redirects: Arc::clone(&server_config.https_redirects),
            listener_port: server_config.port,
            http3,
            timeout_duration: connection_options.timeout,
            host_control_plane_metadata,
            host_control_plane_span_links,
            request_received: request_received.clone(),
            graceful_shutdown: CancellationToken::new(),
            reload: Arc::clone(&server_config.reload),
        });
        let driver = ConnectionDriver {
            conn_addr,
            connection_options,
            reload: Arc::clone(&server_config.reload),
            request_received,
            last_response: None,
        };
        (state, driver)
    }
}

impl ConnectionDriver {
    /// The token for [`Http1::last_response_token`], which a reload cancels.
    fn last_response_token(&mut self) -> CancellationToken {
        self.last_response
            .get_or_insert_with(CancellationToken::new)
            .clone()
    }

    /// Runs the connection until it ends. When the server stops, or a reload replaces the
    /// configuration or removes the listener, the connection is shut down gracefully and
    /// still awaited. A connection that has its first turn too long after a
    /// reload is not served at all. A connection error is logged with `protocol` (such as
    /// `"HTTP/1"`) in the message.
    #[expect(
        clippy::future_not_send,
        reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
    )]
    pub(super) async fn run<F, E>(
        &self,
        connection_future: F,
        graceful_shutdown: &CancellationToken,
        observability: &CompositeEventSink,
        protocol: &str,
    ) where
        F: std::future::Future<Output = Result<(), E>>,
        E: std::fmt::Display,
    {
        // A TLS handshake can end long after the reload. Its client must not get
        // a response under the access rules of the previous configuration.
        if self.reload.is_grace_over() {
            return;
        }
        let mut connection_future = std::pin::pin!(connection_future);
        let connection_result = tokio::select! {
            // An HTTP/2 connection never sends a response that becomes ready
            // together with the shutdown. So it first handles what is ready,
            // and then gets the shutdown, in one poll.
            biased;
            result = &mut connection_future => result,
            () = self.closing() => {
                graceful_shutdown.cancel();
                connection_future.await
            }
        };

        if let Err(error) = connection_result {
            report_transport_error(
                observability,
                &self.conn_addr,
                &error,
                protocol,
                TransportErrorKind::Connection,
            );
        }
    }

    /// Waits until the connection has to end after its requests in progress.
    ///
    /// When the server stops, this is at once, unless the client has not sent any request yet.
    #[expect(
        clippy::future_not_send,
        reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
    )]
    async fn closing(&self) {
        let replaced = async {
            let deadline = self.reload.received().await;
            // A request can be on its way. Its client would get a reset connection,
            // and could not tell this from a server that is down.
            if let Some(last_response) = &self.last_response {
                last_response.cancel();
                zincio::time::sleep_until(deadline).await;
                return;
            }
            tokio::select! {
                () = self.request_received.cancelled() => {}
                () = zincio::time::sleep_until(deadline) => {}
            }
        };
        tokio::select! {
            () = replaced => return,
            () = shutdown_requested() => {}
        }
        if let Some(last_response) = &self.last_response {
            last_response.cancel();
        }
        tokio::select! {
            () = self.request_received.cancelled() => {}
            () = zincio::time::sleep(SETUP_GRACE_AT_STOP) => {}
        }
    }
}

/// Logs an error of a connection or stream (`kind`) with the client or the
/// Unix socket path.
pub(super) fn report_transport_error(
    observability: &CompositeEventSink,
    conn_addr: &ConnectionAddr,
    error: &impl std::fmt::Display,
    protocol: &str,
    kind: TransportErrorKind,
) {
    let error_type = conn_addr.transport().error_type(kind);
    let kind = kind.as_str();
    let error_msg = match conn_addr {
        ConnectionAddr::Tcp { remote_address, .. }
        | ConnectionAddr::Quic { remote_address, .. } => {
            let client_ip = remote_address.ip().to_canonical();
            let client_port = remote_address.port();
            format!("{protocol} {kind} error (client: {client_ip}:{client_port}): {error}")
        }
        ConnectionAddr::Unix { unix_socket_path } => {
            format!(
                "{protocol} {kind} error on unix:{}: {error}",
                unix_socket_path.display()
            )
        }
    };
    emit_error(
        observability,
        error_msg,
        connection_error_attrs(conn_addr, error, error_type),
    );
}

pub(super) fn connection_error_attrs(
    conn_addr: &ConnectionAddr,
    error: &impl std::fmt::Display,
    error_type: &'static str,
) -> Vec<(&'static str, LogAttributeValue)> {
    let mut attrs = vec![
        ("error.type", LogAttributeValue::String(error_type.into())),
        (
            "error.message",
            LogAttributeValue::String(error.to_string()),
        ),
    ];
    match conn_addr {
        ConnectionAddr::Tcp {
            remote_address,
            local_address,
        }
        | ConnectionAddr::Quic {
            remote_address,
            local_address,
        } => {
            attrs.push((
                "client.address",
                LogAttributeValue::String(remote_address.ip().to_canonical().to_string()),
            ));
            attrs.push((
                "client.port",
                LogAttributeValue::I64(i64::from(remote_address.port())),
            ));
            attrs.push((
                "server.address",
                LogAttributeValue::String(local_address.ip().to_canonical().to_string()),
            ));
            attrs.push((
                "server.port",
                LogAttributeValue::I64(i64::from(local_address.port())),
            ));
        }
        ConnectionAddr::Unix { unix_socket_path } => {
            attrs.push((
                "server.address",
                LogAttributeValue::String(unix_socket_path.display().to_string()),
            ));
        }
    }
    attrs
}

/// Serves an HTTP/1.x connection.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
#[inline]
pub(super) async fn handle_http1_connection<S>(socket: S, connection: HttpConnection)
where
    S: Socket + tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    let (handler_state, mut driver) = connection.into_parts();
    let graceful_shutdown = handler_state.graceful_shutdown.clone();
    let socket = FairIo::new(socket);
    let connection_future = Http1::new(socket, build_http1_options(&driver.connection_options))
        .stream_control(FairIo::control())
        .graceful_shutdown_token(graceful_shutdown.clone())
        .last_response_token(driver.last_response_token())
        .handle_with_error_fn(
            build_request_handler(handler_state.clone()),
            build_bad_request_handler(handler_state.clone()),
        );
    driver
        .run(
            connection_future,
            &graceful_shutdown,
            &handler_state.connection_observability,
            "HTTP/1",
        )
        .await;
}

/// Serves an HTTP/1.x connection. This is [`handle_http1_connection`], as only
/// Linux gets zero-copy sending: `sendfile` of `zincio` has not been run on
/// FreeBSD.
#[cfg(not(target_os = "linux"))]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
#[inline]
pub(super) async fn handle_http1_connection_zerocopy<S>(socket: S, connection: HttpConnection)
where
    S: Socket + tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    handle_http1_connection(socket, connection).await;
}

/// Serves an HTTP/1.x connection with zero-copy sending of file bodies.
#[cfg(target_os = "linux")]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
#[inline]
pub(super) async fn handle_http1_connection_zerocopy<S>(socket: S, connection: HttpConnection)
where
    S: Socket
        + tokio::io::AsyncRead
        + tokio::io::AsyncWrite
        + zincio_http::ZerocopyWrite
        + Unpin
        + 'static,
{
    let (handler_state, mut driver) = connection.into_parts();
    let graceful_shutdown = handler_state.graceful_shutdown.clone();
    let socket = FairIo::new(socket);
    let connection_future = Http1::new(socket, build_http1_options(&driver.connection_options))
        .stream_control(FairIo::control())
        .graceful_shutdown_token(graceful_shutdown.clone())
        .last_response_token(driver.last_response_token())
        .zerocopy_by_io()
        .handle_with_error_fn(
            build_request_handler(handler_state.clone()),
            build_bad_request_handler(handler_state.clone()),
        );
    driver
        .run(
            connection_future,
            &graceful_shutdown,
            &handler_state.connection_observability,
            "HTTP/1",
        )
        .await;
}

/// Serves an HTTP/2 connection (over TLS or cleartext).
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
#[inline]
pub(super) async fn handle_http2_connection<S>(socket: S, connection: HttpConnection)
where
    S: Socket + tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    let (handler_state, driver) = connection.into_parts();
    let graceful_shutdown = handler_state.graceful_shutdown.clone();
    let stream_error_observability = handler_state.connection_observability.clone();
    let stream_error_addr = driver.conn_addr.clone();
    let socket = FairIo::new(socket);
    let connection_future = Http2::new(socket, build_http2_options(&driver.connection_options))
        .graceful_shutdown_token(graceful_shutdown.clone())
        .stream_error_callback(move |error: std::io::Error| {
            report_transport_error(
                &stream_error_observability,
                &stream_error_addr,
                &error,
                "HTTP/2",
                TransportErrorKind::Stream,
            );
        })
        .handle_with_error_fn(
            build_request_handler(handler_state.clone()),
            build_bad_request_handler(handler_state.clone()),
        );
    driver
        .run(
            connection_future,
            &graceful_shutdown,
            &handler_state.connection_observability,
            "HTTP/2",
        )
        .await;
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use ferric_observability::{Event, EventSink, LevelStore};

    use super::*;

    fn driver() -> ConnectionDriver {
        ConnectionDriver {
            conn_addr: ConnectionAddr::Tcp {
                remote_address: ([127, 0, 0, 1], 1).into(),
                local_address: ([127, 0, 0, 1], 2).into(),
            },
            connection_options: HttpConnectionOptions::default(),
            reload: Arc::default(),
            request_received: CancellationToken::new(),
            last_response: None,
        }
    }

    // Requirement: the log names a failed certificate fetch when there is no
    // certificate, but not when the client is the one that ended the handshake.
    #[test]
    fn only_a_missing_certificate_is_the_fault_of_the_server() {
        let mut config = ferric_tls::builder::server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(super::super::common::NoCertResolver));
        config.alpn_protocols.clear();
        let mut server = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let client_config = ferric_tls::builder::client_config_builder()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let name = "a.test".try_into().unwrap();
        let mut client = rustls::ClientConnection::new(Arc::new(client_config), name).unwrap();
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        server.read_tls(&mut hello.as_slice()).unwrap();
        let no_certificate = server.process_new_packets().unwrap_err();

        let alert = rustls::Error::AlertReceived(rustls::AlertDescription::BadCertificate);
        for (error, expected) in [(no_certificate, true), (alert, false)] {
            let error = std::io::Error::new(std::io::ErrorKind::InvalidData, error);
            assert_eq!(is_server_fault(&error), expected, "{error}");
        }
        assert!(!is_server_fault(&std::io::ErrorKind::UnexpectedEof.into()));
    }

    #[derive(Default)]
    struct ActiveConnections(Arc<LevelStore>);

    impl EventSink for ActiveConnections {
        fn emit(&self, _event: Event) {}

        fn levels(&self) -> Option<&Arc<LevelStore>> {
            Some(&self.0)
        }
    }

    // Requirement: a connection whose task panics or is dropped does not count as
    // active any more.
    #[test]
    fn a_connection_that_is_dropped_is_not_active() {
        let sink = Arc::new(ActiveConnections::default());
        let active = || -> u64 { sink.0.readings().iter().map(|level| level.amount).sum() };
        let observability = CompositeEventSink::new(vec![sink.clone()]);
        let mut connection = Box::pin(async move {
            let _active = ActiveTlsConnection::new(&observability, "a.test");
            std::future::pending::<()>().await;
        });
        let mut cx = Context::from_waker(Waker::noop());
        assert!(connection.as_mut().poll(&mut cx).is_pending());
        assert_eq!(active(), 1);
        drop(connection);
        assert_eq!(active(), 0);
    }

    // Requirement: a connection that starts after the time for a first request,
    // such as after a slow TLS handshake, is not served by the configuration
    // that the reload has replaced.
    #[test]
    fn a_connection_that_starts_too_late_is_not_served() {
        for is_late in [false, true] {
            let driver = driver();
            if is_late {
                driver
                    .reload
                    .first_request_deadline
                    .set(Instant::now())
                    .unwrap();
            }
            driver.reload.send();
            let mut is_served = false;
            let connection = std::future::poll_fn(|_| {
                is_served = true;
                Poll::Ready(Ok::<_, std::io::Error>(()))
            });
            let events = CompositeEventSink::new(Vec::new());
            let ended =
                std::pin::pin!(driver.run(connection, &CancellationToken::new(), &events, "test"))
                    .poll(&mut Context::from_waker(Waker::noop()));
            assert!(ended.is_ready());
            assert_eq!(is_served, !is_late);
        }
    }

    // Requirement: a response that is ready when the connection has to end is
    // still sent. An HTTP/2 connection loses it if it sees the end first.
    #[test]
    fn a_connection_handles_what_is_ready_before_it_ends() {
        let runtime = zincio::RuntimeBuilder::new().enable_timer(true).build();
        runtime.unwrap().block_on(async {
            // Without a fixed order, one try can succeed by chance.
            for _ in 0..64 {
                let driver = driver();
                driver.reload.send();
                driver.request_received.cancel();
                let graceful_shutdown = CancellationToken::new();
                let mut is_response_sent = false;
                let connection = std::future::poll_fn(|_| {
                    if graceful_shutdown.is_cancelled() {
                        return Poll::Ready(Ok::<_, std::io::Error>(()));
                    }
                    is_response_sent = true;
                    Poll::Pending
                });
                let events = CompositeEventSink::new(Vec::new());
                let served =
                    std::pin::pin!(driver.run(connection, &graceful_shutdown, &events, "test"))
                        .poll(&mut Context::from_waker(Waker::noop()));
                assert!(served.is_ready());
                assert!(is_response_sent);
            }
        });
    }
}
