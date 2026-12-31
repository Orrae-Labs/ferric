use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use arc_swap::ArcSwap;
use ferric_core::admin::ADMIN_METRICS;
use ferric_core::pipeline::Pipeline;
use ferric_core::providers::Provider;
use ferric_core::shutdown::{
    ClientWork, client_work_aborted, is_shutdown_requested, shutdown_requested,
};
use ferric_http::{HttpContext, HttpErrorContext, HttpFileContext, HttpRequest};
use ferric_observability::{
    CompositeEventSink, Event, EventSink, LogAttributeValue, LogEvent, LogLevel,
    ObservabilityContext,
};
use http::Request;
use http_body_util::combinators::UnsyncBoxBody;
use tokio_util::sync::CancellationToken;

use crate::config::{HttpTraceSettings, ThreeStageResolver};
use crate::handler::{
    ConnectionSecurity, RequestHandlerInput, Upload, is_last_of_connection, request_handler,
};
pub(super) use crate::server::HttpServerConfig;
use crate::server::quic::{Http3Port, QuicTlsResolver};
use crate::server::tls_resolve::HostMap;

const LOG_TARGET: &str = "ferric-http-server";
type ResponseBody = UnsyncBoxBody<bytes::Bytes, io::Error>;
pub(super) type RequestHandlerFuture =
    Pin<Box<dyn std::future::Future<Output = Result<http::Response<ResponseBody>, io::Error>>>>;

/// What the request handler closures of one connection share. The values
/// that depend only on the connection are looked up once, when it is set up.
pub(super) struct RequestHandlerState {
    pub pipeline: Arc<Pipeline<HttpContext>>,
    pub file_pipeline: Arc<Pipeline<HttpFileContext>>,
    pub error_pipeline: Arc<Pipeline<HttpErrorContext>>,
    pub config_resolver: Arc<ThreeStageResolver>,
    /// Pre-resolved observability sinks for this connection's IP + SNI hostname.
    pub connection_observability: CompositeEventSink,
    /// Kept for virtual-hosting lookups when request Host header differs from SNI.
    pub observability_resolver: Arc<HostMap<Vec<ObservabilityProviderEntry>>>,
    /// Per-host `http { trace { generate, trust_request }, trace_sampling }` settings.
    ///
    /// Looked up per request (not cached per connection) because virtual hosts
    /// can share one connection.
    pub trace_settings_resolver: Arc<HostMap<Arc<HttpTraceSettings>>>,
    /// Looked up per request, because the hosts of a connection can have
    /// different protocols.
    pub connection_options_resolver: Arc<HostMap<HttpConnectionOptions>>,
    pub quic_tls_resolver: Option<Arc<QuicTlsResolver>>,
    /// Trace sampler already attached to `connection_observability`.
    ///
    /// Compared against the per-host sampler so that requests for the
    /// connection's own host reuse the sink instead of rebuilding it.
    pub connection_trace_sampler: Option<ferric_observability::sampler::TraceSampler>,
    pub local_address: Option<SocketAddr>,
    pub remote_address: Option<SocketAddr>,
    pub unix_socket_path: Option<PathBuf>,
    /// Pre-normalized hostname from TLS SNI (available for per-request Host header overrides).
    pub hinted_hostname: Option<String>,
    pub security: ConnectionSecurity,
    pub before_tls_pipeline: Arc<Pipeline<HttpContext>>,
    pub http3: Option<Arc<Http3Port>>,
    pub https_redirects: Arc<super::HttpsRedirects>,
    pub listener_port: Option<u16>,
    pub timeout_duration: Option<std::time::Duration>,
    /// Host-level control plane metadata (used as fallback for pre-resolution events).
    pub host_control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
    /// Host-level control plane span links (used for pre-resolution events).
    pub host_control_plane_span_links:
        Option<Arc<Vec<ferric_observability::control_plane::SpanLinkConfig>>>,
    /// Cancelled once the connection has received a request.
    pub request_received: CancellationToken,
    /// Ends the connection after the requests in progress.
    pub graceful_shutdown: CancellationToken,
    pub reload: Arc<super::native_sockets::ReloadSignal>,
}

pub(super) type ConfigArcSwap = Arc<ArcSwap<HttpServerConfig>>;

type ObservabilityProviderEntry = (
    Arc<dyn Provider<ObservabilityContext>>,
    Arc<ferric_core::config::ServerConfigurationBlock>,
    Option<Arc<std::collections::BTreeMap<String, String>>>,
    Option<Arc<Vec<ferric_observability::control_plane::SpanLinkConfig>>>,
);

/// A value of the `protocols` directive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ProtocolName {
    H1,
    H2,
    H2c,
    H3,
}

/// The one protocol a listener without TLS speaks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CleartextProtocol {
    Http1,
    Http2,
}

/// The enabled protocols, at least one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct HttpProtocols {
    /// HTTP/1.x here is also offered over TLS.
    cleartext: Option<CleartextProtocol>,
    http2_over_tls: bool,
    http3: bool,
}

/// Why a list of protocols cannot be served.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HttpProtocolsError {
    NoneEnabled,
    H1WithH2c,
}

impl std::fmt::Display for HttpProtocolsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoneEnabled => "http.protocols must enable at least one supported protocol",
            Self::H1WithH2c => {
                "Plaintext HTTP/1.x and HTTP/2 over cleartext are mutually exclusive"
            }
        })
    }
}

impl std::error::Error for HttpProtocolsError {}

impl HttpProtocols {
    /// # Errors
    ///
    /// Returns an error when `enabled` is empty or has both `h1` and `h2c`.
    pub(super) fn from_enabled(enabled: &[ProtocolName]) -> Result<Self, HttpProtocolsError> {
        if enabled.is_empty() {
            return Err(HttpProtocolsError::NoneEnabled);
        }
        let cleartext = match (
            enabled.contains(&ProtocolName::H1),
            enabled.contains(&ProtocolName::H2c),
        ) {
            (true, true) => return Err(HttpProtocolsError::H1WithH2c),
            (true, false) => Some(CleartextProtocol::Http1),
            (false, true) => Some(CleartextProtocol::Http2),
            (false, false) => None,
        };
        Ok(Self {
            cleartext,
            http2_over_tls: enabled.contains(&ProtocolName::H2),
            http3: enabled.contains(&ProtocolName::H3),
        })
    }

    #[must_use]
    pub(super) const fn cleartext(self) -> Option<CleartextProtocol> {
        self.cleartext
    }

    /// Whether HTTP/1.x is served, over cleartext and over TLS.
    #[must_use]
    pub(super) const fn http1(self) -> bool {
        match self.cleartext {
            Some(CleartextProtocol::Http1) => true,
            Some(CleartextProtocol::Http2) | None => false,
        }
    }

    #[must_use]
    pub(super) const fn http3(self) -> bool {
        self.http3
    }

    #[inline]
    fn alpn_protocols_tcp(self) -> Vec<Vec<u8>> {
        let mut protocols = Vec::new();
        if self.http2_over_tls {
            protocols.push(b"h2".to_vec());
        }
        if self.http1() {
            protocols.push(b"http/1.1".to_vec());
            protocols.push(b"http/1.0".to_vec());
        }
        protocols
    }
}

impl Default for HttpProtocols {
    #[inline]
    fn default() -> Self {
        Self {
            cleartext: Some(CleartextProtocol::Http1),
            http2_over_tls: true,
            http3: true,
        }
    }
}

#[inline]
pub(super) fn resolve_http_connection_options(
    resolver: &HostMap<HttpConnectionOptions>,
    ip: Option<IpAddr>,
    hostname: Option<&str>,
) -> HttpConnectionOptions {
    let normalized_hostname = hostname.and_then(normalize_host_for_lookup);
    resolver
        .lookup(ip, normalized_hostname.as_deref())
        .cloned()
        .unwrap_or_default()
}

#[inline]
fn initialize_sinks_from_providers(
    entries: &[ObservabilityProviderEntry],
) -> Vec<Arc<dyn EventSink>> {
    let mut sinks = Vec::with_capacity(entries.len());
    for (provider, log_config, control_plane_metadata, _control_plane_span_links) in entries {
        let mut ctx = ObservabilityContext {
            log_config: log_config.clone(),
            sink: None,
            control_plane_metadata: control_plane_metadata.clone(),
        };
        match provider.execute(&mut ctx) {
            Ok(()) => sinks.extend(ctx.sink),
            Err(error) => {
                ferric_core::log_error!(
                    "The observability provider '{}' does not work: {error}",
                    provider.name()
                );
            }
        }
    }
    sinks
}

#[inline]
#[must_use]
pub(super) fn resolve_root_observability_sink(
    observability_resolver: &HostMap<Vec<ObservabilityProviderEntry>>,
    trace_sampler: Option<&ferric_observability::sampler::TraceSampler>,
) -> CompositeEventSink {
    let sinks = observability_resolver
        .root_data()
        .map_or_default(|entries| initialize_sinks_from_providers(entries));
    CompositeEventSink::with_sampler(sinks, trace_sampler.cloned())
}

/// Uses the same lookup order as [`resolve_observability_sink`]: IP plus
/// hostname, then IP only, then hostname only (which includes the global
/// fallback stored as root data).
#[inline]
fn resolve_host_trace_settings(
    trace_settings_resolver: &HostMap<Arc<HttpTraceSettings>>,
    ip: Option<IpAddr>,
    hostname: Option<&str>,
) -> Arc<HttpTraceSettings> {
    let normalized_hostname = hostname.and_then(normalize_host_for_lookup);
    trace_settings_resolver
        .lookup(ip, normalized_hostname.as_deref())
        .cloned()
        .unwrap_or_else(|| Arc::new(HttpTraceSettings::default()))
}

/// Falls back to global (root) entries when the most specific entry has no
/// metadata, so global `control_plane { metadata { ... } }` still applies to
/// hosts that define their own `observability` block.
#[inline]
pub(super) fn resolve_host_control_plane_metadata(
    observability_resolver: &HostMap<Vec<ObservabilityProviderEntry>>,
    ip: Option<IpAddr>,
    hostname: Option<&str>,
) -> Option<Arc<std::collections::BTreeMap<String, String>>> {
    let normalized_hostname = hostname.and_then(normalize_host_for_lookup);
    let entries = observability_resolver.lookup(ip, normalized_hostname.as_deref())?;
    if let Some(metadata) = entries
        .first()
        .and_then(|(_, _, metadata, _)| metadata.clone())
    {
        return Some(metadata);
    }
    if let Some(root_entries) = observability_resolver.root_data()
        && let Some((_, _, metadata, _)) = root_entries.first()
    {
        return metadata.clone();
    }
    None
}

/// Falls back to global (root) entries when the most specific entry has no
/// span links, so global `control_plane { span_links { ... } }` still applies
/// to hosts that define their own `observability` block.
#[inline]
pub(super) fn resolve_host_control_plane_span_links(
    observability_resolver: &HostMap<Vec<ObservabilityProviderEntry>>,
    ip: Option<IpAddr>,
    hostname: Option<&str>,
) -> Option<Arc<Vec<ferric_observability::control_plane::SpanLinkConfig>>> {
    let normalized_hostname = hostname.and_then(normalize_host_for_lookup);
    let entries = observability_resolver.lookup(ip, normalized_hostname.as_deref())?;
    if let Some(span_links) = entries
        .first()
        .and_then(|(_, _, _, span_links)| span_links.clone())
    {
        return Some(span_links);
    }
    if let Some(root_entries) = observability_resolver.root_data()
        && let Some((_, _, _, span_links)) = root_entries.first()
    {
        return span_links.clone();
    }
    None
}

#[inline]
pub(super) fn resolve_observability_sink(
    observability_resolver: &HostMap<Vec<ObservabilityProviderEntry>>,
    ip: Option<IpAddr>,
    hostname: Option<&str>,
    fallback: &CompositeEventSink,
) -> CompositeEventSink {
    let normalized_hostname = hostname.and_then(normalize_host_for_lookup);
    resolve_observability_sink_normalized(
        observability_resolver,
        ip,
        normalized_hostname.as_deref(),
        fallback,
    )
}

#[inline]
fn resolve_observability_sink_normalized(
    observability_resolver: &HostMap<Vec<ObservabilityProviderEntry>>,
    ip: Option<IpAddr>,
    normalized_hostname: Option<&str>,
    fallback: &CompositeEventSink,
) -> CompositeEventSink {
    let sinks = observability_resolver
        .lookup(ip, normalized_hostname)
        .map_or_default(|entries| initialize_sinks_from_providers(entries));
    if sinks.is_empty() {
        fallback.clone()
    } else {
        CompositeEventSink::with_sampler(sinks, fallback.trace_sampler().cloned())
    }
}

/// The hostname that selects the host block. A request target with an authority
/// (absolute-form in HTTP/1.1, `:authority` in HTTP/2 and HTTP/3) names the
/// host, whatever the `Host` header says (RFC 9112, section 3.2.2). Stages and
/// backends get that authority as `Host` too.
#[inline]
fn request_hostname_for_lookup<B>(
    request: &Request<B>,
    hinted_hostname: Option<&str>,
) -> Option<String> {
    let host_header = || {
        let value = request.headers().get(http::header::HOST)?;
        value.to_str().ok()
    };
    request
        .uri()
        .authority()
        .map_or_else(host_header, |authority| Some(authority.as_str()))
        .and_then(normalize_host_for_lookup)
        .or_else(|| hinted_hostname.map(std::borrow::ToOwned::to_owned))
}

#[inline]
pub(super) fn emit_error(
    observability: &CompositeEventSink,
    message: impl Into<String>,
    attributes: Vec<(&'static str, LogAttributeValue)>,
) {
    observability.emit(Event::Log(LogEvent {
        level: LogLevel::Error,
        message: message.into(),
        summary: "Server error".into(),
        target: LOG_TARGET,
        attributes,
        trace_context: None,
    }));
}

#[inline]
#[must_use]
pub(super) fn normalize_host_for_lookup(host: &str) -> Option<String> {
    let host = host.trim();
    if host.is_empty() {
        return None;
    }

    if let Some(rest) = host.strip_prefix('[') {
        let end = rest.find(']')?;
        return Some(rest[..end].to_ascii_lowercase());
    }

    let host_without_port = match host.rsplit_once(':') {
        Some((candidate, port))
            if !candidate.contains(':') && port.chars().all(|c| c.is_ascii_digit()) =>
        {
            candidate
        }
        _ => host,
    };
    let normalized = host_without_port.trim().trim_end_matches('.');
    if normalized.is_empty() {
        return None;
    }

    Some(normalized.to_ascii_lowercase())
}

#[inline]
pub(super) fn build_request_handler(
    state: std::rc::Rc<RequestHandlerState>,
) -> impl Fn(Request<zincio_http::Incoming>) -> RequestHandlerFuture {
    move |request: Request<zincio_http::Incoming>| {
        state.request_received.cancel();
        let state = std::rc::Rc::clone(&state);
        Box::pin(async move {
            if state.reload.is_sent() || is_shutdown_requested() {
                // HTTP/1 reads the next request as soon as this one has its
                // response. The connection has to notice the reload or stop before.
                yield_now().await;
            }
            let (request, upload) = Upload::watch(request);
            if is_last_of_connection(&request) {
                state.graceful_shutdown.cancel();
            }
            handle_request(&state, request, upload).await
        })
    }
}

/// Lets the task that polls this do its other work first.
#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
)]
async fn yield_now() {
    zincio::time::sleep_with_zero_behavior(
        std::time::Duration::ZERO,
        zincio::time::ZeroBehavior::Yield,
    )
    .await;
}

/// Handles one request of a connection, for the host that the request names.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; connections run on the thread-per-core runtime, so the future never crosses threads"
)]
pub(super) async fn handle_request(
    state: &RequestHandlerState,
    request: HttpRequest,
    upload: Option<Upload>,
) -> Result<http::Response<ResponseBody>, io::Error> {
    let hostname = request_hostname_for_lookup(&request, state.hinted_hostname.as_deref());
    // Reuse the connection-level observability sink; only re-resolve if the request
    // Host header differs from the SNI hostname (virtual hosting on the same connection).
    let request_observability = match hostname.as_deref() {
        Some(host) if state.hinted_hostname.as_deref() != Some(host) => {
            resolve_observability_sink_normalized(
                &state.observability_resolver,
                state.local_address.map(|addr| addr.ip()),
                Some(host),
                &state.connection_observability,
            )
        }
        _ => state.connection_observability.clone(),
    };
    // Trace context and the request span are created before routing, so
    // sampling and trace-header trust are looked up per request instead
    // of per connection.
    let trace_settings = resolve_host_trace_settings(
        &state.trace_settings_resolver,
        state.local_address.map(|addr| addr.ip()),
        hostname.as_deref(),
    );
    let sampler = trace_settings.sampler();
    let request_observability = if state.connection_trace_sampler.as_ref() == Some(&sampler) {
        request_observability
    } else {
        request_observability.with_trace_sampler(Some(sampler))
    };
    let local_ip = state.local_address.map(|addr| addr.ip());
    // Another host of the port can be the one that has HTTP/3.
    let is_on_http3 = state.http3.as_ref().is_some_and(|http3| http3.is_serving())
        && resolve_http_connection_options(
            &state.connection_options_resolver,
            local_ip,
            hostname.as_deref(),
        )
        .protocols
        .http3();
    let http3_client_auth = state
        .quic_tls_resolver
        .as_ref()
        .filter(|_| is_on_http3)
        .and_then(|resolver| resolver.client_auth(local_ip, hostname.as_deref()))
        .cloned();
    let https_port = state.https_redirects.port_for(
        state.local_address.map(|addr| addr.ip()),
        hostname.as_deref(),
    );
    request_handler(
        request,
        RequestHandlerInput {
            pipeline: &state.pipeline,
            file_pipeline: &state.file_pipeline,
            error_pipeline: &state.error_pipeline,
            config_resolver: &state.config_resolver,
            local_address: state.local_address,
            remote_address: state.remote_address,
            unix_socket_path: state.unix_socket_path.clone(),
            hostname,
            security: &state.security,
            before_tls_pipeline: &state.before_tls_pipeline,
            http3_client_auth,
            https_port,
            listener_port: state.listener_port,
            events: request_observability,
            timeout_duration: state.timeout_duration,
            upload,
            host_control_plane_metadata: state.host_control_plane_metadata.clone(),
            host_control_plane_span_links: state.host_control_plane_span_links.clone(),
            trace_settings,
        },
    )
    .await
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct Http2Settings {
    pub initial_window_size: Option<u32>,
    pub max_frame_size: Option<u32>,
    pub max_concurrent_streams: Option<u32>,
    pub max_header_list_size: Option<u32>,
    pub enable_connect_protocol: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct Http3Settings {
    pub qpack_max_table_capacity: Option<u64>,
    pub qpack_blocked_streams: Option<u64>,
    pub max_field_section_size: Option<u64>,
    pub enable_connect_protocol: bool,
    pub webtransport: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct HttpConnectionOptions {
    pub timeout: Option<std::time::Duration>,
    pub protocols: HttpProtocols,
    pub h1_enable_early_hints: bool,
    pub h2: Http2Settings,
    pub h3: Http3Settings,
    pub proxy_protocol_enabled: bool,
}

impl HttpConnectionOptions {
    #[must_use]
    pub(super) fn alpn_protocols(&self) -> Vec<Vec<u8>> {
        self.protocols.alpn_protocols_tcp()
    }
}

/// How long a client has to send the PROXY header and to finish the TLS
/// handshake.
pub(super) const fn connection_setup_timeout(
    asks_for_client_certificate: bool,
) -> std::time::Duration {
    if asks_for_client_certificate {
        // The user may have to choose a certificate or enter a PIN first.
        std::time::Duration::from_secs(60)
    } else {
        // This leaves room for a few lost packets on a slow connection.
        std::time::Duration::from_secs(15)
    }
}

/// How long a client that has not sent a request yet still has for it when the
/// server stops.
pub(super) const SETUP_GRACE_AT_STOP: std::time::Duration = std::time::Duration::from_secs(1);

/// How long the connections go on after the work for clients is aborted, so that the
/// resets of tunnels still get out.
const ABORT_GRACE: std::time::Duration = std::time::Duration::from_millis(100);

/// Resolves when the server stops and has given clients time to set their
/// connection up.
#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
)]
pub(super) async fn setup_grace_over() {
    shutdown_requested().await;
    zincio::time::sleep(SETUP_GRACE_AT_STOP).await;
}

/// Resolves when a connection has to be dropped with whatever it is doing.
#[expect(
    clippy::future_not_send,
    reason = "zincio timers belong to one thread-per-core runtime and never move between threads"
)]
pub(super) async fn abort_grace_over() {
    client_work_aborted().await;
    zincio::time::sleep(ABORT_GRACE).await;
}

/// Starts a task for a connection, which the end of the server waits for and then
/// drops.
pub(super) fn spawn_connection(connection: impl Future<Output = ()> + 'static) {
    let client_work = ClientWork::begin();
    zincio::spawn_detached(async move {
        let _client_work = client_work;
        let _conn_guard = ConnectionCountGuard::new();
        tokio::select! {
            biased;
            () = connection => {}
            () = abort_grace_over() => {}
        }
    });
}

/// Ends the setup of a connection, which is everything before HTTP, when the
/// client is too slow or the server stops.
pub(super) struct ConnectionSetup {
    deadline: std::time::Instant,
}

impl ConnectionSetup {
    /// Starts the setup time of a connection that was just accepted.
    pub(super) fn start(timeout: std::time::Duration) -> Self {
        Self {
            deadline: std::time::Instant::now() + timeout,
        }
    }

    /// Runs one step of the setup. All steps share one deadline, so a client
    /// cannot extend it by finishing a step.
    ///
    /// # Errors
    ///
    /// Returns the error of `step`, or `TimedOut` after the deadline or when the
    /// server stops.
    #[expect(
        clippy::future_not_send,
        reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
    )]
    pub(super) async fn run<T, E: From<std::io::Error>>(
        &self,
        step: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        let remaining = self
            .deadline
            .saturating_duration_since(std::time::Instant::now());
        tokio::select! {
            biased;
            result = step => result,
            () = zincio::time::sleep(remaining) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the client took too long to set up the connection",
            )
            .into()),
            () = setup_grace_over() => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the server stops, and the client has not set up the connection yet",
            )
            .into()),
        }
    }
}

/// RAII guard that decrements the active connection counter on drop.
pub(super) struct ConnectionCountGuard;

impl ConnectionCountGuard {
    /// Counts a connection as active until the guard is dropped.
    #[must_use = "the connection stops being counted when the guard is dropped"]
    pub(super) fn new() -> Self {
        ADMIN_METRICS
            .connections_active
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self
    }
}

impl Drop for ConnectionCountGuard {
    fn drop(&mut self) {
        ADMIN_METRICS
            .connections_active
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Ends the handshake for a server name without TLS configuration.
///
/// RFC 6066 section 3 names the alert `unrecognized_name` for this. rustls 0.23
/// always sends `access_denied` when a resolver has no certificate, and a
/// resolver or a server configuration cannot choose another alert.
#[derive(Debug)]
pub(super) struct NoCertResolver;

impl rustls::server::ResolvesServerCert for NoCertResolver {
    #[inline]
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct UnusedProvider;

    impl Provider<ObservabilityContext> for UnusedProvider {
        fn name(&self) -> &'static str {
            "unused"
        }

        fn execute(
            &self,
            _ctx: &mut ObservabilityContext,
        ) -> Result<(), Box<dyn std::error::Error>> {
            Ok(())
        }
    }

    // Requirement: the metadata and span links of `control_plane` apply to
    // connections over a Unix socket too, which have no IP address.
    #[test]
    fn control_plane_applies_without_an_ip_address() {
        let entry = |name: &str| -> ObservabilityProviderEntry {
            let metadata = [("name".to_owned(), name.to_owned())];
            (
                Arc::new(UnusedProvider),
                Arc::default(),
                Some(Arc::new(metadata.into())),
                Some(Arc::default()),
            )
        };
        let mut resolver = HostMap::default();
        resolver.insert(None, None, vec![entry("global")]);
        resolver.insert(None, Some("a.test"), vec![entry("a.test")]);

        for (hostname, expected) in [
            (Some("a.test"), "a.test"),
            (Some("b.test"), "global"),
            (None, "global"),
        ] {
            let metadata = resolve_host_control_plane_metadata(&resolver, None, hostname);
            assert_eq!(metadata.unwrap()["name"], expected);
            assert!(resolve_host_control_plane_span_links(&resolver, None, hostname).is_some());
        }
    }

    // Requirement: a request is routed by the name that the backend gets as
    // `Host`, so that a client cannot send a name past its host block.
    #[test]
    fn hostname_is_the_one_that_is_forwarded() {
        for (version, authority, host, expected) in [
            (http::Version::HTTP_2, "a.test", Some("b.test"), "a.test"),
            (
                http::Version::HTTP_3,
                "A.test:443",
                Some("b.test"),
                "a.test",
            ),
            (http::Version::HTTP_2, "a.test", None, "a.test"),
            (http::Version::HTTP_11, "a.test", Some("b.test"), "a.test"),
            (http::Version::HTTP_10, "a.test", Some("b.test"), "a.test"),
            (http::Version::HTTP_11, "a.test", None, "a.test"),
        ] {
            let mut request = Request::get(format!("https://{authority}/")).version(version);
            if let Some(host) = host {
                request = request.header(http::header::HOST, host);
            }
            assert_eq!(
                request_hostname_for_lookup(&request.body(()).unwrap(), Some("sni.test"))
                    .as_deref(),
                Some(expected),
                "{version:?} {authority} {host:?}"
            );
        }

        let mut request = Request::get("/").body(()).unwrap();
        *request.version_mut() = http::Version::HTTP_2;
        assert_eq!(
            request_hostname_for_lookup(&request, Some("sni.test")).as_deref(),
            Some("sni.test")
        );
        request
            .headers_mut()
            .insert(http::header::HOST, http::HeaderValue::from_static("b.test"));
        assert_eq!(
            request_hostname_for_lookup(&request, Some("sni.test")).as_deref(),
            Some("b.test")
        );
    }
}
