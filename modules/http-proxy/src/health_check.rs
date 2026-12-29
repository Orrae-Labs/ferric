//! Active health check task for probing upstream backends.

use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use tokio::io::AsyncWriteExt as _;
use tokio::time::sleep_until;

use ferric_core::cast::usize_to_f64;
use ferric_core::config::ServerConfigurationBlock;

use crate::types::dns_cache::DnsCaches;
use crate::types::error::with_causes;
use crate::types::health::{
    ExpectedStatusCodes, HealthCheckStateMap, HealthTransition, ProbeVerdict,
    UpstreamHealthCheckConfig,
};
use crate::types::upstream::{
    ConnectTarget, ConnectionSetup, MtlsCredentials, ProxyHeader, ResolvedUpstream,
    ServerVerification, Upstream, UpstreamProtocol,
};

use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::rt::TokioIo;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Resolver that sends every connection to one address when it is pinned.
///
/// An upstream with a hostname in its URL resolves to one backend per address,
/// and each backend carries its own health state. A probe has to reach the
/// address it reports on, so this resolver pins the TCP connection while the
/// request keeps the hostname as its authority. That keeps the `Host` header
/// and the TLS server name pointing at the hostname, which an upstream needs
/// for virtual hosting and for certificate verification. Without a pinned
/// address the resolver defers to the system resolver.
#[derive(Clone, Debug, Default)]
struct PinnedResolver {
    pinned: Option<std::net::SocketAddr>,
}

impl PinnedResolver {
    #[inline]
    const fn pinned(addr: Option<std::net::SocketAddr>) -> Self {
        Self { pinned: addr }
    }
}

impl tower_service::Service<hyper_util::client::legacy::connect::dns::Name> for PinnedResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = std::io::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    #[inline]
    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    #[inline]
    fn call(&mut self, name: hyper_util::client::legacy::connect::dns::Name) -> Self::Future {
        if let Some(addr) = self.pinned {
            Box::pin(std::future::ready(Ok(vec![addr].into_iter())))
        } else {
            let mut gai = hyper_util::client::legacy::connect::dns::GaiResolver::new();
            let resolved = tower_service::Service::call(&mut gai, name);
            Box::pin(async move { Ok(resolved.await?.collect::<Vec<_>>().into_iter()) })
        }
    }
}

/// Connects every probe to one Unix socket, whatever the URL says.
#[cfg(unix)]
#[derive(Clone, Debug)]
struct UnixConnector {
    path: Arc<str>,
}

#[cfg(unix)]
impl tower_service::Service<http::Uri> for UnixConnector {
    type Response = hyper_util::rt::TokioIo<tokio::net::UnixStream>;
    type Error = std::io::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    #[inline]
    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    #[inline]
    fn call(&mut self, _uri: http::Uri) -> Self::Future {
        let path = Arc::clone(&self.path);
        Box::pin(async move {
            tokio::net::UnixStream::connect(&*path)
                .await
                .map(hyper_util::rt::TokioIo::new)
        })
    }
}

/// A connection to a backend whose ends can be named in a PROXY header.
trait ProbeStream: tokio::io::AsyncWrite + Unpin + Send + 'static {
    /// The addresses of this end and of the backend.
    fn addresses(&self) -> std::io::Result<(SocketAddr, SocketAddr)>;
}

impl ProbeStream for tokio::net::TcpStream {
    #[inline]
    fn addresses(&self) -> std::io::Result<(SocketAddr, SocketAddr)> {
        Ok((self.local_addr()?, self.peer_addr()?))
    }
}

#[cfg(unix)]
impl ProbeStream for tokio::net::UnixStream {
    #[inline]
    fn addresses(&self) -> std::io::Result<(SocketAddr, SocketAddr)> {
        // A socket file has no IP address, but is always on this machine.
        let local = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
        Ok((local, local))
    }
}

/// Sends a PROXY protocol header first on every connection, if the backend
/// expects one. It names the probe itself as the client.
#[derive(Clone, Debug)]
struct ProxyHeaderConnector<C> {
    inner: C,
    version: Option<ProxyHeader>,
}

impl<C, S> tower_service::Service<http::Uri> for ProxyHeaderConnector<C>
where
    C: tower_service::Service<http::Uri, Response = TokioIo<S>>,
    C::Error: Into<BoxError>,
    C::Future: Send + 'static,
    S: ProbeStream,
{
    type Response = TokioIo<S>;
    type Error = BoxError;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    #[inline]
    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    #[inline]
    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let connection = self.inner.call(uri);
        let version = self.version;
        Box::pin(async move {
            let mut stream = connection.await.map_err(Into::into)?;
            if let Some(version) = version {
                let (local, backend) = stream.inner().addresses()?;
                let header = crate::proxy::build_proxy_protocol_header(
                    version,
                    local.ip(),
                    backend.ip(),
                    local.port(),
                    backend.port(),
                )?;
                stream.inner_mut().write_all(&header).await?;
            }
            Ok(stream)
        })
    }
}

/// Adds the PROXY header and TLS to the connections of `inner`, with the same
/// protocols as for requests.
fn probe_connector<C>(
    inner: C,
    tls_config: rustls::ClientConfig,
    connection: &ConnectionSetup,
) -> HttpsConnector<ProxyHeaderConnector<C>> {
    let inner = ProxyHeaderConnector {
        inner,
        version: connection.proxy_header,
    };
    let builder = HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http();
    match connection.protocol() {
        UpstreamProtocol::Http1 => builder.enable_http1().wrap_connector(inner),
        UpstreamProtocol::PreferHttp2 => {
            builder.enable_http1().enable_http2().wrap_connector(inner)
        }
        UpstreamProtocol::Http2Only => builder.enable_http2().wrap_connector(inner),
    }
}

/// What a backend answered to a probe.
#[derive(Debug)]
struct ProbeResponse {
    status: u16,
    /// The start of the body. `None` if it was empty, or not read because
    /// nothing checks it.
    body: Option<Vec<u8>>,
}

#[derive(Debug)]
struct ProbeResult {
    response_time: Duration,
    outcome: Result<ProbeResponse, ProbeError>,
}

/// Why a probe got no complete response.
#[derive(Debug)]
enum ProbeError {
    InvalidUrl(http::uri::InvalidUri),
    BuildRequest(http::Error),
    Request(BoxError),
    Timeout,
    ReadBody(hyper::Error),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUrl(e) => write!(f, "Invalid URL: {e}"),
            Self::BuildRequest(e) => write!(f, "Failed to build request: {e}"),
            Self::Request(e) => write!(f, "Request error: {}", with_causes(&**e)),
            Self::Timeout => f.write_str("Request timeout"),
            Self::ReadBody(e) => write!(f, "Body read error: {e}"),
        }
    }
}

impl std::error::Error for ProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // `Display` prints the wrapped error, and for `Request` also its causes.
        match self {
            Self::InvalidUrl(e) => e.source(),
            Self::BuildRequest(e) => e.source(),
            Self::ReadBody(e) => e.source(),
            Self::Request(_) | Self::Timeout => None,
        }
    }
}

#[inline]
async fn probe_upstream(upstream: &Arc<ResolvedUpstream>) -> ProbeResult {
    let config = &upstream.inner.settings.health_check;
    let start = SystemTime::now();

    // The request keeps the hostname as its authority so the `Host` header and
    // the TLS server name stay correct, while the connector is pinned to the
    // address this probe reports on.
    let full_url = format!("{}{}", upstream.proxy_to.trim_end_matches('/'), config.uri);

    let outcome = execute_probe_request(
        &full_url,
        config,
        ProbeClientOptions {
            verification: ServerVerification::from_no_verification(config.no_verification),
            mtls: upstream.inner.mtls.clone(),
            pinned: upstream.connect_to,
            unix_socket: upstream.proxy_unix.as_deref(),
            connection: &upstream.inner.settings.connection,
        },
    )
    .await;

    let response_time = start
        .elapsed()
        .unwrap_or_else(|_| Duration::from_secs(config.timeout.as_secs() + 1));

    ProbeResult {
        response_time,
        outcome,
    }
}

struct ProbeClientOptions<'a> {
    verification: ServerVerification,
    mtls: Option<Arc<MtlsCredentials>>,
    pinned: Option<std::net::SocketAddr>,
    /// Unix socket to connect to instead of an address.
    unix_socket: Option<&'a str>,
    connection: &'a ConnectionSetup,
}

async fn execute_probe_request(
    url: &str,
    config: &UpstreamHealthCheckConfig,
    client: ProbeClientOptions<'_>,
) -> Result<ProbeResponse, ProbeError> {
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::Request;

    let uri = match url.parse::<http::Uri>() {
        Ok(uri) => uri,
        Err(e) if url.contains("://") => return Err(ProbeError::InvalidUrl(e)),
        Err(_without_scheme) => format!("http://{url}")
            .parse()
            .map_err(ProbeError::InvalidUrl)?,
    };

    let request = Request::builder()
        .method(config.method.as_str())
        .uri(uri)
        .header("User-Agent", "Ferron")
        .header("Connection", "close")
        .body(Full::new(Bytes::new()))
        .map_err(ProbeError::BuildRequest)?;
    let exchange = async {
        let response = send_probe(client, request)
            .await
            .map_err(ProbeError::Request)?;
        let status = response.status().as_u16();
        // This avoids allocating and reading the body when nothing checks it.
        let body = if config.checked_body_text().is_some() {
            let body = read_start(response.into_body())
                .await
                .map_err(ProbeError::ReadBody)?;
            (!body.is_empty()).then_some(body)
        } else {
            None
        };
        Ok(ProbeResponse { status, body })
    };
    tokio::time::timeout(config.timeout, exchange)
        .await
        .unwrap_or(Err(ProbeError::Timeout))
}

/// How much of a body `body_match` searches.
const MAX_CHECKED_BODY: usize = 1024 * 1024;

/// Reads the first [`MAX_CHECKED_BODY`] bytes of a body, or all of a shorter
/// one.
async fn read_start(mut body: hyper::body::Incoming) -> Result<Vec<u8>, hyper::Error> {
    use http_body_util::BodyExt as _;

    let mut start = Vec::new();
    while start.len() < MAX_CHECKED_BODY
        && let Some(frame) = body.frame().await
    {
        if let Ok(data) = frame?.into_data() {
            let left = MAX_CHECKED_BODY - start.len();
            start.extend_from_slice(data.get(..left).unwrap_or(&data));
        }
    }
    Ok(start)
}

type ProbeRequest = hyper::Request<http_body_util::Full<bytes::Bytes>>;

/// Sends a probe over a new connection to the address or socket of the backend.
async fn send_probe(
    options: ProbeClientOptions<'_>,
    request: ProbeRequest,
) -> Result<hyper::Response<hyper::body::Incoming>, BoxError> {
    use hyper_util::client::legacy::Client;
    use hyper_util::rt::TokioExecutor;

    let ProbeClientOptions {
        verification,
        mtls,
        pinned,
        unix_socket,
        connection,
    } = options;
    let mut tls_config = crate::proxy::cached_tls_config(
        connection.protocol(),
        verification,
        mtls,
        connection.ca_bundle.clone(),
    )?
    .deref()
    .to_owned();
    // The connector builder sets ALPN itself and panics on a config that has it.
    tls_config.alpn_protocols.clear();
    let mut client = Client::builder(TokioExecutor::new());
    // Without TLS nothing negotiates the protocol, so `http2` alone means that
    // the backend speaks HTTP/2.
    let is_https = request.uri().scheme() == Some(&http::uri::Scheme::HTTPS);
    client.http2_only(match connection.protocol() {
        UpstreamProtocol::Http1 => false,
        UpstreamProtocol::PreferHttp2 => !is_https,
        UpstreamProtocol::Http2Only => true,
    });

    if let Some(path) = unix_socket {
        #[cfg(unix)]
        return Ok(client
            .build(probe_connector(
                UnixConnector { path: path.into() },
                tls_config,
                connection,
            ))
            .request(request)
            .await?);
        #[cfg(not(unix))]
        return Err(format!("Unix sockets are not supported on this platform: {path}").into());
    }

    let mut http = hyper_util::client::legacy::connect::HttpConnector::new_with_resolver(
        PinnedResolver::pinned(pinned),
    );
    // Without this, the connector refuses `https` URLs.
    http.enforce_http(false);
    Ok(client
        .build(probe_connector(http, tls_config, connection))
        .request(request)
        .await?)
}

fn probe_verdict(config: &UpstreamHealthCheckConfig, result: &ProbeResult) -> ProbeVerdict {
    let passed = result.outcome.as_ref().is_ok_and(|response| {
        let status_ok = config.expect_status.matches(response.status);

        let time_ok = config
            .response_time_threshold
            .is_none_or(|threshold| result.response_time <= threshold);

        let body_ok = config.checked_body_text().is_none_or(|expected| {
            response
                .body
                .as_ref()
                .is_some_and(|body| String::from_utf8_lossy(body).contains(expected))
        });

        status_ok && time_ok && body_ok
    });
    if passed {
        ProbeVerdict::Passed
    } else {
        ProbeVerdict::Failed
    }
}

const fn expected_status_label(expected: &ExpectedStatusCodes) -> &'static str {
    match expected {
        ExpectedStatusCodes::Successful => "2xx",
        ExpectedStatusCodes::SuccessfulOrRedirect => "2xx/3xx",
        ExpectedStatusCodes::Specific(_)
        | ExpectedStatusCodes::Any(_)
        | ExpectedStatusCodes::Range(..) => "custom",
    }
}

fn log_recovery(
    upstream: &Arc<ResolvedUpstream>,
    config: &UpstreamHealthCheckConfig,
    event_sink: &ferric_observability::CompositeEventSink,
) {
    let (health_attrs, upstream_log_id) = crate::upstream::health_upstream_attrs(upstream);
    event_sink.emit(ferric_observability::Event::Log(
        ferric_observability::LogEvent {
            level: ferric_observability::LogLevel::Info,
            message: format!(
                "Upstream {} recovered after {} consecutive successes",
                upstream_log_id, config.consecutive_passes
            ),
            summary: "Upstream recovered".into(),
            target: super::LOG_TARGET,
            attributes: health_attrs,
            trace_context: None,
        },
    ));
}

fn log_marked_unhealthy(
    upstream: &Arc<ResolvedUpstream>,
    config: &UpstreamHealthCheckConfig,
    result: &ProbeResult,
    consecutive_fails: u64,
    event_sink: &ferric_observability::CompositeEventSink,
) {
    let error_msg = match &result.outcome {
        Ok(response) => format!(
            "Status {} (expected {})",
            response.status,
            expected_status_label(&config.expect_status)
        ),
        Err(e) => e.to_string(),
    };
    let (health_attrs, upstream_log_id) = crate::upstream::health_upstream_attrs(upstream);
    event_sink.emit(ferric_observability::Event::Log(
        ferric_observability::LogEvent {
            level: ferric_observability::LogLevel::Warn,
            message: format!(
                "Upstream {} marked unhealthy: {} ({}/{})",
                upstream_log_id, error_msg, consecutive_fails, config.consecutive_fails
            ),
            summary: "Upstream marked unhealthy".into(),
            target: super::LOG_TARGET,
            attributes: health_attrs,
            trace_context: None,
        },
    ));
}

fn process_probe_result(
    upstream: &ResolvedUpstream,
    config: &UpstreamHealthCheckConfig,
    result: &[(Arc<ResolvedUpstream>, ProbeResult)],
    state_map: &HealthCheckStateMap,
    event_sink: &ferric_observability::CompositeEventSink,
    metrics_resolved_ip: bool,
) {
    if result.is_empty() {
        return;
    }

    let mut successes: usize = 0;
    let mut failures: usize = 0;

    for (upstream, result) in result {
        let mut state = state_map.entry(Arc::clone(upstream)).or_default();
        let verdict = probe_verdict(config, result);
        match verdict {
            ProbeVerdict::Passed => successes += 1,
            ProbeVerdict::Failed => failures += 1,
        }
        match state.phase.advance(verdict, config) {
            Some(HealthTransition::Recovered) => log_recovery(upstream, config, event_sink),
            Some(HealthTransition::MarkedUnhealthy { consecutive_fails }) => {
                log_marked_unhealthy(upstream, config, result, consecutive_fails, event_sink);
            }
            None => {}
        }
    }

    let average_duration_secs = result
        .iter()
        .map(|r| r.1.response_time.as_secs_f64())
        .sum::<f64>()
        / usize_to_f64(result.len());

    emit_probe_metrics(
        upstream,
        average_duration_secs,
        (successes, failures),
        event_sink,
        metrics_resolved_ip,
    );
}

fn emit_probe_metrics(
    upstream: &ResolvedUpstream,
    average_duration_secs: f64,
    (successes, failures): (usize, usize),
    event_sink: &ferric_observability::CompositeEventSink,
    metrics_resolved_ip: bool,
) {
    use ferric_observability::{Event, Measurement, MetricEvent, MetricValue, UnsignedOrFloat};

    let health_attrs = crate::metrics::backend_metric_attributes(upstream, metrics_resolved_ip);

    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferron.proxy.health.duration",
        attributes: health_attrs.clone(),
        measurement: Measurement::Histogram {
            buckets: None,
            sample: UnsignedOrFloat::F64(average_duration_secs),
        },
        unit: Some("s"),
        description: Some("Duration of active health check probe."),
        trace_context: None,
    }));

    if successes == 0 {
        event_sink.emit(Event::Metric(MetricEvent {
            name: "ferron.proxy.health.failure",
            attributes: health_attrs,
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: Some("{probe}"),
            description: Some("Failed active health check probes."),
            trace_context: None,
        }));
        crate::metrics::emit_backend_unhealthy(
            event_sink,
            upstream,
            "active",
            None,
            metrics_resolved_ip,
        );
    } else if failures == 0 {
        event_sink.emit(Event::Metric(MetricEvent {
            name: "ferron.proxy.health.success",
            attributes: health_attrs,
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: Some("{probe}"),
            description: Some("Successful active health check probes."),
            trace_context: None,
        }));
    } else {
        // Both counts are non-zero here, so the denominator is too.
        let ratio = usize_to_f64(successes) / usize_to_f64(successes + failures);
        event_sink.emit(Event::Metric(MetricEvent {
            name: "ferron.proxy.health.partial_success",
            attributes: health_attrs,
            measurement: Measurement::Gauge(MetricValue::F64(ratio)),
            unit: Some("{probe}"),
            description: Some("Partially successful active health check probes (percentage of successes in 0.0-1.0 scale)."),
            trace_context: None,
        }));
    }
}

/// An upstream without health checks, or without a probe so far, is healthy.
#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn is_upstream_healthy(
    state_map: &HealthCheckStateMap,
    upstream: &Arc<ResolvedUpstream>,
) -> bool {
    state_map
        .get(upstream)
        .is_none_or(|state| state.phase.is_healthy())
}

/// The task ends once `configuration` is no longer in use.
///
/// It takes a runtime handle because the pipeline stage that starts it has no
/// Tokio context.
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn spawn_health_check_task(
    upstreams: Vec<Upstream>,
    state_map: HealthCheckStateMap,
    dns_caches: Arc<DnsCaches>,
    runtime_handle: &tokio::runtime::Handle,
    event_sink: Arc<ferric_observability::CompositeEventSink>,
    metrics_resolved_ip: bool,
    configuration: ProbedConfiguration,
) -> tokio::task::JoinHandle<()> {
    runtime_handle.spawn(async move {
        let checked: Vec<Upstream> = upstreams
            .into_iter()
            .filter(|upstream| upstream.inner().settings.health_check.enabled)
            .collect();

        if checked.is_empty() {
            std::future::pending::<()>().await;
            return;
        }

        for upstream in &checked {
            log_health_check_init(
                &event_sink,
                upstream,
                &upstream.inner().settings.health_check,
            );
        }

        let run = ProbeRun {
            state_map,
            event_sink,
            metrics_resolved_ip,
        };
        while configuration.is_in_use() {
            let now = tokio::time::Instant::now();
            let mut next_wake = now + MAX_SLEEP;

            let mut probes_due = Vec::new();

            for upstream in &checked {
                let interval = upstream.inner().settings.health_check.interval;
                let upstreams =
                    resolve_probe_upstreams(upstream, &dns_caches, &run.event_sink).await;

                for upstream in upstreams {
                    if let Err(left) = claim_probe(&run.state_map, &upstream, interval) {
                        next_wake = next_wake.min(now + left.min(MAX_SLEEP));
                    } else {
                        probes_due.push(upstream);
                        next_wake = now;
                    }
                }
            }

            if !probes_due.is_empty() {
                run.probe_all(probes_due).await;
            }

            sleep_until(next_wake).await;
        }
    })
}

/// The longest time between two checks for due probes.
const MAX_SLEEP: Duration = Duration::from_mins(1);

/// Takes on the next probe of `upstream` if `interval` has passed since the last
/// one, and returns the time that is left otherwise.
///
/// Hosts with the same upstream share its health state, so they also share the
/// probes. If each made its own, thresholds would be reached too fast.
fn claim_probe(
    state_map: &HealthCheckStateMap,
    upstream: &Arc<ResolvedUpstream>,
    interval: Duration,
) -> Result<(), Duration> {
    let last_start = &mut state_map
        .entry(Arc::clone(upstream))
        .or_default()
        .last_probe_start;
    let left = last_start.map_or(Duration::ZERO, |start| {
        interval.saturating_sub(start.elapsed())
    });
    if !left.is_zero() {
        return Err(left);
    }
    *last_start = Some(tokio::time::Instant::now());
    Ok(())
}

/// Probe results grouped by backend without its resolved IP, for reporting
/// without it.
type AggregatedProbeResults =
    dashmap::DashMap<ResolvedUpstream, Vec<(Arc<ResolvedUpstream>, ProbeResult)>>;

fn upstream_description(upstream: &Upstream) -> String {
    match upstream {
        Upstream::Static(cfg) => match &cfg.target {
            ConnectTarget::UnixSocket { path, .. } => format!("StaticUnix({path} => {})", cfg.url),
            ConnectTarget::LogicalDns | ConnectTarget::Literal => format!("Static({})", cfg.url),
            ConnectTarget::StrictDns { .. } => format!("StrictDns({})", cfg.url),
        },
        Upstream::Srv(cfg) => format!("SRV({})", cfg.srv_name),
    }
}

fn log_health_check_init(
    event_sink: &ferric_observability::CompositeEventSink,
    upstream: &Upstream,
    config: &UpstreamHealthCheckConfig,
) {
    let upstream_desc = upstream_description(upstream);
    event_sink.emit(ferric_observability::Event::Log(
        ferric_observability::LogEvent {
            level: ferric_observability::LogLevel::Debug,
            message: format!(
                "Initializing health check for upstream {}: {} {}",
                upstream_desc,
                config.method.as_str(),
                config.uri
            ),
            summary: "Initializing health check".into(),
            target: super::LOG_TARGET,
            attributes: vec![
                (
                    "ferron.proxy.health.address",
                    ferric_observability::LogAttributeValue::String(upstream_desc),
                ),
                (
                    "ferron.proxy.health.method",
                    ferric_observability::LogAttributeValue::String(
                        config.method.as_str().to_string(),
                    ),
                ),
                (
                    "ferron.proxy.health.uri",
                    ferric_observability::LogAttributeValue::String(config.uri.clone()),
                ),
            ],
            trace_context: None,
        },
    ));
}

async fn resolve_probe_upstreams(
    upstream: &Upstream,
    dns_caches: &DnsCaches,
    event_sink: &ferric_observability::CompositeEventSink,
) -> Vec<Arc<ResolvedUpstream>> {
    let (upstream_type, upstream_address) = match upstream {
        Upstream::Static(cfg) => ("static", cfg.url.clone()),
        Upstream::Srv(cfg) => ("srv", cfg.srv_name.clone()),
    };
    match tokio::time::timeout(Duration::from_secs(5), upstream.clone().resolve(dns_caches)).await {
        Ok(backends) => backends,
        Err(_elapsed) => {
            event_sink.emit(ferric_observability::Event::Log(
                ferric_observability::LogEvent {
                    level: ferric_observability::LogLevel::Warn,
                    message: format!(
                        "Timeout (5s) while resolving {upstream_type} upstream {upstream_address}"
                    ),
                    summary: "Timeout while resolving upstream".into(),
                    target: super::LOG_TARGET,
                    attributes: vec![
                        (
                            "ferron.proxy.health_upstream_address",
                            ferric_observability::LogAttributeValue::String(upstream_address),
                        ),
                        (
                            "ferron.proxy.health_upstream_type",
                            ferric_observability::LogAttributeValue::StaticStr(upstream_type),
                        ),
                    ],
                    trace_context: None,
                },
            ));
            Vec::new()
        }
    }
}

/// The configuration that a health check task belongs to.
///
/// A reload aborts the tasks of the old configuration, but a request that
/// started before the reload can start such a task again afterwards.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ProbedConfiguration {
    generation: u64,
    layers: Vec<Weak<ServerConfigurationBlock>>,
}

impl ProbedConfiguration {
    /// The configuration made of `layers`, with the files of the configuration
    /// load `generation`.
    pub(crate) fn new<'a>(
        generation: u64,
        layers: impl Iterator<Item = &'a Arc<ServerConfigurationBlock>>,
    ) -> Self {
        Self {
            generation,
            layers: layers.map(Arc::downgrade).collect(),
        }
    }

    /// Whether the server or a request still uses the configuration, and no
    /// reload has replaced the files.
    fn is_in_use(&self) -> bool {
        self.generation == crate::connections::current_generation()
            && self.layers.iter().all(|layer| layer.strong_count() > 0)
    }
}

struct ProbeRun {
    state_map: HealthCheckStateMap,
    event_sink: Arc<ferric_observability::CompositeEventSink>,
    metrics_resolved_ip: bool,
}

impl ProbeRun {
    async fn probe_all(&self, probes_due: Vec<Arc<ResolvedUpstream>>) {
        // Aborts the probes if the health check task is aborted.
        let mut probe_tasks = tokio::task::JoinSet::new();
        let aggregated_probe_results: Arc<AggregatedProbeResults> =
            Arc::new(dashmap::DashMap::default());
        let metrics_resolved_ip = self.metrics_resolved_ip;

        for probe_target in probes_due {
            let state_map = Arc::clone(&self.state_map);
            let aggregated_probe_results = Arc::clone(&aggregated_probe_results);
            let event_sink = self.event_sink.clone();
            probe_tasks.spawn(async move {
                let result = probe_upstream(&probe_target).await;
                if metrics_resolved_ip {
                    process_probe_result(
                        &probe_target,
                        &probe_target.inner.settings.health_check,
                        &[(probe_target.clone(), result)],
                        &state_map,
                        &event_sink,
                        metrics_resolved_ip,
                    );
                } else {
                    let backend = ResolvedUpstream {
                        connect_to: None,
                        ..ResolvedUpstream::clone(&probe_target)
                    };
                    aggregated_probe_results
                        .entry(backend)
                        .or_default()
                        .push((probe_target, result));
                }
            });
        }

        // A probe task that panicked only loses its own result; the others still report.
        while probe_tasks.join_next().await.is_some() {}

        for value in aggregated_probe_results.iter() {
            process_probe_result(
                value.key(),
                &value.key().inner.settings.health_check,
                value.value(),
                &self.state_map,
                &self.event_sink,
                metrics_resolved_ip,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::error::ProxyError;
    use crate::types::health::{HealthCheckMethod, HealthCheckState, HealthPhase};
    use dashmap::DashMap;
    use rustc_hash::FxBuildHasher;
    use std::assert_matches;
    use tokio::io::AsyncReadExt as _;

    fn backend(url: &str) -> Arc<ResolvedUpstream> {
        Arc::new(ResolvedUpstream {
            proxy_to: url.to_string(),
            connect_to: None,
            proxy_unix: None,
            inner: crate::types::upstream::UpstreamInner {
                weight: 1,
                mtls: None,
                priority: 0,
                connection_timeout: None,
                idle_timeout: Duration::from_secs(60),
                limit: None,
                settings: Arc::default(),
            },
            dns_status: crate::types::upstream::DnsResolutionStatus::NotApplicable,
        })
    }

    /// A backend for one address behind a hostname, as strict DNS produces.
    fn backend_at(url: &str, ip: &str) -> Arc<ResolvedUpstream> {
        Arc::new(ResolvedUpstream {
            connect_to: Some(format!("{ip}:80").parse().expect("test address")),
            ..(*backend(url)).clone()
        })
    }

    #[test]
    fn scattered_probe_results_do_not_add_up() {
        // Requirement: `consecutive_fails` and `consecutive_passes` count
        // probes in a row, so one result of the other kind starts over.
        let event_sink = ferric_observability::CompositeEventSink::new(vec![]);
        let state_map: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
        let config = UpstreamHealthCheckConfig {
            consecutive_fails: 2,
            consecutive_passes: 2,
            ..Default::default()
        };
        let upstream = backend("http://localhost:8080");
        let healthy_after = |status: u16| {
            let result = ProbeResult {
                response_time: Duration::from_millis(1),
                outcome: Ok(ProbeResponse { status, body: None }),
            };
            process_probe_result(
                &upstream,
                &config,
                &[(upstream.clone(), result)],
                &state_map,
                &event_sink,
                false,
            );
            state_map.get(&upstream).expect("probed").phase.is_healthy()
        };

        assert!(healthy_after(500));
        assert!(healthy_after(200));
        assert!(healthy_after(500), "two failures with a pass between them");
        assert!(!healthy_after(500), "two failures in a row");

        assert!(!healthy_after(200));
        assert!(!healthy_after(500));
        assert!(
            !healthy_after(200),
            "two passes with a failure between them"
        );
        assert!(healthy_after(200), "two passes in a row");
    }

    #[test]
    fn test_health_state_transition_to_unhealthy() {
        let event_sink = ferric_observability::CompositeEventSink::new(vec![]);
        let state_map: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
        let config = UpstreamHealthCheckConfig {
            consecutive_fails: 2,
            ..Default::default()
        };

        let result = vec![(
            backend("http://localhost:8080"),
            ProbeResult {
                response_time: Duration::from_millis(100),
                outcome: Ok(ProbeResponse {
                    status: 500,
                    body: None,
                }),
            },
        )];

        process_probe_result(
            &backend("http://localhost:8080"),
            &config,
            &result,
            &state_map,
            &event_sink,
            false,
        );
        process_probe_result(
            &backend("http://localhost:8080"),
            &config,
            &result,
            &state_map,
            &event_sink,
            false,
        );

        let state = state_map.get(&backend("http://localhost:8080")).unwrap();
        assert_eq!(
            state.phase,
            HealthPhase::Unhealthy {
                fails: 2,
                consecutive_passes: 0
            }
        );
    }

    #[test]
    fn test_health_state_recovery() {
        let event_sink = ferric_observability::CompositeEventSink::new(vec![]);
        let state_map: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
        let config = UpstreamHealthCheckConfig {
            consecutive_fails: 2,
            consecutive_passes: 2,
            ..Default::default()
        };

        let is_healthy = || is_upstream_healthy(&state_map, &backend("http://localhost:8080"));

        let fail_result = vec![(
            backend("http://localhost:8080"),
            ProbeResult {
                response_time: Duration::from_millis(100),
                outcome: Ok(ProbeResponse {
                    status: 500,
                    body: None,
                }),
            },
        )];
        process_probe_result(
            &backend("http://localhost:8080"),
            &config,
            &fail_result,
            &state_map,
            &event_sink,
            false,
        );
        process_probe_result(
            &backend("http://localhost:8080"),
            &config,
            &fail_result,
            &state_map,
            &event_sink,
            false,
        );

        assert!(!is_healthy(), "two failures in a row");

        let success_result = vec![(
            backend("http://localhost:8080"),
            ProbeResult {
                response_time: Duration::from_millis(100),
                outcome: Ok(ProbeResponse {
                    status: 200,
                    body: None,
                }),
            },
        )];

        process_probe_result(
            &backend("http://localhost:8080"),
            &config,
            &success_result,
            &state_map,
            &event_sink,
            false,
        );
        assert!(!is_healthy(), "one pass of the two required");
        process_probe_result(
            &backend("http://localhost:8080"),
            &config,
            &success_result,
            &state_map,
            &event_sink,
            false,
        );

        assert!(is_healthy(), "two passes in a row");
        let state = state_map.get(&backend("http://localhost:8080")).unwrap();
        assert_eq!(
            state.phase,
            HealthPhase::Healthy {
                consecutive_fails: 0
            }
        );
    }

    #[test]
    fn a_failed_probe_names_each_cause_once() {
        // Requirement: the log shows why a probe failed, and a chain of
        // sources does not repeat what the message already says.
        use std::error::Error as _;

        let invalid = "http://".parse::<http::Uri>().unwrap_err();
        let text = format!("Invalid URL: {invalid}");
        assert_eq!(with_causes(&ProbeError::InvalidUrl(invalid)), text);

        let refused_request = hyper::Request::builder()
            .method("NOT A METHOD")
            .body(())
            .unwrap_err();
        let text = format!("Failed to build request: {refused_request}");
        assert_eq!(
            with_causes(&ProbeError::BuildRequest(refused_request)),
            text
        );

        assert_eq!(with_causes(&ProbeError::Timeout), "Request timeout");

        let refused = std::io::Error::other("refused");
        let request = ProbeError::Request(Box::new(ProxyError::BuildProxyHeader(refused)));
        assert_eq!(
            request.to_string(),
            "Request error: PROXY protocol write failed: refused"
        );
        assert!(request.source().is_none());
    }

    #[tokio::test]
    async fn a_truncated_body_is_a_body_read_error() {
        // Requirement: the log tells a response that ends early from a request
        // that got no response, and names the cause once.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut upstream =
            (*backend(&format!("http://{}", listener.local_addr().unwrap()))).clone();
        let settings = Arc::make_mut(&mut upstream.inner.settings);
        settings.health_check.method = HealthCheckMethod::Get;
        settings.health_check.body_match = Some("ok".to_string());
        let upstream = Arc::new(upstream);
        let serve = async {
            // Unread bytes would make the close reset the connection.
            let mut stream = accept_request(&listener).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nok")
                .await
                .unwrap();
        };

        let (result, ()) = tokio::join!(probe_upstream(&upstream), serve);
        assert_eq!(
            with_causes(&result.outcome.unwrap_err()),
            "Body read error: error reading a body from connection: \
             end of file before message length reached"
        );
    }

    /// An upstream at `address` whose probes look for `ok` in the body.
    fn backend_with_checked_body(address: SocketAddr, timeout: Duration) -> Arc<ResolvedUpstream> {
        let mut upstream = (*backend(&format!("http://{address}"))).clone();
        let health_check = &mut Arc::make_mut(&mut upstream.inner.settings).health_check;
        health_check.method = HealthCheckMethod::Get;
        health_check.body_match = Some("ok".to_string());
        health_check.timeout = timeout;
        Arc::new(upstream)
    }

    /// Accepts a connection and reads the head of the request on it.
    async fn accept_request(listener: &tokio::net::TcpListener) -> tokio::net::TcpStream {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            assert_ne!(stream.read_buf(&mut request).await.unwrap(), 0);
        }
        stream
    }

    // Requirement: `timeout` limits the whole probe, so a backend that stops in
    // the middle of a response cannot hold up the checks of the others.
    #[tokio::test]
    async fn a_stalled_body_ends_in_a_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let upstream = backend_with_checked_body(address, Duration::from_millis(300));
        let serve = async {
            let mut stream = accept_request(&listener).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nok")
                .await
                .unwrap();
            stream
        };
        let probe = tokio::time::timeout(Duration::from_secs(30), probe_upstream(&upstream));
        let (result, _open_connection) = tokio::join!(probe, serve);
        assert_matches!(result.unwrap().outcome, Err(ProbeError::Timeout));
    }

    // Requirement: an endless body uses a bounded amount of memory, and text at
    // its start is still found.
    #[tokio::test]
    async fn only_the_start_of_a_long_body_is_read() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let upstream = backend_with_checked_body(address, Duration::from_secs(20));
        let serve = async {
            let mut stream = accept_request(&listener).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\n\r\nok")
                .await
                .unwrap();
            let filler = vec![b' '; 64 * 1024];
            // Ends when the probe closes the connection.
            while stream.write_all(&filler).await.is_ok() {}
        };
        let (result, ()) = tokio::join!(probe_upstream(&upstream), serve);
        let config = &upstream.inner.settings.health_check;
        assert_matches!(probe_verdict(config, &result), ProbeVerdict::Passed);
        let body = result.outcome.unwrap().body.unwrap();
        assert_eq!(body.len(), MAX_CHECKED_BODY);
    }

    // Requirement: a reload aborts the health check task, and its probes end
    // with it.
    #[tokio::test]
    async fn aborting_the_task_aborts_its_probes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let upstream = backend_with_checked_body(address, Duration::from_hours(1));
        let task = tokio::spawn(async move {
            ProbeRun {
                state_map: Arc::default(),
                event_sink: Arc::new(ferric_observability::CompositeEventSink::new(vec![])),
                metrics_resolved_ip: true,
            }
            .probe_all(vec![upstream])
            .await;
        });
        let mut stream = accept_request(&listener).await;
        task.abort();
        let closed = tokio::time::timeout(Duration::from_secs(20), async {
            stream.read_to_end(&mut Vec::new()).await
        });
        assert!(closed.await.is_ok(), "the probe is still connected");
    }

    #[test]
    fn a_head_probe_ignores_the_expected_body() {
        // Requirement: `body_match` applies only to GET, as a HEAD response has no body.
        let result = ProbeResult {
            response_time: Duration::from_millis(1),
            outcome: Ok(ProbeResponse {
                status: 200,
                body: None,
            }),
        };
        let config = |method| UpstreamHealthCheckConfig {
            body_match: Some("ok".to_string()),
            method,
            ..Default::default()
        };
        assert_matches!(
            probe_verdict(&config(HealthCheckMethod::Head), &result),
            ProbeVerdict::Passed
        );
        assert_matches!(
            probe_verdict(&config(HealthCheckMethod::Get), &result),
            ProbeVerdict::Failed
        );
    }

    #[test]
    fn test_response_time_threshold() {
        let event_sink = ferric_observability::CompositeEventSink::new(vec![]);
        let state_map: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
        let config = UpstreamHealthCheckConfig {
            response_time_threshold: Some(Duration::from_millis(50)),
            consecutive_fails: 1,
            ..Default::default()
        };

        let result_fast = vec![(
            backend("http://localhost:8080"),
            ProbeResult {
                response_time: Duration::from_millis(30),
                outcome: Ok(ProbeResponse {
                    status: 200,
                    body: None,
                }),
            },
        )];
        process_probe_result(
            &backend("http://localhost:8080"),
            &config,
            &result_fast,
            &state_map,
            &event_sink,
            false,
        );

        let is_healthy = state_map
            .get(&backend("http://localhost:8080"))
            .unwrap()
            .phase
            .is_healthy();
        assert!(is_healthy);

        let result_slow = vec![(
            backend("http://localhost:8080"),
            ProbeResult {
                response_time: Duration::from_millis(100),
                outcome: Ok(ProbeResponse {
                    status: 200,
                    body: None,
                }),
            },
        )];
        process_probe_result(
            &backend("http://localhost:8080"),
            &config,
            &result_slow,
            &state_map,
            &event_sink,
            false,
        );

        let state = state_map.get(&backend("http://localhost:8080")).unwrap();
        assert_eq!(
            state.phase,
            HealthPhase::Unhealthy {
                fails: 1,
                consecutive_passes: 0
            }
        );
    }

    #[test]
    fn test_body_match_success() {
        let event_sink = ferric_observability::CompositeEventSink::new(vec![]);
        let state_map: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
        let config = UpstreamHealthCheckConfig {
            body_match: Some("ok".to_string()),
            method: HealthCheckMethod::Get,
            consecutive_fails: 1,
            ..Default::default()
        };

        let result = vec![(
            backend("http://localhost:8080"),
            ProbeResult {
                response_time: Duration::from_millis(50),
                outcome: Ok(ProbeResponse {
                    status: 200,
                    body: Some(b"status: ok".to_vec()),
                }),
            },
        )];
        process_probe_result(
            &backend("http://localhost:8080"),
            &config,
            &result,
            &state_map,
            &event_sink,
            false,
        );

        let is_healthy = state_map
            .get(&backend("http://localhost:8080"))
            .unwrap()
            .phase
            .is_healthy();
        assert!(is_healthy);
    }

    #[test]
    fn test_body_match_failure() {
        let event_sink = ferric_observability::CompositeEventSink::new(vec![]);
        let state_map: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
        let config = UpstreamHealthCheckConfig {
            body_match: Some("ok".to_string()),
            method: HealthCheckMethod::Get,
            consecutive_fails: 1,
            ..Default::default()
        };

        let result = vec![(
            backend("http://localhost:8080"),
            ProbeResult {
                response_time: Duration::from_millis(50),
                outcome: Ok(ProbeResponse {
                    status: 200,
                    body: Some(b"status: fail".to_vec()),
                }),
            },
        )];
        process_probe_result(
            &backend("http://localhost:8080"),
            &config,
            &result,
            &state_map,
            &event_sink,
            false,
        );

        let is_healthy = state_map
            .get(&backend("http://localhost:8080"))
            .unwrap()
            .phase
            .is_healthy();
        assert!(!is_healthy);
    }

    #[test]
    fn test_is_upstream_healthy() {
        let state_map: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));

        assert!(is_upstream_healthy(
            &state_map,
            &backend("http://localhost:8080")
        ));

        state_map.insert(
            backend("http://localhost:8080"),
            HealthCheckState {
                phase: HealthPhase::Unhealthy {
                    fails: 2,
                    consecutive_passes: 0,
                },
                ..Default::default()
            },
        );

        assert!(!is_upstream_healthy(
            &state_map,
            &backend("http://localhost:8080")
        ));
    }

    #[test]
    fn health_state_is_tracked_per_resolved_address() {
        let state_map: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
        let event_sink = ferric_observability::CompositeEventSink::new(vec![]);
        let config = UpstreamHealthCheckConfig {
            consecutive_fails: 1,
            ..Default::default()
        };
        let failure = vec![(
            backend_at("http://backend:3000", "10.0.0.1"),
            ProbeResult {
                response_time: Duration::from_millis(10),
                outcome: Ok(ProbeResponse {
                    status: 503,
                    body: None,
                }),
            },
        )];

        // Two addresses behind one hostname, which is what strict DNS produces.
        let first = backend_at("http://backend:3000", "10.0.0.1");
        let second = backend_at("http://backend:3000", "10.0.0.2");

        process_probe_result(&first, &config, &failure, &state_map, &event_sink, false);

        assert!(!is_upstream_healthy(&state_map, &first));
        assert!(
            is_upstream_healthy(&state_map, &second),
            "one unreachable address must not mark the other address behind the same hostname unhealthy"
        );
    }

    #[test]
    fn a_hostname_without_addresses_keys_on_the_configured_url() {
        let state_map: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
        let event_sink = ferric_observability::CompositeEventSink::new(vec![]);
        let config = UpstreamHealthCheckConfig {
            consecutive_fails: 1,
            ..Default::default()
        };
        let failure = vec![(
            backend("http://backend:3000"),
            ProbeResult {
                response_time: Duration::from_millis(10),
                outcome: Ok(ProbeResponse {
                    status: 503,
                    body: None,
                }),
            },
        )];

        let upstream = backend("http://backend:3000");
        process_probe_result(&upstream, &config, &failure, &state_map, &event_sink, false);

        assert!(!is_upstream_healthy(&state_map, &upstream));
        assert!(
            is_upstream_healthy(&state_map, &backend("http://other:3000")),
            "a different upstream must keep its own state"
        );
    }

    #[tokio::test]
    async fn hosts_with_the_same_upstream_share_the_probes() {
        const INTERVAL: Duration = Duration::from_millis(200);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut target = (*backend(&format!("http://{}", listener.local_addr().unwrap()))).clone();
        let settings = Arc::make_mut(&mut target.inner.settings);
        settings.health_check.enabled = true;
        settings.health_check.interval = INTERVAL;
        let upstream = Upstream::Static(crate::types::upstream::StaticUpstream {
            url: target.proxy_to,
            target: ConnectTarget::Literal,
            inner: target.inner,
        });

        let state_map: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
        let hosts = [(); 2].map(|()| {
            spawn_health_check_task(
                vec![upstream.clone()],
                state_map.clone(),
                Arc::default(),
                &tokio::runtime::Handle::current(),
                Arc::new(ferric_observability::CompositeEventSink::new(vec![])),
                false,
                ProbedConfiguration::new(crate::connections::current_generation(), [].into_iter()),
            )
        });

        let start = tokio::time::Instant::now();
        for _ in 0..6 {
            let accepted = tokio::time::timeout(Duration::from_secs(30), listener.accept());
            drop(accepted.await.expect("another probe").unwrap());
        }
        for host in hosts {
            host.abort();
        }
        // The first probe comes at once, so six take about five intervals.
        assert!(start.elapsed() >= INTERVAL * 4);
    }
}
