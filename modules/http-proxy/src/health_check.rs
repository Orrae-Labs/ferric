//! Active health check task for probing upstream backends.

use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use tokio::io::AsyncWriteExt as _;
use tokio::time::sleep_until;

use ferron_core::cast::usize_to_f64;
use ferron_core::config::ServerConfigurationBlock;

use crate::types::error::with_causes;
use crate::types::health::{
    ExpectedStatusCodes, HealthCheckMethod, HealthCheckState, HealthCheckStateMap,
    UpstreamHealthCheckConfig,
};
use crate::types::upstream::{
    ConnectionSetup, MtlsCredentials, ProxyHeader, ResolvedUpstream, Upstream,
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

/// Address iterator produced by [`PinnedResolver`].
#[derive(Debug)]
struct PinnedAddrs(Vec<std::net::SocketAddr>);

impl Iterator for PinnedAddrs {
    type Item = std::net::SocketAddr;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            None
        } else {
            Some(self.0.remove(0))
        }
    }
}

impl tower_service::Service<hyper_util::client::legacy::connect::dns::Name> for PinnedResolver {
    type Response = PinnedAddrs;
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
            Box::pin(std::future::ready(Ok(PinnedAddrs(vec![addr]))))
        } else {
            let mut gai = hyper_util::client::legacy::connect::dns::GaiResolver::new();
            let resolved = tower_service::Service::call(&mut gai, name);
            Box::pin(async move { Ok(PinnedAddrs(resolved.await?.collect())) })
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
    if connection.http2_only {
        builder.enable_http2().wrap_connector(inner)
    } else if connection.http2 {
        builder.enable_http1().enable_http2().wrap_connector(inner)
    } else {
        builder.enable_http1().wrap_connector(inner)
    }
}

/// Health check probe result.
#[derive(Clone, Debug)]
struct ProbeResult {
    status_code: Option<u16>,
    response_time: Duration,
    body: Option<Vec<u8>>,
    error: Option<String>,
}

/// Execute a single health check probe against an upstream.
///
/// Returns a `ProbeResult` containing the HTTP status, response time, optional body,
/// and any error that occurred.
#[inline]
async fn probe_upstream(upstream: &Arc<ResolvedUpstream>) -> ProbeResult {
    let config = &upstream.settings.health_check;
    let start = SystemTime::now();
    let method = config.method.as_str();
    let uri = &config.uri;
    let timeout = config.timeout;
    let no_verification = config.no_verification;

    // The request keeps the hostname as its authority so the `Host` header and
    // the TLS server name stay correct, while the connector is pinned to the
    // address this probe reports on.
    let full_url = format!("{}{}", upstream.proxy_to.trim_end_matches('/'), uri);

    let result = execute_probe_request(
        &full_url,
        method,
        timeout,
        config.body_match.as_deref(),
        ProbeClientOptions {
            no_verification,
            mtls: upstream.mtls.clone(),
            pinned: upstream.connect_to,
            unix_socket: upstream.proxy_unix.as_deref(),
            connection: &upstream.settings.connection,
        },
    )
    .await;

    let response_time = start
        .elapsed()
        .unwrap_or_else(|_| Duration::from_secs(timeout.as_secs() + 1));

    match result {
        Ok((status, body)) => ProbeResult {
            status_code: Some(status),
            response_time,
            body,
            error: None,
        },
        Err(e) => ProbeResult {
            status_code: None,
            response_time,
            body: None,
            error: Some(e),
        },
    }
}

/// Settings for the HTTP client one probe uses.
struct ProbeClientOptions<'a> {
    /// Disable TLS certificate verification.
    no_verification: bool,
    /// Client certificate for mutual TLS.
    mtls: Option<Arc<MtlsCredentials>>,
    /// Address the connection is pinned to, if any.
    pinned: Option<std::net::SocketAddr>,
    /// Unix socket to connect to instead of an address.
    unix_socket: Option<&'a str>,
    /// How requests connect to the backend.
    connection: &'a ConnectionSetup,
}

/// Execute an HTTP probe request using hyper-util + hyper-rustls.
///
/// Supports both HTTP and HTTPS with native certificate store and webpki-roots fallback.
/// When `client.no_verification` is true, TLS certificate verification is disabled.
#[inline]
async fn execute_probe_request(
    url: &str,
    method: &str,
    timeout: Duration,
    body_match: Option<&str>,
    client: ProbeClientOptions<'_>,
) -> Result<(u16, Option<Vec<u8>>), String> {
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::Request;

    let url_parsed_result: Result<http::Uri, _> =
        url.parse().map_err(|e| format!("Invalid URL: {e}"));
    let url_parsed = match url_parsed_result {
        Ok(uri) => uri,
        Err(e) => {
            if url.contains("://") {
                return Err(e);
            }
            let url = format!("http://{url}");
            url.parse::<http::Uri>()
                .map_err(|e| format!("Invalid URL: {e}"))?
        }
    };

    let req = Request::builder()
        .method(method.to_uppercase().as_str())
        .uri(url_parsed)
        .header("User-Agent", "Ferron")
        .header("Connection", "close")
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("Failed to build request: {e}"))?;
    let resp = match tokio::time::timeout(timeout, send_probe(client, req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return Err(format!("Request error: {}", with_causes(&*e))),
        Err(_) => return Err("Request timeout".to_string()),
    };

    let status_code = resp.status().as_u16();

    // Only read body when necessary (GET + body_match present). This avoids
    // allocating and reading the full body when probes do not require it.
    let body = if method.eq_ignore_ascii_case("GET") && body_match.is_some() {
        use http_body_util::BodyExt;
        match resp.collect().await {
            Ok(body_bytes) => {
                let bytes = body_bytes.to_bytes();
                if bytes.is_empty() {
                    None
                } else {
                    Some(bytes.to_vec())
                }
            }
            Err(e) => return Err(format!("Body read error: {e}")),
        }
    } else {
        None
    };

    Ok((status_code, body))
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
        no_verification,
        mtls,
        pinned,
        unix_socket,
        connection,
    } = options;
    let mut tls_config = crate::proxy::cached_tls_config(
        connection.http2,
        connection.http2_only,
        no_verification,
        mtls,
        connection.ca_bundle.clone(),
    )
    .deref()
    .to_owned();
    // The connector builder sets ALPN itself and panics on a config that has it.
    tls_config.alpn_protocols.clear();
    let mut client = Client::builder(TokioExecutor::new());
    // Without TLS nothing negotiates the protocol, so `http2` alone means that
    // the backend speaks HTTP/2.
    let is_https = request.uri().scheme() == Some(&http::uri::Scheme::HTTPS);
    client.http2_only(connection.http2_only || (connection.http2 && !is_https));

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

/// Whether one probe result meets the status, response time and body expectations.
fn probe_succeeded(config: &UpstreamHealthCheckConfig, result: &ProbeResult) -> bool {
    result.status_code.is_some_and(|status| {
        let status_ok = config.expect_status.matches(status);

        let time_ok = config
            .response_time_threshold
            .is_none_or(|threshold| result.response_time <= threshold);

        let body_ok = config.method != HealthCheckMethod::Get
            || config.body_match.as_ref().is_none_or(|body_match| {
                result
                    .body
                    .as_ref()
                    .is_some_and(|body| String::from_utf8_lossy(body).contains(body_match))
            });

        status_ok && time_ok && body_ok
    })
}

/// Short label for the expected status codes, used in failure messages.
const fn expected_status_label(expected: &ExpectedStatusCodes) -> &'static str {
    match expected {
        ExpectedStatusCodes::Successful => "2xx",
        ExpectedStatusCodes::SuccessfulOrRedirect => "2xx/3xx",
        ExpectedStatusCodes::Specific(_)
        | ExpectedStatusCodes::Any(_)
        | ExpectedStatusCodes::Range(..) => "custom",
    }
}

/// Update health state after a successful probe; logs recovery.
fn record_probe_success(
    state: &mut HealthCheckState,
    upstream: &Arc<ResolvedUpstream>,
    config: &UpstreamHealthCheckConfig,
    result: &ProbeResult,
    now: SystemTime,
    event_sink: &ferron_observability::CompositeEventSink,
) {
    if state.is_healthy {
        state.consecutive_pass_count = 0;
        state.consecutive_fail_count = 0;
    } else {
        state.consecutive_pass_count += 1;
        if state.consecutive_pass_count >= config.consecutive_passes {
            state.is_healthy = true;
            state.consecutive_pass_count = 0;
            state.consecutive_fail_count = 0;
            let (health_attrs, upstream_log_id) = crate::upstream::health_upstream_attrs(upstream);
            event_sink.emit(ferron_observability::Event::Log(
                ferron_observability::LogEvent {
                    level: ferron_observability::LogLevel::Info,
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
    }
    state.last_success_time = Some(now);
    state.last_probe_status = result.status_code;
    state.last_probe_error = None;
}

/// Update health state after a failed probe; logs the transition to unhealthy.
fn record_probe_failure(
    state: &mut HealthCheckState,
    upstream: &Arc<ResolvedUpstream>,
    config: &UpstreamHealthCheckConfig,
    result: &ProbeResult,
    now: SystemTime,
    event_sink: &ferron_observability::CompositeEventSink,
) {
    state.consecutive_fail_count += 1;
    state.consecutive_pass_count = 0;

    if state.is_healthy && state.consecutive_fail_count >= config.consecutive_fails {
        state.is_healthy = false;
        let error_msg = result.error.clone().unwrap_or_else(|| {
            format!(
                "Status {} (expected {})",
                result.status_code.unwrap_or(0),
                expected_status_label(&config.expect_status)
            )
        });
        let (health_attrs, upstream_log_id) = crate::upstream::health_upstream_attrs(upstream);
        event_sink.emit(ferron_observability::Event::Log(
            ferron_observability::LogEvent {
                level: ferron_observability::LogLevel::Warn,
                message: format!(
                    "Upstream {} marked unhealthy: {} ({}/{})",
                    upstream_log_id,
                    error_msg,
                    state.consecutive_fail_count,
                    config.consecutive_fails
                ),
                summary: "Upstream marked unhealthy".into(),
                target: super::LOG_TARGET,
                attributes: health_attrs,
                trace_context: None,
            },
        ));
    }

    state.last_failure_time = Some(now);
    state.last_probe_error.clone_from(&result.error);
}

/// Process a probe result and update health check state.
#[inline]
fn process_probe_result(
    upstream: &ResolvedUpstream,
    config: &UpstreamHealthCheckConfig,
    result: &[(Arc<ResolvedUpstream>, ProbeResult)],
    state_map: &HealthCheckStateMap,
    event_sink: &ferron_observability::CompositeEventSink,
    metrics_resolved_ip: bool,
) {
    if result.is_empty() {
        // Nothing to process!
        return;
    }

    let now = SystemTime::now();
    let mut successes: usize = 0;
    let mut failures: usize = 0;

    for (upstream, result) in result {
        let mut state = state_map.entry(Arc::clone(upstream)).or_default();
        if probe_succeeded(config, result) {
            successes += 1;
            record_probe_success(&mut state, upstream, config, result, now, event_sink);
        } else {
            failures += 1;
            record_probe_failure(&mut state, upstream, config, result, now, event_sink);
        }
    }

    // Average of all response times (an empty `result` returned early above)
    let duration_secs = result
        .iter()
        .map(|r| r.1.response_time.as_secs_f64())
        .sum::<f64>()
        / usize_to_f64(result.len());

    emit_probe_metrics(
        upstream,
        duration_secs,
        (successes, failures),
        event_sink,
        metrics_resolved_ip,
    );
}

/// Emit the probe duration and the success, failure or partial-success metric.
fn emit_probe_metrics(
    upstream: &ResolvedUpstream,
    duration_secs: f64,
    (successes, failures): (usize, usize),
    event_sink: &ferron_observability::CompositeEventSink,
    metrics_resolved_ip: bool,
) {
    use ferron_observability::{Event, MetricAttributeValue, MetricEvent, MetricType, MetricValue};

    // Same attribute set as the other backend scoped proxy metrics, so the
    // metric name maps to one Prometheus series per backend.
    let mut health_attrs = Vec::with_capacity(4);
    health_attrs.push((
        "ferron.proxy.backend_url",
        MetricAttributeValue::String(upstream.proxy_to.clone()),
    ));
    if let Some(ref unix_path) = upstream.proxy_unix {
        health_attrs.push((
            "ferron.proxy.backend_unix_path",
            MetricAttributeValue::String(unix_path.clone()),
        ));
    }
    health_attrs.extend(crate::metrics::resolved_ip_attrs(
        metrics_resolved_ip,
        upstream,
    ));

    event_sink.emit(Event::Metric(MetricEvent {
        name: "ferron.proxy.health.duration",
        attributes: health_attrs.clone(),
        ty: MetricType::Histogram(None),
        value: MetricValue::F64(duration_secs),
        unit: Some("s"),
        description: Some("Duration of active health check probe."),
        trace_context: None,
    }));

    if successes == 0 {
        event_sink.emit(Event::Metric(MetricEvent {
            name: "ferron.proxy.health.failure",
            attributes: health_attrs,
            ty: MetricType::Counter,
            value: MetricValue::U64(1),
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
            ty: MetricType::Counter,
            value: MetricValue::U64(1),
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
            ty: MetricType::Gauge,
            value: MetricValue::F64(ratio),
            unit: Some("{probe}"),
            description: Some("Partially successful active health check probes (percentage of successes in 0.0-1.0 scale)."),
            trace_context: None,
        }));
    }
}

/// Check if an upstream URL is healthy based on active health checks.
///
/// Returns true if health checks are disabled for this upstream or if it's currently healthy.
/// Returns false if health checks are enabled and the upstream is marked unhealthy.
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
    state_map.get(upstream).is_none_or(|state| state.is_healthy)
}
///
/// This task will periodically probe all upstreams with health checks enabled
/// and update the health state map accordingly.
///
/// The task ends once `configuration` is no longer in use.
///
/// The task is spawned on the provided runtime handle (typically the secondary runtime)
/// to avoid requiring a Tokio context in the pipeline stage.
#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn spawn_health_check_task(
    upstreams: Vec<Upstream>,
    state_map: HealthCheckStateMap,
    runtime_handle: &tokio::runtime::Handle,
    event_sink: Arc<ferron_observability::CompositeEventSink>,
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
                let upstreams = resolve_probe_upstreams(upstream, &run.event_sink).await;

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

/// Human-readable description of an upstream for the health check startup log.
fn upstream_description(upstream: &Upstream) -> String {
    match upstream {
        Upstream::Static(cfg) => cfg.unix_socket.as_ref().map_or_else(
            || {
                if !cfg.logical_dns && !crate::types::upstream::is_ip_literal_or_localhost(&cfg.url)
                {
                    format!("StrictDns({})", cfg.url)
                } else {
                    format!("Static({})", cfg.url)
                }
            },
            |sock| format!("StaticUnix({sock} => {})", cfg.url),
        ),
        Upstream::Srv(cfg) => format!("SRV({})", cfg.srv_name),
    }
}

/// Log that a health check is starting for an upstream.
fn log_health_check_init(
    event_sink: &ferron_observability::CompositeEventSink,
    upstream: &Upstream,
    config: &UpstreamHealthCheckConfig,
) {
    let upstream_desc = upstream_description(upstream);
    event_sink.emit(ferron_observability::Event::Log(
        ferron_observability::LogEvent {
            level: ferron_observability::LogLevel::Debug,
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
                    ferron_observability::LogAttributeValue::String(upstream_desc),
                ),
                (
                    "ferron.proxy.health.method",
                    ferron_observability::LogAttributeValue::String(
                        config.method.as_str().to_string(),
                    ),
                ),
                (
                    "ferron.proxy.health.uri",
                    ferron_observability::LogAttributeValue::String(config.uri.clone()),
                ),
            ],
            trace_context: None,
        },
    ));
}

/// Resolve an upstream to its backends, giving up (and logging) after 5 seconds.
async fn resolve_probe_upstreams(
    upstream: &Upstream,
    event_sink: &ferron_observability::CompositeEventSink,
) -> Vec<Arc<ResolvedUpstream>> {
    let (upstream_type, upstream_address) = match upstream {
        Upstream::Static(cfg) => ("static", cfg.url.clone()),
        Upstream::Srv(cfg) => ("srv", cfg.srv_name.clone()),
    };
    let timeout_result =
        tokio::time::timeout(Duration::from_secs(5), upstream.clone().resolve()).await;
    if timeout_result.is_err() {
        event_sink.emit(ferron_observability::Event::Log(
            ferron_observability::LogEvent {
                level: ferron_observability::LogLevel::Warn,
                message: format!(
                    "Timeout (5s) while resolving {upstream_type} upstream {upstream_address}"
                ),
                summary: "Timeout while resolving upstream".into(),
                target: super::LOG_TARGET,
                attributes: vec![
                    (
                        "ferron.proxy.health_upstream_address",
                        ferron_observability::LogAttributeValue::String(upstream_address),
                    ),
                    (
                        "ferron.proxy.health_upstream_type",
                        ferron_observability::LogAttributeValue::StaticStr(upstream_type),
                    ),
                ],
                trace_context: None,
            },
        ));
    }
    timeout_result.unwrap_or_default()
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

/// State shared by every probe round of one health check task.
struct ProbeRun {
    state_map: HealthCheckStateMap,
    event_sink: Arc<ferron_observability::CompositeEventSink>,
    metrics_resolved_ip: bool,
}

impl ProbeRun {
    /// Probe every due backend concurrently, then report the results.
    async fn probe_all(&self, probes_due: Vec<Arc<ResolvedUpstream>>) {
        let mut probe_tasks = Vec::new();
        let aggregated_probe_results: Arc<AggregatedProbeResults> =
            Arc::new(dashmap::DashMap::default());
        let metrics_resolved_ip = self.metrics_resolved_ip;

        for probe_target in probes_due {
            let state_map = Arc::clone(&self.state_map);
            let aggregated_probe_results = Arc::clone(&aggregated_probe_results);
            let event_sink = self.event_sink.clone();
            probe_tasks.push(tokio::spawn(async move {
                let result = probe_upstream(&probe_target).await;
                if metrics_resolved_ip {
                    process_probe_result(
                        &probe_target,
                        &probe_target.settings.health_check,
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
            }));
        }

        for task in probe_tasks {
            // A probe task that panicked only loses its own result; the others still report.
            let _probe_task_result = task.await;
        }

        for value in aggregated_probe_results.iter() {
            process_probe_result(
                value.key(),
                &value.key().settings.health_check,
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
    use crate::types::health::{HealthCheckMethod, HealthCheckState};
    use dashmap::DashMap;
    use rustc_hash::FxBuildHasher;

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
        let event_sink = ferron_observability::CompositeEventSink::new(vec![]);
        let state_map: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
        let config = UpstreamHealthCheckConfig {
            consecutive_fails: 2,
            consecutive_passes: 2,
            ..Default::default()
        };
        let upstream = backend("http://localhost:8080");
        let healthy_after = |status: u16| {
            let result = ProbeResult {
                status_code: Some(status),
                response_time: Duration::from_millis(1),
                body: None,
                error: None,
            };
            process_probe_result(
                &upstream,
                &config,
                &[(upstream.clone(), result)],
                &state_map,
                &event_sink,
                false,
            );
            state_map.get(&upstream).expect("probed").is_healthy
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
        let event_sink = ferron_observability::CompositeEventSink::new(vec![]);
        let state_map: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
        let config = UpstreamHealthCheckConfig {
            consecutive_fails: 2,
            ..Default::default()
        };

        let result = vec![(
            backend("http://localhost:8080"),
            ProbeResult {
                status_code: Some(500),
                response_time: Duration::from_millis(100),
                body: None,
                error: None,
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
        assert!(!state.is_healthy);
        assert_eq!(state.consecutive_fail_count, 2);
    }

    #[test]
    fn test_health_state_recovery() {
        let event_sink = ferron_observability::CompositeEventSink::new(vec![]);
        let state_map: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
        let config = UpstreamHealthCheckConfig {
            consecutive_fails: 2,
            consecutive_passes: 2,
            ..Default::default()
        };

        let fail_result = vec![(
            backend("http://localhost:8080"),
            ProbeResult {
                status_code: Some(500),
                response_time: Duration::from_millis(100),
                body: None,
                error: None,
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

        let success_result = vec![(
            backend("http://localhost:8080"),
            ProbeResult {
                status_code: Some(200),
                response_time: Duration::from_millis(100),
                body: None,
                error: None,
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
        process_probe_result(
            &backend("http://localhost:8080"),
            &config,
            &success_result,
            &state_map,
            &event_sink,
            false,
        );

        let state = state_map.get(&backend("http://localhost:8080")).unwrap();
        assert!(state.is_healthy);
        assert_eq!(state.consecutive_pass_count, 0);
        assert_eq!(state.consecutive_fail_count, 0);
    }

    #[test]
    fn test_response_time_threshold() {
        let event_sink = ferron_observability::CompositeEventSink::new(vec![]);
        let state_map: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
        let config = UpstreamHealthCheckConfig {
            response_time_threshold: Some(Duration::from_millis(50)),
            consecutive_fails: 1,
            ..Default::default()
        };

        let result_fast = vec![(
            backend("http://localhost:8080"),
            ProbeResult {
                status_code: Some(200),
                response_time: Duration::from_millis(30),
                body: None,
                error: None,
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
            .is_healthy;
        assert!(is_healthy);

        let result_slow = vec![(
            backend("http://localhost:8080"),
            ProbeResult {
                status_code: Some(200),
                response_time: Duration::from_millis(100),
                body: None,
                error: None,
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
        assert!(!state.is_healthy);
        assert_eq!(state.consecutive_fail_count, 1);
    }

    #[test]
    fn test_body_match_success() {
        let event_sink = ferron_observability::CompositeEventSink::new(vec![]);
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
                status_code: Some(200),
                response_time: Duration::from_millis(50),
                body: Some(b"status: ok".to_vec()),
                error: None,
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
            .is_healthy;
        assert!(is_healthy);
    }

    #[test]
    fn test_body_match_failure() {
        let event_sink = ferron_observability::CompositeEventSink::new(vec![]);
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
                status_code: Some(200),
                response_time: Duration::from_millis(50),
                body: Some(b"status: fail".to_vec()),
                error: None,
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
            .is_healthy;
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
                is_healthy: false,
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
        let event_sink = ferron_observability::CompositeEventSink::new(vec![]);
        let config = UpstreamHealthCheckConfig {
            consecutive_fails: 1,
            ..Default::default()
        };
        let failure = vec![(
            backend_at("http://backend:3000", "10.0.0.1"),
            ProbeResult {
                status_code: Some(503),
                response_time: Duration::from_millis(10),
                body: None,
                error: None,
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
        let event_sink = ferron_observability::CompositeEventSink::new(vec![]);
        let config = UpstreamHealthCheckConfig {
            consecutive_fails: 1,
            ..Default::default()
        };
        let failure = vec![(
            backend("http://backend:3000"),
            ProbeResult {
                status_code: Some(503),
                response_time: Duration::from_millis(10),
                body: None,
                error: None,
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
            unix_socket: None,
            logical_dns: false,
            dns_servers: Vec::new(),
            inner: target.inner,
        });

        let state_map: HealthCheckStateMap = Arc::new(DashMap::with_hasher(FxBuildHasher));
        let hosts = [(); 2].map(|()| {
            spawn_health_check_task(
                vec![upstream.clone()],
                state_map.clone(),
                &tokio::runtime::Handle::current(),
                Arc::new(ferron_observability::CompositeEventSink::new(vec![])),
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
