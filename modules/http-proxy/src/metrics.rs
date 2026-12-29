use std::sync::Arc;

use ferric_core::cast::usize_to_u64;
use ferric_http::HttpContext;
use ferric_http::span::HttpContextSpanExt;
use ferric_observability::{
    CompositeEventSink, Event, Measurement, MetricAttributeValue, MetricEvent, MetricValue,
    TraceAttributeValue, UnsignedOrFloat,
};

use tokio_util::sync::CancellationToken;

use crate::connections::{PoolDepth, StatsKey};
use crate::types;
use crate::types::ConnectionsTrackState;
use crate::types::dns_cache::{CacheUse, DnsCacheTtlStats, DnsCaches};

/// UCUM annotation units for metrics. The braces are part of the unit string,
/// not formatting placeholders; keeping them in constants keeps them away from
/// local variables with the same name.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const UNIT_BACKEND: &str = "{backend}";
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const UNIT_RESPONSE: &str = "{response}";
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const UNIT_STATE: &str = "{state}";

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) static PROXY_POOL_BUCKETS: &[f64] = &[0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0];
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) static PROXY_TLS_BUCKETS: &[f64] = &[0.001, 0.01, 0.05, 0.1, 0.5, 1.0, 2.0, 5.0];

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type CircuitBreakerMetrics = Vec<(
    Arc<types::upstream::ResolvedUpstream>,
    Option<types::circuit::CircuitReading>,
)>;

pub struct ProxyMetrics {
    pub selected_backends: rustc_hash::FxHashSet<Arc<types::upstream::ResolvedUpstream>>,
    pub final_selected_backend: Option<Arc<types::upstream::ResolvedUpstream>>,
    pub circuit_breaker_metrics: CircuitBreakerMetrics,
    pub connection_reused: bool,
    /// The connection of the last attempt.
    pub last_connection: ConnectionOrigin,
    pub tls_handshake_failures: u64,
    pub tls_handshake_time_secs: f64,
    pub pool_waits: u64,
    pub pool_wait_time_secs: f64,
    pub upstream_time_secs: f64,
    /// The time from the end of the request to the response headers. `None` if
    /// the backend answered before the client had sent the whole request.
    pub backend_latency_secs: Option<f64>,
    pub status_code: Option<u16>,
    pub excluded_circuit_open: Vec<Arc<types::upstream::ResolvedUpstream>>,
    pub excluded_already_tried: Vec<Arc<types::upstream::ResolvedUpstream>>,
    pub excluded_overloaded: Vec<Arc<types::upstream::ResolvedUpstream>>,
    pub retry_count: u64,
    pub same_upstream_retry_count: u64,
    pub retry_budget_exhausted: bool,
    pub retry_budget_tokens: Option<f64>,
    pub request_method: Option<&'static str>,
    pub method_idempotent: Option<bool>,
    pub pool_miss: bool,
    pub connect_time_secs: f64,
    pub ttfb_secs: f64,
    pub selected_score: Option<f64>,
}

/// Where the connection of an attempt came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionOrigin {
    New,
    Pooled,
}

impl Default for ProxyMetrics {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyMetrics {
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self {
            selected_backends: rustc_hash::FxHashSet::default(),
            final_selected_backend: None,
            circuit_breaker_metrics: CircuitBreakerMetrics::default(),
            connection_reused: false,
            last_connection: ConnectionOrigin::New,
            tls_handshake_failures: 0,
            tls_handshake_time_secs: 0.0,
            pool_waits: 0,
            pool_wait_time_secs: 0.0,
            upstream_time_secs: 0.0,
            backend_latency_secs: None,
            status_code: None,
            excluded_circuit_open: Vec::new(),
            excluded_already_tried: Vec::new(),
            excluded_overloaded: Vec::new(),
            retry_count: 0,
            same_upstream_retry_count: 0,
            retry_budget_exhausted: false,
            retry_budget_tokens: None,
            request_method: None,
            method_idempotent: None,
            pool_miss: false,
            connect_time_secs: 0.0,
            ttfb_secs: 0.0,
            selected_score: None,
        }
    }
}

#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn emit_proxy_failure_metric(
    ctx: &HttpContext,
    status_code: u16,
    error_type: &str,
    trace_context: Option<ferric_observability::EventTraceContext>,
) {
    use ferric_observability::{
        Event, Measurement, MetricAttributeValue, MetricEvent, UnsignedOrFloat,
    };

    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferric.proxy.failures",
        attributes: vec![
            (
                "http.response.status_code",
                MetricAttributeValue::I64(i64::from(status_code)),
            ),
            (
                "error.type",
                MetricAttributeValue::String(error_type.to_string()),
            ),
        ],
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some("{request}"),
        description: Some(
            "Number of reverse proxy requests that failed before a backend response was returned.",
        ),
        trace_context,
    }));
}

/// Inject upstream runtime state as span attributes on the current request span.
///
/// Called after backend selection (both success and failure paths) to give
/// client-side OTLP traces visibility into *why* the proxy chose a particular
/// backend and what state it was in at the time of the request.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn inject_upstream_state_span_attributes(
    ctx: &mut HttpContext,
    backend: &Arc<types::upstream::ResolvedUpstream>,
    circuit_breaker_state: &types::circuit::CircuitBreakerStateMap,
    flapping_state: &types::flapping::FlappingStateMap,
    health_check_state: &types::health::HealthCheckStateMap,
    conn_state: &ConnectionsTrackState,
    slow_start_duration: std::time::Duration,
) {
    let sa = ctx.get_span_attributes();

    if let Some(cb) = circuit_breaker_state.get(backend) {
        sa.insert(
            "ferric.proxy.upstream.circuit_state",
            TraceAttributeValue::StaticStr(cb.status().label()),
        );
    }

    if let Some(flapping) = flapping_state.get(backend) {
        sa.insert(
            "ferric.proxy.upstream.is_flapping",
            TraceAttributeValue::Bool(flapping.is_flapping(std::time::Instant::now())),
        );
    }

    // Health check state (only when a health check entry exists for this URL)
    if let Some(hc) = health_check_state.get(backend) {
        sa.insert(
            "ferric.proxy.upstream.health_status",
            TraceAttributeValue::StaticStr(if hc.phase.is_healthy() {
                "healthy"
            } else {
                "unhealthy"
            }),
        );
        sa.insert(
            "ferric.proxy.upstream.consecutive_failures",
            TraceAttributeValue::I64(
                i64::try_from(hc.phase.consecutive_fails()).unwrap_or(i64::MAX),
            ),
        );
    }

    // Active connection count (approximate, same technique as P2C/least-conn selectors)
    if let Some(entry) = conn_state.get(backend) {
        let active = i64::try_from(Arc::strong_count(&*entry))
            .unwrap_or(i64::MAX)
            .saturating_sub(1);
        sa.insert(
            "ferric.proxy.upstream.active_connections",
            TraceAttributeValue::I64(active),
        );
    }

    // Slow-start state (circuit breaker recently closed)
    if !slow_start_duration.is_zero()
        && let Some(cb) = circuit_breaker_state.get(backend)
    {
        let in_slow_start = cb
            .recovered_at()
            .is_some_and(|t| t.elapsed() < slow_start_duration);
        sa.insert(
            "ferric.proxy.upstream.slow_start",
            TraceAttributeValue::Bool(in_slow_start),
        );
    }
}

/// Every place that emits a metric of one name must use the same attribute set,
/// or the metric splits into two series per backend. The pool gauges are other
/// metrics and carry fewer attributes. The DNS outcome has a bounded set of
/// values, so it does not raise cardinality the way the resolved address does.
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn backend_metric_attributes(
    backend: &types::upstream::ResolvedUpstream,
    metrics_resolved_ip: bool,
) -> Vec<(&'static str, MetricAttributeValue)> {
    let mut attrs = backend_attrs(backend);
    if metrics_resolved_ip && let Some(ref ip) = backend.connect_to {
        attrs.push((
            "ferric.proxy.backend_resolved_ip",
            MetricAttributeValue::String(ip.to_string()),
        ));
    }
    attrs.push((
        "ferric.proxy.dns_status",
        MetricAttributeValue::String(backend.dns_status.as_label().to_string()),
    ));
    attrs
}

#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn emit_backend_excluded(
    events: &ferric_observability::CompositeEventSink,
    backend: &Arc<types::upstream::ResolvedUpstream>,
    reason: &'static str,
    trace_context: Option<ferric_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
) {
    use ferric_observability::{Measurement, MetricAttributeValue, MetricEvent, UnsignedOrFloat};
    let mut attrs = backend_metric_attributes(backend, metrics_resolved_ip);
    attrs.push((
        "ferric.proxy.reason",
        MetricAttributeValue::StaticStr(reason),
    ));
    events.emit(ferric_observability::Event::Metric(MetricEvent {
        name: "ferric.proxy.backends.excluded",
        attributes: attrs,
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some(UNIT_BACKEND),
        description: Some(
            "Backend excluded from selection due to health, circuit breaker, or retry state.",
        ),
        trace_context,
    }));
}

#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn emit_backend_unhealthy(
    events: &ferric_observability::CompositeEventSink,
    backend: &types::upstream::ResolvedUpstream,
    health_check_type: &'static str,
    trace_context: Option<ferric_observability::EventTraceContext>,
    metrics_resolved_ip: bool,
) {
    let mut attrs = backend_metric_attributes(backend, metrics_resolved_ip);
    attrs.push((
        "ferric.proxy.health_check_type",
        MetricAttributeValue::StaticStr(health_check_type),
    ));
    events.emit(ferric_observability::Event::Metric(MetricEvent {
        name: "ferric.proxy.backends.unhealthy",
        attributes: attrs,
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some(UNIT_BACKEND),
        description: Some("Number of health check failures for a backend server."),
        trace_context,
    }));
}

/// Inject span attributes for the selected backend immediately after backend
/// selection, before any network I/O.
///
/// The post-request injection in `ReverseProxyStage` runs only after
/// `execute_proxy` returns. When a pipeline timeout cancels the stage future,
/// that code never runs and the `reverse_proxy` span would otherwise be
/// emitted with no backend context. Attributes staged here survive in the
/// request context, so the pipeline timeout path can attach them to the
/// unfinished span.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn inject_selected_backend_span_attributes(
    ctx: &mut HttpContext,
    backend: &Arc<types::upstream::ResolvedUpstream>,
) {
    let sa = ctx.get_span_attributes();
    sa.insert(
        "ferric.proxy.backend_url",
        TraceAttributeValue::String(backend.proxy_to.clone()),
    );
    if let Some(ref unix_path) = backend.proxy_unix {
        sa.insert(
            "ferric.proxy.backend_unix_path",
            TraceAttributeValue::String(unix_path.clone()),
        );
    }
    if let Some(ref resolved_ip) = backend.connect_to {
        sa.insert(
            "ferric.proxy.backend_resolved_ip",
            TraceAttributeValue::String(resolved_ip.to_string()),
        );
    }
    sa.insert(
        "ferric.proxy.dns_status",
        TraceAttributeValue::StaticStr(backend.dns_status.as_label()),
    );
    if let Some(connection_timeout) = backend.inner.connection_timeout {
        sa.insert(
            "ferric.proxy.upstream.connection_timeout_secs",
            TraceAttributeValue::F64(connection_timeout.as_secs_f64()),
        );
    }
    sa.insert(
        "ferric.proxy.upstream.idle_timeout_secs",
        TraceAttributeValue::F64(backend.inner.idle_timeout.as_secs_f64()),
    );
}

/// Emits the pool depth and DNS cache metrics now and then, and removes DNS
/// answers that no request can use any more.
///
/// Each configuration has its own sink, and so its own task, which ends with
/// it. Two tasks would share the counts of the DNS cache out between them.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn maintain_pools_and_dns(
    pool_sink: Arc<CompositeEventSink>,
    dns_caches: Arc<DnsCaches>,
    configuration: Arc<CancellationToken>,
) {
    let emit_metrics = async {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            interval.tick().await;
            let depths = crate::connections::POOL_STATS.report();
            emit_pool_limit_gauges(&pool_sink, &depths);
            emit_pool_depth_gauges(&pool_sink, &depths);
            emit_dns_cache_metrics(&pool_sink, &dns_caches);
        }
    };
    let clean_up = async {
        let mut interval = tokio::time::interval(std::time::Duration::from_mins(1));
        loop {
            interval.tick().await;
            dns_caches.remove_unusable();
        }
    };
    let both = futures_util::future::join::<_, _>(emit_metrics, clean_up);
    let _ended = configuration.run_until_cancelled(both).await;
}

/// Attributes describing a backend: the upstream URL and, when present, the
/// unix socket path.
fn backend_attrs(
    upstream: &types::upstream::ResolvedUpstream,
) -> Vec<(&'static str, MetricAttributeValue)> {
    let mut attrs = Vec::with_capacity(5);
    attrs.push((
        "ferric.proxy.backend_url",
        MetricAttributeValue::String(upstream.proxy_to.clone()),
    ));
    if let Some(ref unix_path) = upstream.proxy_unix {
        attrs.push((
            "ferric.proxy.backend_unix_path",
            MetricAttributeValue::String(unix_path.clone()),
        ));
    }
    attrs
}

fn emit_pool_depth_gauges(pool_sink: &CompositeEventSink, depths: &[(StatsKey, PoolDepth)]) {
    for ((thread_id, upstream), PoolDepth { idle, outstanding }) in depths {
        let mut attrs = backend_attrs(upstream);
        attrs.push((
            "worker",
            MetricAttributeValue::String(format!("{thread_id:?}")),
        ));
        pool_sink.emit(Event::Metric(MetricEvent {
            name: "ferric.proxy.pool.idle",
            attributes: attrs.clone(),
            measurement: Measurement::Gauge(MetricValue::U64(usize_to_u64(*idle))),
            unit: Some("{connection}"),
            description: Some("Current number of idle connections in the pool."),
            trace_context: None,
        }));
        pool_sink.emit(Event::Metric(MetricEvent {
            name: "ferric.proxy.pool.outstanding",
            attributes: attrs,
            measurement: Measurement::Gauge(MetricValue::U64(usize_to_u64(*outstanding))),
            unit: Some("{connection}"),
            description: Some("Current number of outstanding (in-use) connections in the pool."),
            trace_context: None,
        }));
    }
}

fn emit_pool_limit_gauges(pool_sink: &CompositeEventSink, depths: &[(StatsKey, PoolDepth)]) {
    // Each worker thread has its own entry for an upstream.
    let limited: std::collections::HashSet<(&str, usize)> = depths
        .iter()
        .filter_map(|((_, upstream), _)| Some((upstream.proxy_to.as_str(), upstream.inner.limit?)))
        .collect();
    for (backend_url, limit) in limited {
        pool_sink.emit(Event::Metric(MetricEvent {
            name: "ferric.proxy.pool.local_limit",
            attributes: vec![(
                "ferric.proxy.backend_url",
                MetricAttributeValue::String(backend_url.to_owned()),
            )],
            measurement: Measurement::Gauge(MetricValue::U64(usize_to_u64(limit))),
            unit: Some("{connection}"),
            description: Some("Current connection limit of an upstream."),
            trace_context: None,
        }));
    }

    let global_limit =
        crate::GLOBAL_CONCURRENT_CONNECTIONS.load(std::sync::atomic::Ordering::Relaxed);
    pool_sink.emit(Event::Metric(MetricEvent {
        name: "ferric.proxy.pool.global_limit",
        attributes: Vec::new(),
        measurement: Measurement::Gauge(MetricValue::U64(usize_to_u64(global_limit))),
        unit: Some("{connection}"),
        description: Some("Current global connection limit for reverse proxy."),
        trace_context: None,
    }));
}

fn emit_dns_cache_metrics(pool_sink: &CompositeEventSink, dns_caches: &DnsCaches) {
    let CacheUse { hits, misses } = dns_caches.take_use();
    if hits > 0 {
        pool_sink.emit(Event::Metric(MetricEvent {
            name: "ferric.proxy.dns.cache_hit",
            attributes: Vec::new(),
            measurement: Measurement::Counter(UnsignedOrFloat::U64(hits)),
            unit: Some("{request}"),
            description: Some("DNS result cache hits."),
            trace_context: None,
        }));
    }
    if misses > 0 {
        pool_sink.emit(Event::Metric(MetricEvent {
            name: "ferric.proxy.dns.cache_miss",
            attributes: Vec::new(),
            measurement: Measurement::Counter(UnsignedOrFloat::U64(misses)),
            unit: Some("{request}"),
            description: Some("DNS result cache misses."),
            trace_context: None,
        }));
    }

    if let Some(ttl_stats) = dns_caches.strict_dns_ttl_stats() {
        emit_dns_ttl_gauges(pool_sink, &ttl_stats);
    }
}

fn emit_dns_ttl_gauges(pool_sink: &CompositeEventSink, ttl_stats: &DnsCacheTtlStats) {
    let (min, max, avg) = (
        ttl_stats.min_remaining_secs,
        ttl_stats.max_remaining_secs,
        ttl_stats.avg_remaining_secs,
    );
    for (aggregation, value, description) in [
        (
            "min",
            min,
            "Minimum remaining TTL across all DNS cache entries.",
        ),
        (
            "max",
            max,
            "Maximum remaining TTL across all DNS cache entries.",
        ),
        (
            "avg",
            avg,
            "Average remaining TTL across all DNS cache entries.",
        ),
    ] {
        pool_sink.emit(Event::Metric(MetricEvent {
            name: "ferric.proxy.dns.cache_ttl_remaining_seconds",
            attributes: vec![(
                "aggregation",
                MetricAttributeValue::String(aggregation.into()),
            )],
            measurement: Measurement::Gauge(MetricValue::F64(value)),
            unit: Some("{second}"),
            description: Some(description),
            trace_context: None,
        }));
    }
    pool_sink.emit(Event::Metric(MetricEvent {
        name: "ferric.proxy.dns.cache_entries",
        attributes: Vec::new(),
        measurement: Measurement::Gauge(MetricValue::U64(usize_to_u64(ttl_stats.entry_count))),
        unit: Some("{entry}"),
        description: Some("Number of active entries in the DNS cache."),
        trace_context: None,
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn test_upstream() -> Arc<types::upstream::ResolvedUpstream> {
        Arc::new(types::upstream::ResolvedUpstream {
            proxy_to: "http://backend:8080".to_string(),
            connect_to: Some("127.0.0.1:8080".parse().unwrap()),
            proxy_unix: None,
            dns_status: crate::types::upstream::DnsResolutionStatus::default(),
            inner: crate::types::upstream::UpstreamInner {
                weight: 1,
                mtls: None,
                priority: 0,
                connection_timeout: Some(Duration::from_secs(5)),
                idle_timeout: Duration::from_secs(60),
                limit: None,
                settings: Arc::default(),
            },
        })
    }

    #[test]
    fn a_metric_names_the_resolved_address_only_when_asked_to() {
        let mut upstream = Arc::unwrap_or_clone(test_upstream());
        upstream.proxy_unix = Some("/run/backend.sock".to_string());

        let text = |value: &str| MetricAttributeValue::String(value.to_string());
        let url = ("ferric.proxy.backend_url", text("http://backend:8080"));
        let unix_path = ("ferric.proxy.backend_unix_path", text("/run/backend.sock"));
        let resolved_ip = ("ferric.proxy.backend_resolved_ip", text("127.0.0.1:8080"));
        let dns_status = ("ferric.proxy.dns_status", text("static"));
        assert_eq!(
            backend_metric_attributes(&upstream, true),
            [
                url.clone(),
                unix_path.clone(),
                resolved_ip,
                dns_status.clone()
            ]
        );
        assert_eq!(
            backend_metric_attributes(&upstream, false),
            [url, unix_path, dns_status]
        );
    }

    #[test]
    fn selected_backend_attributes_are_staged_before_io() {
        let mut ctx = HttpContext::default();

        inject_selected_backend_span_attributes(&mut ctx, &test_upstream());

        let attrs = ctx.get_span_attributes();
        assert_eq!(
            attrs.get("ferric.proxy.backend_url"),
            Some(&TraceAttributeValue::String(
                "http://backend:8080".to_string()
            ))
        );
        assert_eq!(
            attrs.get("ferric.proxy.backend_resolved_ip"),
            Some(&TraceAttributeValue::String("127.0.0.1:8080".to_string()))
        );
        assert_eq!(
            attrs.get("ferric.proxy.dns_status"),
            Some(&TraceAttributeValue::StaticStr("static"))
        );
        assert_eq!(
            attrs.get("ferric.proxy.upstream.connection_timeout_secs"),
            Some(&TraceAttributeValue::F64(5.0))
        );
        assert_eq!(
            attrs.get("ferric.proxy.upstream.idle_timeout_secs"),
            Some(&TraceAttributeValue::F64(60.0))
        );
    }

    // Requirement: the metrics of a replaced configuration end with it, so that
    // reloads do not add up.
    #[tokio::test(start_paused = true)]
    async fn the_pool_metrics_end_with_their_configuration() {
        let configuration = Arc::new(CancellationToken::new());
        let task = tokio::spawn(maintain_pools_and_dns(
            Arc::new(CompositeEventSink::new(vec![])),
            Arc::default(),
            Arc::clone(&configuration),
        ));
        tokio::time::sleep(std::time::Duration::from_mins(5)).await;
        assert!(!task.is_finished());
        configuration.cancel();
        task.await.unwrap();
    }
}
