use std::borrow::Cow;
use std::sync::Arc;

use ferric_core::cast::usize_to_u64;
use ferric_core::config::ServerConfigurationBlock;
use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::pipeline::StageOutcome;
use ferric_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferric_http::forwarding::{NextHop, count_down_max_forwards};
use ferric_http::span::HttpContextSpanExt;
use ferric_http::trace_context::current_event_trace_context;
use ferric_http::{HttpContext, HttpRequest, HttpResponse};
use ferric_observability::TraceAttributeValue;
use ferric_observability::{
    Measurement, MetricAttributeValue, MetricEvent, MetricValue, UnsignedOrFloat,
};
use tokio_util::sync::CancellationToken;

use crate::ProxyState;
use crate::config::ProxyConfig;
use crate::metrics::ProxyMetrics;
use crate::types::circuit::{CircuitReading, CircuitStatus};
use crate::types::error::ProxyError;
use crate::types::retry_budget::SharedRetryBudget;
use crate::upstream::AffinityMap;
use crate::upstream::circuit::emit_circuit_metric;
use crate::upstream::flapping::emit_flapping_metric;
use crate::upstream::lb::LoadBalancerAlgorithmInner;
use crate::upstream::lb::p2c_ewma;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ReverseProxyStage {
    pub state: Arc<ProxyState>,
    /// The token of the configuration that the stage was made for. Its requests
    /// can go on after another configuration has replaced that one.
    pub configuration: Arc<CancellationToken>,
}

#[async_trait::async_trait(?Send)]
impl ferric_core::pipeline::Stage<HttpContext> for ReverseProxyStage {
    #[inline]
    fn name(&self) -> &'static str {
        "reverse_proxy"
    }

    #[inline]
    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|c| c.has_directive("proxy"))
    }

    async fn run(
        &self,
        ctx: &mut HttpContext,
    ) -> Result<ferric_core::pipeline::StageOutcome, ferric_core::pipeline::PipelineError> {
        let entries = ctx.configuration.get_entries("proxy", false);
        if entries.is_empty() {
            return Ok(StageOutcome::Continue);
        }

        let config_key = config_key(ctx);

        // Here, the configuration wouldn't be cached, because of dynamic upstream resolution...
        let mut config = match crate::config::parse_proxy_config(ctx, &self.state.tls) {
            Ok(Some(cfg)) => cfg,
            Ok(None) => return Ok(StageOutcome::Continue),
            Err(e) => {
                log_config_error(ctx, &e);
                // The request is for a backend, so no later stage may answer it.
                set_failure_response(ctx, 502, "config_error");
                return Ok(StageOutcome::Stop);
            }
        };

        if ctx.req.as_ref().is_some_and(asks_for_no_tunnel) {
            ctx.res = Some(HttpResponse::BuiltinError(501, None));
            return Ok(StageOutcome::Stop);
        }

        if let Some(response) = ctx.req.as_mut().and_then(answer_as_last_recipient) {
            ctx.res = Some(response);
            return Ok(StageOutcome::Stop);
        }

        self.state
            .ensure_health_check_task(&config_key, &config, ctx);

        let (algorithm, affinity_map) = self.algorithm_for(&config_key, &config, ctx);

        // Capture HTTP method before execute_proxy() consumes ctx.req
        let captured_method = ctx
            .req
            .as_ref()
            .map(|r| crate::proxy::categorize_http_method(r.method()));
        let captured_idempotent = ctx.req.as_ref().map(|r| r.method().is_idempotent());

        let retry_budget = config.retry_budget.as_ref().map(|budget_config| {
            self.state
                .retry_budget_states
                .get_or_insert_with(&config_key, || {
                    SharedRetryBudget::new(
                        budget_config.max_tokens,
                        budget_config.refill_rate,
                        budget_config.max_retry_rate,
                    )
                })
        });

        let conn_manager = self.state.get_conn_manager();
        let health_check_state = self.state.active_health_check_state.load_full();

        let shared = crate::proxy::ProxyShared {
            cm: &conn_manager,
            dns_caches: &self.state.dns_caches,
            circuit_breaker_state: Arc::clone(&self.state.circuit_breaker_state),
            flapping_state: Arc::clone(&self.state.flapping_state),
            algorithm: &algorithm,
            affinity_map: &affinity_map,
            conn_state: Some(&self.state.conn_state),
            ewma_state: Some(&self.state.ewma_state),
            health_check_state: Some(&health_check_state),
            retry_budget: retry_budget.as_ref(),
            sweeper: &self.state.sweeper,
            configuration: &self.configuration,
        };
        ctx.waits_for_backend = true;
        let result = crate::proxy::execute_proxy(ctx, &mut config, &shared).await;
        ctx.waits_for_backend = false;
        self.state.forget_unused_backends();

        let (response, mut metrics) = match result {
            Ok((resp, m)) => (resp, m),
            Err(e) => {
                report_proxy_error(ctx, &e);
                return Ok(StageOutcome::Stop);
            }
        };

        metrics.request_method = captured_method;
        metrics.method_idempotent = captured_idempotent;

        if let Some(ref budget) = retry_budget {
            metrics.retry_budget_tokens = Some(budget.available_tokens());
        }

        ctx.res = Some(response);

        self.report_metrics(ctx, &config, &algorithm, &metrics);

        if let Some(backend) = metrics.final_selected_backend.as_ref() {
            crate::metrics::inject_upstream_state_span_attributes(
                ctx,
                backend,
                &self.state.circuit_breaker_state,
                &self.state.flapping_state,
                &health_check_state,
                &self.state.conn_state,
                config.slow_start_duration(),
            );
        }

        Ok(StageOutcome::Stop)
    }

    #[inline]
    async fn run_inverse(
        &self,
        _ctx: &mut HttpContext,
    ) -> Result<(), ferric_core::pipeline::PipelineError> {
        Ok(())
    }
}

/// Whether a request is an extended CONNECT for a protocol that Ferric does not pass
/// on, such as another version of HTTP. RFC 9220 section 3 recommends 501 for it. An
/// HTTP/1.1 client only offers its protocols, and gets an ordinary response.
fn asks_for_no_tunnel(request: &HttpRequest) -> bool {
    request
        .extensions()
        .get::<zincio_http::Protocol>()
        .is_some()
        && crate::proxy::upgrade_protocols(request.headers()).is_none()
}

/// The response to a request whose `Max-Forwards` does not allow it to be sent
/// on (RFC 9110 section 7.6.2). Counts the field of others down.
///
/// The response to `OPTIONS` names no methods, because only the backend knows
/// them. Ferric does not do `TRACE`, which would show the client what others
/// added to its request.
fn answer_as_last_recipient(request: &mut HttpRequest) -> Option<HttpResponse> {
    let method = request.method().clone();
    match count_down_max_forwards(&method, request.headers_mut()) {
        NextHop::Allowed => None,
        NextHop::Refused if method == http::Method::OPTIONS => {
            let mut response = http::Response::new(crate::send_request::empty_body());
            response.headers_mut().insert(
                http::header::CONTENT_LENGTH,
                http::HeaderValue::from_static("0"),
            );
            Some(HttpResponse::Custom(response))
        }
        NextHop::Refused => Some(HttpResponse::BuiltinError(501, None)),
    }
}

fn config_key(ctx: &HttpContext) -> Vec<usize> {
    // Use the layer Arc pointer identities as a cache key.
    // When config is reloaded, new Arc pointers are created.
    proxy_layers(&ctx.configuration)
        .map(|layer| Arc::as_ptr(layer) as usize)
        .collect()
}

/// The configuration layers that make up a request's proxy configuration.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn proxy_layers(
    configuration: &LayeredConfiguration,
) -> impl Iterator<Item = &Arc<ServerConfigurationBlock>> {
    configuration
        .layers
        .iter()
        .filter(|layer| layer.has_directive("proxy"))
}

type MetricAttributes = Vec<(&'static str, MetricAttributeValue)>;

struct MetricSpec {
    name: &'static str,
    measurement: Measurement,
    unit: &'static str,
    description: &'static str,
}

fn emit_metric(ctx: &HttpContext, spec: MetricSpec, attributes: MetricAttributes) {
    ctx.events
        .emit(ferric_observability::Event::Metric(MetricEvent {
            name: spec.name,
            attributes,
            measurement: spec.measurement,
            unit: Some(spec.unit),
            description: Some(spec.description),
            trace_context: current_event_trace_context(ctx),
        }));
}

const fn histogram(buckets: &'static [f64], sample: f64) -> Measurement {
    Measurement::Histogram {
        buckets: Some(Cow::Borrowed(buckets)),
        sample: UnsignedOrFloat::F64(sample),
    }
}

fn log_config_error(ctx: &HttpContext, e: &impl std::fmt::Display) {
    ctx.events.emit(ferric_observability::Event::Log(
        ferric_observability::LogEvent {
            target: crate::LOG_TARGET,
            level: ferric_observability::LogLevel::Error,
            message: format!("Proxy config error: {e}"),
            summary: "Reverse proxy config error".into(),
            attributes: vec![(
                "error.message",
                ferric_observability::LogAttributeValue::String(e.to_string()),
            )],
            trace_context: current_event_trace_context(ctx),
        },
    ));
}

fn report_proxy_error(ctx: &mut HttpContext, e: &ProxyError) {
    ctx.events.emit(ferric_observability::Event::Log(
        ferric_observability::LogEvent {
            target: crate::LOG_TARGET,
            level: ferric_observability::LogLevel::Error,
            message: format!("Proxy error: {e}"),
            summary: e.summary().into(),
            attributes: vec![
                (
                    "error.type",
                    ferric_observability::LogAttributeValue::String(e.error_type().to_string()),
                ),
                (
                    "error.message",
                    ferric_observability::LogAttributeValue::String(e.to_string()),
                ),
            ],
            trace_context: current_event_trace_context(ctx),
        },
    ));
    let status_code = e.http_status().as_u16();
    set_failure_response(ctx, status_code, e.error_type());
}

fn set_failure_response(ctx: &mut HttpContext, status_code: u16, error_type: &'static str) {
    crate::metrics::emit_proxy_failure_metric(
        ctx,
        status_code,
        error_type,
        current_event_trace_context(ctx),
    );
    ctx.res = Some(ferric_http::HttpResponse::BuiltinError(status_code, None));
    ctx.get_span_attributes().insert(
        "http.response.status_code",
        TraceAttributeValue::I64(i64::from(status_code)),
    );
    ctx.get_span_attributes().insert(
        "error.type",
        TraceAttributeValue::String(error_type.to_string()),
    );
}

fn emit_selected_backend_metrics(ctx: &HttpContext, metrics: &ProxyMetrics, resolved_ip: bool) {
    for backend in &metrics.selected_backends {
        let attrs = crate::metrics::backend_metric_attributes(backend, resolved_ip);
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferric.proxy.backends.selected",
                measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
                unit: crate::metrics::UNIT_BACKEND,
                description: "Number of times a backend server was selected.",
            },
            attrs,
        );
    }
}

/// Empty if no backend was selected.
fn upstream_attributes(metrics: &ProxyMetrics, resolved_ip: bool) -> MetricAttributes {
    metrics
        .final_selected_backend
        .as_ref()
        .map_or_else(Vec::new, |backend| {
            crate::metrics::backend_metric_attributes(backend, resolved_ip)
        })
}

/// Which status stands for a backend when several of its addresses are
/// reported as one: the highest wins.
const fn merge_rank(status: CircuitStatus) -> u8 {
    match status {
        CircuitStatus::Closed => 2,
        CircuitStatus::HalfOpen => 1,
        CircuitStatus::Open => 0,
    }
}

fn emit_circuit_state_metrics(ctx: &HttpContext, metrics: &ProxyMetrics, resolved_ip: bool) {
    let mut circuit_state_metrics = metrics.circuit_breaker_metrics.clone();
    if !resolved_ip {
        let mut csm_duptrack: rustc_hash::FxHashSet<(String, Option<String>)> =
            rustc_hash::FxHashSet::default();
        circuit_state_metrics.sort_unstable_by_key(|(_, reading)| {
            // Reverse, so it's descending, not ascending. No reading sorts last.
            std::cmp::Reverse(reading.map(|reading| merge_rank(reading.status)))
        });
        circuit_state_metrics
            .retain(|(u, _)| csm_duptrack.insert((u.proxy_to.clone(), u.proxy_unix.clone())));
    }
    for (backend, status) in circuit_state_metrics
        .into_iter()
        .filter_map(|(u, reading)| reading.map(|reading| (u, reading.status)))
    {
        emit_circuit_metric(
            &ctx.events,
            &backend,
            "ferric.proxy.circuit.state",
            ferric_observability::Measurement::Gauge(ferric_observability::MetricValue::U64(
                u64::from(status.code()),
            )),
            current_event_trace_context(ctx),
            resolved_ip,
        );
        if status == CircuitStatus::Open {
            // The metrics above are logged only when circuit breaker state changes.
            // Code below executes when the circuit breaker is opened.
            // Therefore, emit a backend unhealthy event here.
            crate::metrics::emit_backend_unhealthy(
                &ctx.events,
                &backend,
                "circuit_breaker",
                current_event_trace_context(ctx),
                resolved_ip,
            );
        }
    }
}

fn emit_flapping_state_metrics(ctx: &HttpContext, metrics: &ProxyMetrics, resolved_ip: bool) {
    let is_flapping =
        |reading: Option<&CircuitReading>| reading.and_then(|reading| reading.is_flapping);
    let mut flapping_state_metrics = metrics.circuit_breaker_metrics.clone();
    if !resolved_ip {
        let mut fsm_duptrack: rustc_hash::FxHashSet<(String, Option<String>)> =
            rustc_hash::FxHashSet::default();
        // Some(true) > Some(false) > None
        // Also, Reverse, so it's descending, not ascending
        flapping_state_metrics
            .sort_unstable_by_key(|(_, reading)| std::cmp::Reverse(is_flapping(reading.as_ref())));
        flapping_state_metrics
            .retain(|(u, _)| fsm_duptrack.insert((u.proxy_to.clone(), u.proxy_unix.clone())));
    }
    for (backend, flapping) in flapping_state_metrics
        .into_iter()
        .filter_map(|(u, reading)| is_flapping(reading.as_ref()).map(|flapping| (u, flapping)))
    {
        emit_flapping_metric(
            &ctx.events,
            &backend,
            u64::from(flapping),
            current_event_trace_context(ctx),
            resolved_ip,
        );
    }
}

fn emit_request_metrics(
    ctx: &HttpContext,
    metrics: &ProxyMetrics,
    upstream_attrs: &MetricAttributes,
) {
    let mut request_attrs = Vec::with_capacity(4);
    request_attrs.extend(upstream_attrs.iter().cloned());
    request_attrs.push((
        "ferric.proxy.connection_reused",
        MetricAttributeValue::Bool(metrics.connection_reused),
    ));
    if let Some(status) = metrics.status_code {
        request_attrs.push((
            "http.response.status_code",
            MetricAttributeValue::I64(i64::from(status)),
        ));
    }
    emit_metric(
        ctx,
        MetricSpec {
            name: "ferric.proxy.requests",
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: "{request}",
            description: "Number of reverse proxy requests.",
        },
        request_attrs,
    );

    let selected_backends_len = metrics.selected_backends.len();
    if selected_backends_len > 0 {
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferric.proxy.backends.selected_per_request",
                measurement: Measurement::Counter(UnsignedOrFloat::U64(usize_to_u64(
                    selected_backends_len,
                ))),
                unit: crate::metrics::UNIT_BACKEND,
                description: "Number of backends selected for a request (including retries).",
            },
            upstream_attrs.clone(),
        );
    }

    if metrics.tls_handshake_failures > 0 {
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferric.proxy.tls_handshake_failures",
                measurement: Measurement::Counter(UnsignedOrFloat::U64(
                    metrics.tls_handshake_failures,
                )),
                unit: "{handshake}",
                description: "TLS handshake failures with upstream backends.",
            },
            upstream_attrs.clone(),
        );
    }

    if metrics.pool_waits > 0 {
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferric.proxy.pool.waits",
                measurement: Measurement::Counter(UnsignedOrFloat::U64(metrics.pool_waits)),
                unit: "{wait}",
                description: "Times the connection pool was exhausted and a request had to wait.",
            },
            upstream_attrs.clone(),
        );
    }
}

fn emit_timing_metrics(
    ctx: &HttpContext,
    metrics: &ProxyMetrics,
    upstream_attrs: &MetricAttributes,
) {
    let timings = [
        (
            metrics.pool_wait_time_secs,
            "ferric.proxy.pool.wait_time",
            crate::metrics::PROXY_POOL_BUCKETS,
            "Duration spent waiting for a pooled connection.",
        ),
        (
            metrics.upstream_time_secs,
            "ferric.proxy.upstream.duration",
            crate::metrics::PROXY_POOL_BUCKETS,
            "Duration of upstream request-response.",
        ),
        (
            metrics.tls_handshake_time_secs,
            "ferric.proxy.tls.handshake_time",
            crate::metrics::PROXY_TLS_BUCKETS,
            "TLS handshake duration for upstream connection.",
        ),
    ];
    for (secs, name, buckets, description) in timings {
        if secs > 0.0 {
            emit_metric(
                ctx,
                MetricSpec {
                    name,
                    measurement: histogram(buckets, secs),
                    unit: "s",
                    description,
                },
                upstream_attrs.clone(),
            );
        }
    }
}

fn emit_excluded_backend_metrics(ctx: &HttpContext, metrics: &ProxyMetrics, resolved_ip: bool) {
    for (backends, reason) in [
        (&metrics.excluded_circuit_open, "circuit_open"),
        (&metrics.excluded_already_tried, "already_tried"),
        (&metrics.excluded_overloaded, "overloaded"),
    ] {
        for backend in backends {
            crate::metrics::emit_backend_excluded(
                &ctx.events,
                backend,
                reason,
                current_event_trace_context(ctx),
                resolved_ip,
            );
        }
    }
}

fn retry_attributes(metrics: &ProxyMetrics, upstream_attrs: &MetricAttributes) -> MetricAttributes {
    let mut attrs = upstream_attrs.clone();
    if let Some(method) = metrics.request_method {
        attrs.push((
            "http.request.method",
            MetricAttributeValue::StaticStr(method),
        ));
    }
    if let Some(idempotent) = metrics.method_idempotent {
        attrs.push((
            "ferric.proxy.method_idempotent",
            MetricAttributeValue::Bool(idempotent),
        ));
    }
    attrs
}

fn emit_retry_metrics(
    ctx: &HttpContext,
    metrics: &ProxyMetrics,
    upstream_attrs: &MetricAttributes,
) {
    if metrics.retry_count > 0 {
        let retry_attrs = retry_attributes(metrics, upstream_attrs);
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferric.proxy.retry.count",
                measurement: Measurement::Counter(UnsignedOrFloat::U64(metrics.retry_count)),
                unit: "{attempt}",
                description: "Number of retry attempts during backend selection.",
            },
            retry_attrs.clone(),
        );
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferric.proxy.retry.final",
                measurement: Measurement::Gauge(MetricValue::U64(u64::from(
                    metrics.status_code.is_some(),
                ))),
                unit: "{request}",
                description: "Whether a backend answered the request after its retries (1) or none did (0).",
            },
            retry_attrs,
        );
    }

    if metrics.same_upstream_retry_count > 0 {
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferric.proxy.same_upstream_retry.count",
                measurement: Measurement::Counter(UnsignedOrFloat::U64(
                    metrics.same_upstream_retry_count,
                )),
                unit: "{attempt}",
                description: "Number of same-upstream retry attempts for a request.",
            },
            retry_attributes(metrics, upstream_attrs),
        );
    }

    if metrics.retry_budget_exhausted {
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferric.proxy.retry.budget_exhausted",
                measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
                unit: "{request}",
                description: "Number of requests where retry was refused due to retry budget exhaustion.",
            },
            upstream_attrs.clone(),
        );
    }
    if let Some(tokens) = metrics.retry_budget_tokens {
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferric.proxy.retry.budget_tokens_available",
                measurement: Measurement::Gauge(MetricValue::F64(tokens)),
                unit: "{token}",
                description: "Current available retry budget tokens.",
            },
            upstream_attrs.clone(),
        );
    }
}

fn emit_pool_metrics(ctx: &HttpContext, metrics: &ProxyMetrics, upstream_attrs: &MetricAttributes) {
    let counters = [
        (
            metrics.connection_reused,
            "ferric.proxy.pool.hit",
            "{request}",
            "A pooled connection was available immediately.",
        ),
        (
            metrics.pool_miss,
            "ferric.proxy.pool.miss",
            "{request}",
            "No pooled connection was available; a new connection was established.",
        ),
    ];
    for (happened, name, unit, description) in counters {
        if happened {
            emit_metric(
                ctx,
                MetricSpec {
                    name,
                    measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
                    unit,
                    description,
                },
                upstream_attrs.clone(),
            );
        }
    }

    let latencies = [
        (
            metrics.connect_time_secs,
            "ferric.proxy.connect.latency",
            "Duration of TCP/TLS connection establishment to the upstream.",
        ),
        (
            metrics.ttfb_secs,
            "ferric.proxy.ttfb",
            "Time from request send to first byte of response headers received.",
        ),
    ];
    for (secs, name, description) in latencies {
        if secs > 0.0 {
            emit_metric(
                ctx,
                MetricSpec {
                    name,
                    measurement: histogram(crate::metrics::PROXY_POOL_BUCKETS, secs),
                    unit: "s",
                    description,
                },
                upstream_attrs.clone(),
            );
        }
    }
}

fn record_span_attributes(ctx: &mut HttpContext, metrics: &ProxyMetrics) {
    let sa = ctx.get_span_attributes();
    if let Some(status) = metrics.status_code {
        sa.insert(
            "http.response.status_code",
            TraceAttributeValue::I64(i64::from(status)),
        );
    }
    sa.insert(
        "ferric.proxy.connection_reused",
        TraceAttributeValue::Bool(metrics.connection_reused),
    );
    sa.insert(
        "ferric.proxy.retry_count",
        TraceAttributeValue::I64(i64::try_from(metrics.retry_count).unwrap_or(i64::MAX)),
    );
    sa.insert(
        "ferric.proxy.same_upstream_retry_count",
        TraceAttributeValue::I64(
            i64::try_from(metrics.same_upstream_retry_count).unwrap_or(i64::MAX),
        ),
    );
    if metrics.retry_budget_exhausted {
        sa.insert(
            "ferric.proxy.retry_budget_exhausted",
            TraceAttributeValue::Bool(true),
        );
    }
    if let Some(backend) = metrics.final_selected_backend.as_ref() {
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
    }
}

impl ReverseProxyStage {
    fn report_metrics(
        &self,
        ctx: &mut HttpContext,
        config: &ProxyConfig,
        algorithm: &LoadBalancerAlgorithmInner,
        metrics: &ProxyMetrics,
    ) {
        self.record_access_log_fields(ctx, metrics);
        emit_selected_backend_metrics(ctx, metrics, config.metrics_resolved_ip);

        let upstream_attrs = upstream_attributes(metrics, config.metrics_resolved_ip);

        if let Some(circuit_breaker) = &config.circuit_breaker {
            emit_circuit_state_metrics(ctx, metrics, config.metrics_resolved_ip);
            if circuit_breaker.flapping_transitions != 0 {
                // If flapping transitions are set to 0, flapping detection would be disabled...
                emit_flapping_state_metrics(ctx, metrics, config.metrics_resolved_ip);
            }
        }

        emit_request_metrics(ctx, metrics, &upstream_attrs);
        emit_timing_metrics(ctx, metrics, &upstream_attrs);
        emit_excluded_backend_metrics(ctx, metrics, config.metrics_resolved_ip);
        emit_retry_metrics(ctx, metrics, &upstream_attrs);
        emit_pool_metrics(ctx, metrics, &upstream_attrs);
        self.emit_selected_backend_lb_metrics(ctx, metrics, algorithm, &upstream_attrs);
        record_span_attributes(ctx, metrics);
    }

    fn algorithm_for(
        &self,
        config_key: &[usize],
        config: &ProxyConfig,
        ctx: &HttpContext,
    ) -> (Arc<LoadBalancerAlgorithmInner>, Arc<AffinityMap>) {
        self.state.algorithms.load().get(config_key).map_or_else(
            || {
                self.state
                    .algorithms
                    .load()
                    .entry(config_key.to_vec())
                    .or_insert_with(|| {
                        let affinity_map =
                            AffinityMap::new(crate::config::backends_depend_on_request(ctx));
                        (
                            Arc::new(config.algorithm.clone().into()),
                            Arc::new(affinity_map),
                        )
                    })
                    .clone()
            },
            |algo| algo.clone(),
        )
    }

    fn record_access_log_fields(&self, ctx: &mut HttpContext, metrics: &ProxyMetrics) {
        let Some(backend) = metrics.final_selected_backend.as_ref() else {
            return;
        };
        let log_fields = custom_access_log_fields(ctx);
        log_fields.insert(
            "ferric.proxy.backend_url".into(),
            CustomAccessLogField::String(backend.proxy_to.clone()),
        );
        if let Some(ref resolved_ip) = backend.connect_to {
            log_fields.insert(
                "ferric.proxy.backend_resolved_ip".into(),
                CustomAccessLogField::String(resolved_ip.to_string()),
            );
        }
        log_fields.insert(
            "ferric.proxy.dns_status".into(),
            CustomAccessLogField::String(backend.dns_status.as_label().to_string()),
        );
        if let Some(ref unix_path) = backend.proxy_unix {
            log_fields.insert(
                "ferric.proxy.backend_unix_path".into(),
                CustomAccessLogField::String(unix_path.clone()),
            );
        }
        log_fields.insert(
            "ferric.proxy.connection_reused".into(),
            CustomAccessLogField::Bool(metrics.connection_reused),
        );
        log_fields.insert(
            "ferric.proxy.retry_count".into(),
            CustomAccessLogField::U64(metrics.retry_count),
        );
        log_fields.insert(
            "ferric.proxy.same_upstream_retry_count".into(),
            CustomAccessLogField::U64(metrics.same_upstream_retry_count),
        );
        log_fields.insert(
            "ferric.proxy.retry_budget_exhausted".into(),
            CustomAccessLogField::Bool(metrics.retry_budget_exhausted),
        );
        if let Some(cb_state) = self.state.circuit_breaker_state.get(backend) {
            log_fields.insert(
                "ferric.proxy.circuit_breaker_state".into(),
                CustomAccessLogField::String(cb_state.status().label().to_string()),
            );
        }
    }

    fn emit_selected_backend_lb_metrics(
        &self,
        ctx: &HttpContext,
        metrics: &ProxyMetrics,
        algorithm: &LoadBalancerAlgorithmInner,
        upstream_attrs: &MetricAttributes,
    ) {
        let Some(backend) = metrics.final_selected_backend.as_ref() else {
            return;
        };
        let active_conns = self
            .state
            .conn_state
            .get(backend)
            .map_or(0, |e| Arc::strong_count(e.value()) - 1);
        emit_metric(
            ctx,
            MetricSpec {
                name: "ferric.proxy.lb.active_connections",
                measurement: Measurement::Gauge(MetricValue::U64(usize_to_u64(active_conns))),
                unit: "{connection}",
                description: "Active tracked connections for the selected backend.",
            },
            upstream_attrs.clone(),
        );

        if let LoadBalancerAlgorithmInner::P2cEwma(params) = algorithm {
            let ewma_latency = p2c_ewma::get_decayed_ewma(&self.state.ewma_state, backend, params);
            emit_metric(
                ctx,
                MetricSpec {
                    name: "ferric.proxy.lb.ewma_latency",
                    measurement: Measurement::Gauge(MetricValue::F64(ewma_latency)),
                    unit: "s",
                    description: "Current EWMA response latency for the selected backend.",
                },
                upstream_attrs.clone(),
            );

            let warming_up = p2c_ewma::is_warming_up(&self.state.ewma_state, backend);
            emit_metric(
                ctx,
                MetricSpec {
                    name: "ferric.proxy.lb.warmup_state",
                    measurement: Measurement::Gauge(MetricValue::U64(u64::from(warming_up))),
                    unit: crate::metrics::UNIT_STATE,
                    description: "Whether the selected backend is still in EWMA warm-up phase (1 = warming up, 0 = settled).",
                },
                upstream_attrs.clone(),
            );
        }

        if let Some(selected_score) = metrics.selected_score {
            emit_metric(
                ctx,
                MetricSpec {
                    name: "ferric.proxy.lb.score",
                    measurement: Measurement::Gauge(MetricValue::F64(selected_score)),
                    unit: "{score}",
                    description: "Combined load-balancer selection score for the selected backend. Lower is more preferred.",
                },
                upstream_attrs.clone(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_observability::{CompositeEventSink, Event, EventSink};

    #[derive(Default)]
    struct Recorder(parking_lot::Mutex<Vec<Event>>);

    impl EventSink for Recorder {
        fn emit(&self, event: Event) {
            self.0.lock().push(event);
        }
    }

    // Requirement: `ferric.proxy.retry.final` tells whether the last attempt of
    // a request with retries succeeded, and is absent without a retry.
    #[test]
    fn the_last_attempt_of_a_retried_request_is_reported() {
        for (retry_count, status_code, expected) in [
            (0, Some(200), None),
            (1, Some(200), Some(1)),
            (1, Some(500), Some(1)),
            (2, None, Some(0)),
        ] {
            let recorder = Arc::new(Recorder::default());
            let sink: Arc<dyn EventSink> = recorder.clone();
            let mut ctx = HttpContext::default();
            ctx.events = CompositeEventSink::new(vec![sink]);
            let mut metrics = ProxyMetrics::new();
            metrics.retry_count = retry_count;
            metrics.status_code = status_code;
            emit_retry_metrics(&ctx, &metrics, &Vec::new());
            let reported = recorder.0.lock().iter().find_map(|event| {
                if let Event::Metric(metric) = event
                    && metric.name == "ferric.proxy.retry.final"
                    && let Measurement::Gauge(MetricValue::U64(value)) = metric.measurement
                {
                    Some(value)
                } else {
                    None
                }
            });
            assert_eq!(reported, expected, "{status_code:?}");
        }
    }
}
