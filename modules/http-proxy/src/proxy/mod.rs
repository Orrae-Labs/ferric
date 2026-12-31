//! Core proxy logic: request transformation, TLS, connection establishment, and forwarding.

mod affinity;
mod connect;
mod ext_connect;
mod pool;
mod quic;
mod request;
#[cfg(test)]
mod tests;
mod tls;
mod tunnel;
mod webtransport;

use std::sync::Arc;

use ferric_http::{HttpContext, HttpResponse};
use ferric_observability::{CompositeEventSink, Event, LogAttributeValue, LogEvent, LogLevel};
use http::StatusCode;
use tokio_util::sync::CancellationToken;

use crate::ProxyMetrics;
use crate::config::ProxyConfig;
use crate::connections::ConnectionManager;
use crate::metrics::ConnectionOrigin;
use crate::proxy::affinity::extract_affinity_key;
use crate::types::ConnectionsTrackState;
use crate::types::circuit::{Admission, CircuitBreakerStateMap};
use crate::types::dns_cache::DnsCaches;
use crate::types::error::ProxyError;
use crate::types::flapping::FlappingStateMap;
use crate::types::health::HealthCheckStateMap;
use crate::types::retry_budget::SharedRetryBudget;
use crate::types::upstream::ResolvedUpstream;
use crate::upstream::AffinityMap;
use crate::upstream::circuit::{CircuitBreaker, TrialGuard};
use crate::upstream::lb::{EwmaStateMap, LoadBalancerAlgorithmInner};
use crate::upstream::unused::Sweeper;
use crate::upstream::{BackendSet, SelectionOutcome};

use self::affinity::maybe_set_affinity_cookie;
use self::pool::ConnectionChoice;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::connect::{ProxiedConnection, build_proxy_protocol_header};
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::request::upgrade_protocols;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use self::tls::UpstreamTls;

const LOG_TARGET: &str = "ferric-http-proxy";

/// Sleep for the configured retry interval plus up to 25% jitter.
///
/// Uses the primary `zincio` runtime (see CONTRIBUTING.md runtime note).
/// Zero interval disables waiting.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn sleep_retry_interval(interval: std::time::Duration) {
    if interval.is_zero() {
        return;
    }
    let base_ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
    let jitter_ms = if base_ms > 0 {
        rand::random_range(0..=base_ms / 4)
    } else {
        0
    };
    zincio::time::sleep(interval + std::time::Duration::from_millis(jitter_ms)).await;
}

/// Categorize an HTTP method into a bounded set for metric labels.
///
/// Standard methods are kept as-is; unknown methods are collapsed into `_other`
/// to prevent high-cardinality label explosion from custom/fuzzed HTTP methods.
#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const fn categorize_http_method(method: &http::Method) -> &'static str {
    match *method {
        http::Method::GET => "GET",
        http::Method::HEAD => "HEAD",
        http::Method::POST => "POST",
        http::Method::PUT => "PUT",
        http::Method::DELETE => "DELETE",
        http::Method::CONNECT => "CONNECT",
        http::Method::OPTIONS => "OPTIONS",
        http::Method::TRACE => "TRACE",
        http::Method::PATCH => "PATCH",
        _ => "_other",
    }
}

/// Shared proxy state one request reads and updates.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ProxyShared<'a> {
    /// Connection pool manager.
    pub cm: &'a ConnectionManager,
    pub dns_caches: &'a DnsCaches,
    /// Circuit breaker state per upstream.
    pub circuit_breaker_state: CircuitBreakerStateMap,
    /// Flapping detection state per upstream.
    pub flapping_state: FlappingStateMap,
    /// Load balancing algorithm state for this configuration.
    pub algorithm: &'a LoadBalancerAlgorithmInner,
    /// Which backend each affinity key gets.
    pub affinity_map: &'a AffinityMap,
    /// Connection tracking state, for connection-aware algorithms.
    pub conn_state: Option<&'a ConnectionsTrackState>,
    /// EWMA latency state, for P2C+EWMA.
    pub ewma_state: Option<&'a EwmaStateMap>,
    /// Active health check state.
    pub health_check_state: Option<&'a HealthCheckStateMap>,
    /// Retry budget, if configured.
    pub retry_budget: Option<&'a SharedRetryBudget>,
    pub sweeper: &'a Sweeper,
    /// The token of the configuration that the request belongs to.
    pub configuration: &'a Arc<CancellationToken>,
}

/// Values every backend attempt of one request needs.
struct RequestScope<'a> {
    config: &'a ProxyConfig,
    shared: &'a ProxyShared<'a>,
    /// Whether the client already sent the affinity cookie.
    cookie_set: bool,
    affinity_key: Option<&'a [u8]>,
    upstream_count: usize,
}

/// How one backend's attempts ended.
enum BackendOutcome {
    /// A response for the client is ready.
    Respond(HttpResponse),
    /// The backend failed; try another one.
    Failover,
}

/// Emits an error log with no attributes.
fn emit_error(ctx: &HttpContext, message: &'static str) {
    ctx.events.emit(Event::Log(LogEvent {
        level: LogLevel::Error,
        message: message.to_string(),
        summary: message.into(),
        target: LOG_TARGET,
        attributes: Vec::new(),
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));
}

/// Emits a warning about a failed attempt on `upstream`.
fn emit_attempt_warning(
    ctx: &HttpContext,
    upstream: &ResolvedUpstream,
    error: &ProxyError,
    message: String,
    summary: &'static str,
) {
    ctx.events.emit(Event::Log(LogEvent {
        level: LogLevel::Warn,
        message,
        summary: summary.into(),
        target: LOG_TARGET,
        attributes: vec![
            (
                "upstream.address",
                LogAttributeValue::String(upstream.proxy_to.clone()),
            ),
            (
                "error.message",
                LogAttributeValue::String(error.to_string()),
            ),
        ],
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));
}

/// Takes a retry token from the budget, if one is configured.
///
/// Returns the 503 response (with `Retry-After`) to send when the budget is
/// exhausted, or `None` when the retry may go ahead.
fn take_retry_token(
    scope: &RequestScope<'_>,
    ctx: &HttpContext,
    upstream: &ResolvedUpstream,
    error: &ProxyError,
    metrics: &mut ProxyMetrics,
) -> Option<HttpResponse> {
    let budget = scope.shared.retry_budget?;
    if budget.try_consume_retry_token() {
        return None;
    }
    metrics.retry_budget_exhausted = true;
    emit_attempt_warning(
        ctx,
        upstream,
        error,
        format!(
            "Reverse proxy: retry budget exhausted — upstream: {url}: {error}",
            url = upstream.proxy_to,
        ),
        "Reverse proxy: retry budget exhausted",
    );
    let retry_after_secs = budget.time_until_available(1);
    let retry_after_value =
        ferric_core::cast::f64_to_u64_saturating(retry_after_secs.ceil().clamp(1.0, 3600.0));
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::RETRY_AFTER,
        http::HeaderValue::from(retry_after_value),
    );
    Some(HttpResponse::BuiltinError(503, Some(headers)))
}

/// The circuit breaker of this configuration, with the current trace context.
fn circuit_breaker<'a>(
    config: &'a ProxyConfig,
    shared: &'a ProxyShared<'_>,
    ctx: &HttpContext,
    event_sink: &'a CompositeEventSink,
) -> CircuitBreaker<'a> {
    CircuitBreaker::new(
        Some(&shared.circuit_breaker_state),
        Some(&shared.flapping_state),
        config.circuit_breaker.as_ref(),
        event_sink,
        ferric_http::trace_context::current_event_trace_context(ctx),
        config.metrics_resolved_ip,
        shared.configuration,
    )
}

/// Logs a final backend failure and builds the error response for it.
fn failure_response(
    ctx: &HttpContext,
    upstream: &ResolvedUpstream,
    e: &ProxyError,
) -> HttpResponse {
    let status = e.http_status();
    let reason = match status {
        StatusCode::SERVICE_UNAVAILABLE => "Service unavailable",
        StatusCode::GATEWAY_TIMEOUT => "Gateway timeout",
        StatusCode::BAD_REQUEST => "Bad request",
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE => "Request headers too large",
        StatusCode::METHOD_NOT_ALLOWED => "Method not allowed",
        _ => "Bad gateway",
    };
    let attrs = vec![
        (
            "upstream.address",
            LogAttributeValue::String(upstream.proxy_to.clone()),
        ),
        (
            "http.response.status_code",
            LogAttributeValue::I64(i64::from(status.as_u16())),
        ),
        (
            "error.type",
            LogAttributeValue::String(e.error_type().to_string()),
        ),
        ("error.message", LogAttributeValue::String(e.to_string())),
    ];
    ctx.events.emit(Event::Log(LogEvent {
        level: LogLevel::Error,
        message: format!(
            "Reverse proxy: {reason} — upstream: {url}: {err}",
            url = upstream.proxy_to,
            err = e
        ),
        summary: e.summary().into(),
        target: LOG_TARGET,
        attributes: attrs,
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));
    // Every server has these two methods (RFC 9110 sections 9.1 and 15.5.6).
    let headers = (status == StatusCode::METHOD_NOT_ALLOWED).then(|| {
        http::HeaderMap::from_iter([(
            http::header::ALLOW,
            http::HeaderValue::from_static("GET, HEAD"),
        )])
    });
    HttpResponse::BuiltinError(status.as_u16(), headers)
}

/// What follows a failed attempt.
enum AfterFailure {
    RetrySameBackend,
    Failover,
    /// No attempt is left, or the retry budget is exhausted.
    Respond(HttpResponse),
}

/// The attempts to send one request to one backend.
struct BackendAttempts<'a, 'set> {
    scope: &'a RequestScope<'a>,
    backend_set: &'a mut BackendSet<'set>,
    upstream: &'a Arc<ResolvedUpstream>,
    admission: Admission,
    metrics: &'a mut ProxyMetrics,
    retry_count: u32,
}

impl BackendAttempts<'_, '_> {
    /// Records a successful backend response and finishes the client response.
    fn finish_success(&mut self, ctx: &HttpContext, resp: HttpResponse) -> HttpResponse {
        let Self {
            scope,
            upstream,
            admission,
            ref metrics,
            ..
        } = *self;
        let config = scope.config;
        if let Some(status) = metrics.status_code {
            let changed = circuit_breaker(config, scope.shared, ctx, &ctx.events).record_response(
                upstream,
                admission,
                status,
                metrics.backend_latency_secs,
            );
            if changed {
                self.backend_set
                    .mark_circuit_state_changed(upstream.clone());
            }
        }

        if let Some(latency_secs) = metrics.backend_latency_secs
            && let (LoadBalancerAlgorithmInner::P2cEwma(ewma_params), Some(ewma_state)) =
                (scope.shared.algorithm, scope.shared.ewma_state)
        {
            crate::upstream::lb::p2c_ewma::update_ewma(
                ewma_state,
                upstream,
                latency_secs,
                ewma_params,
            );
        }

        let resp = if scope.cookie_set {
            resp
        } else {
            maybe_set_affinity_cookie(
                resp,
                config.affinity.as_ref(),
                scope
                    .affinity_key
                    .map(|k| String::from_utf8_lossy(k).to_string()),
            )
        };

        if let Some(budget) = scope.shared.retry_budget {
            budget.record_request();
        }
        resp
    }

    /// Records a failed attempt and decides what follows it.
    fn handle_failure(&mut self, ctx: &HttpContext, e: &ProxyError) -> AfterFailure {
        if e.is_request_at_fault() {
            return AfterFailure::Respond(failure_response(ctx, self.upstream, e));
        }
        let Self {
            scope,
            upstream,
            admission,
            ..
        } = *self;
        let config = scope.config;
        // The backend was not asked, and has just been waited for.
        let is_pool_full = e.is_connection_limit_reached();
        let can_retry_same = !is_pool_full
            && self.retry_count < config.max_retries_per_upstream
            && ctx.req.is_some();
        // A healthy backend may close an idle connection at any time, also
        // while a request is on its way. Only the failure of a new connection
        // says something about the backend.
        let is_stale_reuse =
            self.metrics.last_connection == ConnectionOrigin::Pooled && e.is_send_failure();
        if !is_stale_reuse && !is_pool_full {
            let changed = circuit_breaker(config, scope.shared, ctx, &ctx.events)
                .record_failure(upstream, admission);
            if changed {
                self.backend_set
                    .mark_circuit_state_changed(upstream.clone());
            }
        }

        // First, try to retry the same upstream on intermittent failures.
        // Only idempotent/replayable requests (ctx.req still present after
        // body recycle in send_via_wrapper) are retried.
        if can_retry_same {
            if let Some(response) = take_retry_token(scope, ctx, upstream, e, self.metrics) {
                return AfterFailure::Respond(response);
            }
            self.retry_count += 1;
            self.metrics.same_upstream_retry_count += 1;
            self.metrics.retry_count += 1;
            emit_attempt_warning(
                ctx,
                upstream,
                e,
                format!(
                    "Reverse proxy: backend failed, retrying same upstream ({}/{}) — upstream: {url}: {err}",
                    self.retry_count,
                    config.max_retries_per_upstream,
                    url = upstream.proxy_to,
                    err = e
                ),
                "Reverse proxy: retrying same upstream",
            );
            return AfterFailure::RetrySameBackend;
        }

        // Same-upstream retries exhausted, try another backend if enabled.
        // Only charge the retry budget when a failover can actually
        // be attempted. Otherwise the failure turns into a 502
        // without consuming budget or emitting budget metrics.
        let can_failover = config.retry_connection
            && self.backend_set.available_count() > 0
            && self.metrics.selected_backends.len() < scope.upstream_count
            && ctx.req.is_some();
        if can_failover {
            if let Some(response) = take_retry_token(scope, ctx, upstream, e, self.metrics) {
                return AfterFailure::Respond(response);
            }
            self.metrics.retry_count += 1;
            emit_attempt_warning(
                ctx,
                upstream,
                e,
                format!(
                    "Reverse proxy: backend failed, retrying with another — upstream: {url}: {err}",
                    url = upstream.proxy_to,
                    err = e
                ),
                "Reverse proxy: retrying with another backend",
            );
            return AfterFailure::Failover;
        }

        AfterFailure::Respond(failure_response(ctx, upstream, e))
    }
}

/// Sends the request to one selected backend, retrying it while allowed.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn proxy_to_backend(
    scope: &RequestScope<'_>,
    ctx: &mut HttpContext,
    backend_set: &mut BackendSet<'_>,
    selected: SelectionOutcome,
    metrics: &mut ProxyMetrics,
) -> Result<BackendOutcome, ProxyError> {
    let trial_guard = TrialGuard::new(
        &scope.shared.circuit_breaker_state,
        &selected.upstream,
        selected.admission,
        ctx.events.clone(),
        ferric_http::trace_context::current_event_trace_context(ctx),
        scope.config.metrics_resolved_ip,
    );
    let outcome = send_to_backend(scope, ctx, backend_set, &selected, metrics).await;
    trial_guard.finish();
    outcome
}

/// The attempts of [`proxy_to_backend`], which frees the trial slot after them.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn send_to_backend(
    scope: &RequestScope<'_>,
    ctx: &mut HttpContext,
    backend_set: &mut BackendSet<'_>,
    selected: &SelectionOutcome,
    metrics: &mut ProxyMetrics,
) -> Result<BackendOutcome, ProxyError> {
    let config = scope.config;
    let shared = scope.shared;

    // Stage span attributes for the selected backend before any network
    // I/O. The post-request injection in `ReverseProxyStage` never runs
    // when a pipeline timeout cancels this future, so without this the
    // timed-out `reverse_proxy` span would carry no backend context.
    crate::metrics::inject_selected_backend_span_attributes(ctx, &selected.upstream);
    if let (Some(health_check_state), Some(conn_state)) =
        (shared.health_check_state, shared.conn_state)
    {
        crate::metrics::inject_upstream_state_span_attributes(
            ctx,
            &selected.upstream,
            &shared.circuit_breaker_state,
            &shared.flapping_state,
            health_check_state,
            conn_state,
            config.slow_start_duration(),
        );
    }

    let proxy_request_url: http::Uri =
        selected
            .upstream
            .proxy_to
            .parse()
            .map_err(|error| ProxyError::InvalidUpstreamUrl {
                url: selected.upstream.proxy_to.clone(),
                error,
            })?;
    let mut target = pool::PoolTarget {
        config,
        cm: shared.cm,
        upstream: selected.upstream.clone(),
        proxy_url: &proxy_request_url,
        // Both addresses are needed. A Unix socket listener knows neither.
        proxied: config
            .proxy_header
            .and(ctx.remote_address)
            .zip(ctx.local_address)
            .map(|(client, local)| ProxiedConnection { client, local }),
        idle_timeout: selected.upstream.inner.idle_timeout,
        is_https: proxy_request_url.scheme_str() == Some("https"),
        http1_only: false,
        webtransport: ctx.req.as_ref().is_some_and(webtransport::asks_for_session),
    };

    // Same-upstream retry loop: retry the selected backend on transport failure
    // before falling back to another backend via retry_connection.
    let mut attempts = BackendAttempts {
        scope,
        backend_set,
        upstream: &selected.upstream,
        admission: selected.admission,
        metrics,
        retry_count: 0,
    };
    let mut choice = ConnectionChoice::Any;
    let response = loop {
        let tracker_for_attempt = selected.tracker.clone();
        let result = pool::try_send_with_pool(
            ctx,
            &target,
            tracker_for_attempt,
            std::mem::replace(&mut choice, ConnectionChoice::Any),
            attempts.metrics,
        )
        .await;
        match result {
            Ok(resp) => break attempts.finish_success(ctx, resp),
            // The backend had closed the pooled connection. This is no retry,
            // as the backend did not get the request.
            Err(e)
                if e.is_unsent()
                    && attempts.metrics.last_connection == ConnectionOrigin::Pooled
                    && ctx.req.is_some() =>
            {
                choice = ConnectionChoice::New;
            }
            // Nothing was sent yet, so this is no retry either.
            Err(ProxyError::ExtendedConnectUnsupported)
                if target.can_fall_back_to_http1() && ctx.req.is_some() =>
            {
                target.http1_only = true;
            }
            Err(e) => match attempts.handle_failure(ctx, &e) {
                AfterFailure::RetrySameBackend => {
                    sleep_retry_interval(config.retry_interval).await;
                }
                AfterFailure::Failover => return Ok(BackendOutcome::Failover),
                AfterFailure::Respond(response) => break response,
            },
        }
    };
    attempts.metrics.circuit_breaker_metrics = attempts.backend_set.get_circuit_metrics();
    Ok(BackendOutcome::Respond(response))
}

/// Main proxy execution.
///
/// Returns the HTTP response and collected metrics for post-request emission.
///
/// # Errors
///
/// Returns an error when a selected upstream URL cannot be parsed.
/// Backend failures become error responses, not errors.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn execute_proxy(
    ctx: &mut HttpContext,
    config: &mut ProxyConfig,
    shared: &ProxyShared<'_>,
) -> Result<(HttpResponse, ProxyMetrics), ProxyError> {
    let upstreams = crate::upstream::resolve_upstreams(
        std::mem::take(&mut config.upstreams),
        shared.dns_caches,
    )
    .await;
    let _held = shared.sweeper.hold(&upstreams);
    let config: &ProxyConfig = config;

    let mut metrics = ProxyMetrics::new();

    if upstreams.is_empty() {
        emit_error(ctx, "Reverse proxy: no healthy upstream backends available");
        return Ok((HttpResponse::BuiltinError(502, None), metrics));
    }

    let affinity = extract_affinity_key(config.affinity.as_ref(), ctx);
    let cookie_set = affinity.as_ref().is_some_and(|(_, c)| *c);
    let affinity_key = affinity.map(|(k, _)| k);
    let scope = RequestScope {
        config,
        shared,
        cookie_set,
        affinity_key: affinity_key.as_deref(),
        upstream_count: upstreams.len(),
    };

    let event_sink = ctx.events.clone();
    let mut backend_set = BackendSet::new(
        &upstreams,
        shared.algorithm,
        shared.conn_state,
        shared.ewma_state,
        shared.health_check_state,
        circuit_breaker(config, shared, ctx, &event_sink),
        config.affinity.as_ref().map(|t| &t.affinity_type),
        affinity_key.as_deref(),
        shared.affinity_map,
        config.metrics_resolved_ip,
    );

    // Backend selection loop, retries on connection failure when retry_connection is enabled
    loop {
        // Select upstream via load balancing (tracker already initialized inside)
        let Some(mut selected) = backend_set.next_backend() else {
            emit_error(ctx, "Reverse proxy: all upstream backends are unhealthy");
            let exclusions = backend_set.take_exclusions();
            metrics
                .excluded_already_tried
                .extend(exclusions.already_tried);
            metrics
                .excluded_circuit_open
                .extend(exclusions.circuit_open);
            metrics.excluded_overloaded.extend(exclusions.overloaded);
            return Ok((HttpResponse::BuiltinError(503, None), metrics));
        };

        metrics.selected_backends.insert(selected.upstream.clone());
        metrics.final_selected_backend = Some(selected.upstream.clone());
        metrics.selected_score = selected.selected_score;
        let exclusions = std::mem::take(&mut selected.exclusions);
        metrics
            .excluded_already_tried
            .extend(exclusions.already_tried);
        metrics
            .excluded_circuit_open
            .extend(exclusions.circuit_open);
        metrics.excluded_overloaded.extend(exclusions.overloaded);

        match proxy_to_backend(&scope, ctx, &mut backend_set, selected, &mut metrics).await? {
            BackendOutcome::Respond(response) => return Ok((response, metrics)),
            BackendOutcome::Failover => {}
        }
    }
}
