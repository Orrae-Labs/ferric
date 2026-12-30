mod config;
mod status;

use ferric_core::config::ServerConfiguration;
use ferric_observability::{
    CompositeEventSink, Event, LogEvent, LogLevel, Measurement, MetricAttributeValue, MetricEvent,
    UnsignedOrFloat,
};
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::body::Incoming;
use hyper::{Request, Response};

use self::status::StatusResponse;

#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AdminState {
    /// Served by the `/config` endpoint.
    pub full_config: std::sync::Arc<ServerConfiguration>,
    pub events: std::sync::Arc<CompositeEventSink>,
}

/// Emits per-request duration and count metrics, except for `/health`, a
/// high-frequency probe with little signal.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn admin_metrics_middleware<F, Fut>(
    request: Request<Incoming>,
    events: &CompositeEventSink,
    request_fn: F,
) -> Response<Full<Bytes>>
where
    F: FnOnce(Request<Incoming>) -> Fut,
    Fut: std::future::Future<Output = Response<Full<Bytes>>>,
{
    let path_label = path_to_label(request.uri().path());
    let method_label = method_to_label(request.method().as_str());

    let start = std::time::Instant::now();
    let response = request_fn(request).await;
    let duration = start.elapsed().as_secs_f64();
    let status_code = response.status().as_u16();

    if path_label != "/health" {
        let attrs = vec![
            (
                "http.request.method",
                MetricAttributeValue::StaticStr(method_label),
            ),
            ("url.path", MetricAttributeValue::StaticStr(path_label)),
            (
                "http.response.status_code",
                MetricAttributeValue::I64(i64::from(status_code)),
            ),
        ];

        events.emit(Event::Metric(MetricEvent {
            name: "ferric.admin.request.duration",
            attributes: attrs.clone(),
            measurement: Measurement::Histogram {
                buckets: Some(
                    vec![
                        0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0,
                    ]
                    .into(),
                ),
                sample: UnsignedOrFloat::F64(duration),
            },
            unit: Some("s"),
            description: Some("Duration of admin API requests"),
            trace_context: None,
        }));

        events.emit(Event::Metric(MetricEvent {
            name: "ferric.admin.request.count",
            attributes: attrs,
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: None,
            description: Some("Total number of admin API requests"),
            trace_context: None,
        }));
    }

    response
}

/// Map a request path to a bounded set of labels. Requests are counted before
/// authentication, so clients could otherwise create any number of metric series.
fn path_to_label(path: &str) -> &'static str {
    match path {
        "/health" => "/health",
        "/status" => "/status",
        "/config" => "/config",
        "/reload" => "/reload",
        "/runtime" => "/runtime",
        _ => "_other",
    }
}

/// Map HTTP method to a bounded set of labels to prevent cardinality explosion.
fn method_to_label(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "PATCH" => "PATCH",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        _ => "_other",
    }
}

/// Build a response with a static plain body and no extra headers.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn plain_response(
    status: http::StatusCode,
    body: &'static [u8],
) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from_static(body)));
    *response.status_mut() = status;
    response
}

/// Build a response with a JSON body and `Content-Type: application/json`.
fn json_response(status: http::StatusCode, body: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from_owner(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    response
}

fn emit_log(events: &CompositeEventSink, level: LogLevel, message: String, summary: &'static str) {
    events.emit(Event::Log(LogEvent {
        level,
        message,
        summary: std::borrow::Cow::Borrowed(summary),
        target: "ferric-admin-api",
        attributes: vec![],
        trace_context: None,
    }));
}

/// `GET /health`: returns 200 OK if the server is running, or 503 during shutdown.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn health_handler() -> Response<Full<Bytes>> {
    if ferric_core::shutdown::is_shutdown_requested() {
        plain_response(
            http::StatusCode::SERVICE_UNAVAILABLE,
            b"Service unavailable",
        )
    } else {
        plain_response(http::StatusCode::OK, b"OK")
    }
}

/// `GET /status`: returns JSON with uptime, connection counts, and reload stats.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn status_handler() -> Response<Full<Bytes>> {
    let metrics = StatusResponse::from_global();
    json_response(
        http::StatusCode::OK,
        serde_json::json!({
            "uptime_sec": metrics.uptime_sec,
            "connections_active": metrics.connections_active,
            "requests_total": metrics.requests_total,
            "reloads": metrics.reloads,
            "observability_events_dropped": metrics.observability_events_dropped,
            "observability_event_queue_len": metrics.observability_event_queue_len,
            "config_file_hash": metrics.config_file_hash,
            "config_file_mtime": metrics.config_file_mtime,
            "config_drift": metrics.config_drift,
            "config_drift_hints_enabled": metrics.config_drift_hints_enabled,
        })
        .to_string(),
    )
}

/// `GET /config`: returns the current effective configuration as sanitized JSON.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn config_handler(state: &AdminState) -> Response<Full<Bytes>> {
    let sanitized = config::sanitize_config(&state.full_config);
    emit_log(
        &state.events,
        LogLevel::Info,
        "Admin config queried".to_string(),
        "Admin config queried",
    );
    json_response(http::StatusCode::OK, sanitized.to_string())
}

/// `POST /reload`: triggers a configuration reload by cancelling the global reload token.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn reload_handler(state: &AdminState) -> Response<Full<Bytes>> {
    let start = std::time::Instant::now();
    {
        let previous_state = ferric_core::shutdown::RELOAD_STATE.load_full();
        ferric_core::shutdown::request_reload();
        tokio::select! {
            () = previous_state.0.cancelled() => {}
            // It does not reload any more.
            () = ferric_core::shutdown::shutdown_requested() => {
                return plain_response(
                    http::StatusCode::SERVICE_UNAVAILABLE,
                    b"Service unavailable",
                );
            }
        }
    }
    let duration = start.elapsed().as_secs_f64();
    let current_state = ferric_core::shutdown::RELOAD_STATE.load_full();
    let Some(error) = current_state.1.get_state().await else {
        emit_log(
            &state.events,
            LogLevel::Info,
            format!("Admin config reload completed in {duration:.3}s"),
            "Admin config reload completed",
        );
        state.events.emit(Event::Metric(MetricEvent {
            name: "ferric.admin.reload.count",
            attributes: vec![("http.response.status_code", MetricAttributeValue::I64(200))],
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: None,
            description: Some("Total admin config reload attempts"),
            trace_context: None,
        }));
        return json_response(
            http::StatusCode::OK,
            serde_json::json!({ "status": "reload_initiated", "error": null }).to_string(),
        );
    };
    emit_log(
        &state.events,
        LogLevel::Error,
        format!("Admin config reload failed: {error}"),
        "Admin config reload failed",
    );
    state.events.emit(Event::Metric(MetricEvent {
        name: "ferric.admin.reload.count",
        attributes: vec![("http.response.status_code", MetricAttributeValue::I64(500))],
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: None,
        description: Some("Total admin config reload attempts"),
        trace_context: None,
    }));
    json_response(
        http::StatusCode::INTERNAL_SERVER_ERROR,
        serde_json::json!({ "status": "reload_failed", "error": error }).to_string(),
    )
}

/// `GET /reload`: returns the status of the reload operation.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn reload_get_handler() -> Response<Full<Bytes>> {
    let metrics = ferric_core::admin::ADMIN_METRICS.reload_metrics.read();
    json_response(
        http::StatusCode::OK,
        serde_json::json!({
            "last_reload_time": chrono::DateTime::<chrono::Utc>::from(metrics.last_reload_time).to_rfc3339(),
            "last_reload_error": metrics.last_reload_error,
            "active_generation": metrics.active_generation,
        })
        .to_string(),
    )
}

/// `GET /runtime`: returns the runtime status.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn runtime_handler() -> Response<Full<Bytes>> {
    let metrics = ferric_core::admin::ADMIN_METRICS.runtime_metrics.read();
    json_response(
        http::StatusCode::OK,
        serde_json::json!({
            "primary_threads": metrics.primary_threads,
            "io_uring_supported": metrics.io_uring_supported,
            "io_uring_runtime_enabled": metrics.io_uring_enabled,
        })
        .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::path_to_label;

    // Requirement: made-up paths share one metric label.
    #[test]
    fn unknown_paths_share_a_label() {
        for path in ["/health", "/status", "/config", "/reload", "/runtime"] {
            assert_eq!(path_to_label(path), path);
        }
        for path in ["/", "/status/", "/x1", "/x2"] {
            assert_eq!(path_to_label(path), "_other");
        }
    }
}
