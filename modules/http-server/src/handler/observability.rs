use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ferric_core::pipeline::{PipelineError, Stage, StageHooks, StageOutcome};
use ferric_http::access_log::CustomAccessLogField;
use ferric_http::span::HttpContextSpanExt;
use ferric_http::variables::canonicalize_ip;
use ferric_http::{HttpRequest, trace_context};
use ferric_observability::sampler::TraceSamplingMode;
use ferric_observability::{
    AccessEvent, AccessVisitor, CompositeEventSink, Event, EventTraceContext, LogAttributeValue,
    MetricAttributeValue, Parent, TraceAttributeValue, TraceEvent,
};
use rustc_hash::{FxHashMap, FxHashSet};

pub(super) use ferric_http::trace_context::to_event_trace_context;

/// Build the OpenTelemetry `http.route` value from the matched location path.
///
/// The segments are the configured `location` block names from root to leaf, so
/// the result stays low-cardinality (`/api/users/:id`) rather than repeating the
/// concrete request path. Returns `None` when no `location` block matched, so the
/// attribute can be omitted instead of reporting a placeholder route.
#[inline]
pub(super) fn route_template(path_segments: &[String]) -> Option<String> {
    (!path_segments.is_empty()).then(|| format!("/{}", path_segments.join("/")))
}

static SPAN_KEY_COUNTER: AtomicU64 = AtomicU64::new(1);
/// List of sensitive fields to redact from log output by default (lower-case).
const SENSITIVE_FIELDS_REDACTED: &[&str] = &[
    "password",
    "secret", // Credentials
    "cookie", // HTTP cookies
    "key",
    "token",         // API keys and tokens
    "authorization", // HTTP auth headers
];

fn is_sensitive_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    SENSITIVE_FIELDS_REDACTED
        .iter()
        .any(|field| name.contains(field))
}

/// The error of a span whose work was cancelled.
const INCOMPLETE: &str = "Pipeline couldn't complete (timeout or error)";

/// A span that has started. If it is dropped, it ends with an error.
pub(super) struct OpenSpan<'a> {
    events: &'a CompositeEventSink,
    key: String,
    name: &'static str,
    error: Option<String>,
    attributes: Vec<(&'static str, TraceAttributeValue)>,
    control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
}

impl<'a> OpenSpan<'a> {
    pub(super) fn start(
        events: &'a CompositeEventSink,
        name: &'static str,
        key: String,
        parent: Option<&str>,
        attributes: Vec<(&'static str, TraceAttributeValue)>,
        control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
    ) -> Self {
        events.emit(Event::Trace(TraceEvent::StartSpan {
            key: Cow::Owned(key.clone()),
            name: Cow::Borrowed(name),
            parent: parent.map(|key| Parent::ByKey(key.to_owned())),
            trace_context: None,
            builder_attributes: vec![],
            attributes,
            links: vec![],
            control_plane_metadata: control_plane_metadata.clone(),
        }));
        Self {
            events,
            key,
            name,
            error: Some(INCOMPLETE.to_owned()),
            attributes: vec![],
            control_plane_metadata,
        }
    }

    pub(super) fn key(&self) -> &str {
        &self.key
    }

    /// Ends the span with the outcome of its work.
    pub(super) fn end(
        mut self,
        error: Option<String>,
        attributes: Vec<(&'static str, TraceAttributeValue)>,
    ) {
        self.error = error;
        self.attributes = attributes;
    }
}

impl Drop for OpenSpan<'_> {
    fn drop(&mut self) {
        self.events.emit(Event::Trace(TraceEvent::EndSpan {
            key: Cow::Owned(std::mem::take(&mut self.key)),
            name: Cow::Borrowed(self.name),
            error: self.error.take(),
            attributes: std::mem::take(&mut self.attributes),
            control_plane_metadata: self.control_plane_metadata.take(),
        }));
    }
}

pub(super) struct PerStageSpanHooks<'a> {
    events: &'a CompositeEventSink,
    /// The span the stage spans belong to. `None` turns the hooks off.
    parent_span_key: Option<&'a str>,
    stage_group: &'a str,
    keys: FxHashSet<(String, String)>,
    control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
}

impl<'a> PerStageSpanHooks<'a> {
    #[inline]
    pub(super) fn new(
        events: &'a CompositeEventSink,
        parent_span_key: Option<&'a str>,
        stage_group: &'a str,
        control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
    ) -> Self {
        Self {
            events,
            parent_span_key,
            stage_group,
            keys: FxHashSet::default(),
            control_plane_metadata,
        }
    }

    #[inline]
    fn stage_key(&self, parent_span_key: &str, stage_name: &str, inverse: bool) -> String {
        let suffix = if inverse { ":inverse" } else { "" };
        format!(
            "{parent_span_key}:{}:{stage_name}{suffix}",
            self.stage_group
        )
    }

    #[inline]
    fn flush(&mut self) {
        if self.parent_span_key.is_none() {
            return;
        }
        for (event_key, event_name) in self.keys.drain() {
            self.events.emit(Event::Trace(TraceEvent::EndSpan {
                key: Cow::Owned(event_key),
                name: Cow::Owned(event_name),
                error: Some(INCOMPLETE.to_owned()),
                attributes: vec![],
                control_plane_metadata: self.control_plane_metadata.clone(),
            }));
        }
    }

    /// End all unfinished stage spans, attaching span attributes staged in
    /// the request context.
    ///
    /// The regular [`StageHooks::after_stage`] path drains the context
    /// attributes into the finished span automatically, but it never runs
    /// when a pipeline timeout cancels the stage future. Call this from the
    /// timeout path so timed-out spans keep the context (e.g. proxy backend
    /// selection) staged before the timeout fired instead of ending empty.
    #[inline]
    pub(super) fn flush_with_context<C: HttpContextSpanExt>(&mut self, ctx: &mut C) {
        if self.parent_span_key.is_none() {
            return;
        }
        let attributes = ctx.remove_span_attributes();
        for (event_key, event_name) in self.keys.drain() {
            self.events.emit(Event::Trace(TraceEvent::EndSpan {
                key: Cow::Owned(event_key),
                name: Cow::Owned(event_name),
                error: Some(INCOMPLETE.to_owned()),
                attributes: attributes.clone(),
                control_plane_metadata: self.control_plane_metadata.clone(),
            }));
        }
    }
}

impl Drop for PerStageSpanHooks<'_> {
    #[inline]
    fn drop(&mut self) {
        self.flush();
    }
}

impl<C> StageHooks<C> for PerStageSpanHooks<'_>
where
    C: HttpContextSpanExt,
{
    #[inline]
    async fn before_stage(&mut self, stage: &dyn Stage<C>) {
        let Some(parent_span_key) = self.parent_span_key else {
            return;
        };
        let stage_name = stage.name();
        let stage_name_otel = format!("ferric.stage.{stage_name}");
        let stage_key = self.stage_key(parent_span_key, stage_name, false);
        self.keys
            .insert((stage_key.clone(), stage_name_otel.clone()));
        self.events.emit(Event::Trace(TraceEvent::StartSpan {
            key: Cow::Owned(stage_key),
            name: Cow::Owned(stage_name_otel),
            parent: Some(Parent::ByKey(parent_span_key.to_string())),
            trace_context: None,
            builder_attributes: vec![],
            attributes: vec![(
                "ferric.stage.name",
                TraceAttributeValue::String(stage_name.to_string()),
            )],
            links: vec![],
            control_plane_metadata: self.control_plane_metadata.clone(),
        }));
    }

    #[inline]
    async fn after_stage(
        &mut self,
        stage: &dyn Stage<C>,
        result: &Result<StageOutcome, PipelineError>,
        ctx: &mut C,
    ) {
        let Some(parent_span_key) = self.parent_span_key else {
            return;
        };
        let stage_name = stage.name();
        let stage_name_otel = format!("ferric.stage.{stage_name}");
        let stage_key = self.stage_key(parent_span_key, stage_name, false);
        self.keys
            .remove(&(stage_key.clone(), stage_name_otel.clone()));
        self.events.emit(Event::Trace(TraceEvent::EndSpan {
            key: Cow::Owned(stage_key),
            name: Cow::Owned(stage_name_otel),
            error: result.as_ref().err().map(std::string::ToString::to_string),
            attributes: ctx.remove_span_attributes(),
            control_plane_metadata: self.control_plane_metadata.clone(),
        }));
    }

    #[inline]
    async fn before_stage_inverse(&mut self, stage: &dyn Stage<C>) {
        let Some(parent_span_key) = self.parent_span_key else {
            return;
        };
        let stage_name = stage.name();
        let stage_name_otel = format!("ferric.stage.{stage_name}.inverse");
        let stage_key = self.stage_key(parent_span_key, stage_name, true);
        self.keys
            .insert((stage_key.clone(), stage_name_otel.clone()));
        self.events.emit(Event::Trace(TraceEvent::StartSpan {
            key: Cow::Owned(stage_key),
            name: Cow::Owned(stage_name_otel),
            parent: Some(Parent::ByKey(parent_span_key.to_string())),
            trace_context: None,
            builder_attributes: vec![],
            attributes: vec![(
                "ferric.stage.name",
                TraceAttributeValue::String(stage_name.to_string()),
            )],
            links: vec![],
            control_plane_metadata: self.control_plane_metadata.clone(),
        }));
    }

    #[inline]
    async fn after_stage_inverse(
        &mut self,
        stage: &dyn Stage<C>,
        result: &Result<(), PipelineError>,
        ctx: &mut C,
    ) {
        let Some(parent_span_key) = self.parent_span_key else {
            return;
        };
        let stage_name = stage.name();
        let stage_name_otel = format!("ferric.stage.{stage_name}.inverse");
        let stage_key = self.stage_key(parent_span_key, stage_name, true);
        self.keys
            .remove(&(stage_key.clone(), stage_name_otel.clone()));
        self.events.emit(Event::Trace(TraceEvent::EndSpan {
            key: Cow::Owned(stage_key),
            name: Cow::Owned(stage_name_otel),
            error: result.as_ref().err().map(std::string::ToString::to_string),
            attributes: ctx.remove_span_attributes(),
            control_plane_metadata: self.control_plane_metadata.clone(),
        }));
    }
}

/// One end of a connection, as the access log and the request span report it.
pub(super) struct Endpoint {
    pub ip: String,
    pub port: u16,
    /// `ip`, with an IPv4-mapped IPv6 address written as IPv4.
    pub ip_canonical: String,
}

impl From<SocketAddr> for Endpoint {
    fn from(address: SocketAddr) -> Self {
        Self {
            ip: address.ip().to_string(),
            port: address.port(),
            ip_canonical: canonicalize_ip(address.ip()),
        }
    }
}

pub(super) struct HttpAccessLog {
    pub path: String,
    pub path_and_query: String,
    pub method: String,
    pub version: Cow<'static, str>,
    pub scheme: Cow<'static, str>,
    pub client: Option<Endpoint>,
    pub server: Option<Endpoint>,
    pub auth_user: Option<String>,
    pub status: u16,
    pub content_length: Option<u64>,
    pub duration_secs: f64,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    pub timestamp: chrono::DateTime<chrono::Local>,
    pub trace_context: Option<EventTraceContext>,
    pub custom_fields: Option<FxHashMap<String, CustomAccessLogField>>,
    pub control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
}

impl AccessEvent for HttpAccessLog {
    #[inline]
    fn protocol(&self) -> &'static str {
        "http"
    }

    #[inline]
    fn trace_context(&self) -> Option<&EventTraceContext> {
        self.trace_context.as_ref()
    }

    #[inline]
    fn event_time(&self) -> Option<std::time::SystemTime> {
        Some(self.timestamp.into())
    }

    #[inline]
    fn control_plane_metadata(&self) -> Option<&std::collections::BTreeMap<String, String>> {
        self.control_plane_metadata.as_deref()
    }

    #[inline]
    fn visit(&self, visitor: &mut dyn AccessVisitor) {
        visitor.field_string("path", &self.path);
        visitor.field_string("path_and_query", &self.path_and_query);
        visitor.field_string("method", &self.method);
        visitor.field_string("version", &self.version);
        visitor.field_string("scheme", &self.scheme);
        if let Some(client) = &self.client {
            visitor.field_string("client_ip", &client.ip);
            visitor.field_u64("client_port", u64::from(client.port));
            visitor.field_string("client_ip_canonical", &client.ip_canonical);
        }
        if let Some(server) = &self.server {
            visitor.field_string("server_ip", &server.ip);
            visitor.field_u64("server_port", u64::from(server.port));
            visitor.field_string("server_ip_canonical", &server.ip_canonical);
        }
        if let Some(user) = &self.auth_user {
            visitor.field_string("auth_user", user);
        } else {
            visitor.field_string("auth_user", "-");
        }
        visitor.field_u64("status", u64::from(self.status));
        if let Some(cl) = self.content_length {
            visitor.field_u64("content_length", cl);
        } else {
            visitor.field_string("content_length", "-");
        }
        visitor.field_f64("duration_secs", self.duration_secs);
        visitor.field_string(
            "timestamp",
            &self.timestamp.format("%d/%b/%Y:%H:%M:%S %z").to_string(),
        );
        for (name, value) in &self.request_headers {
            if is_sensitive_header(name) {
                continue;
            }
            visitor.field_string(&ferric_observability::request_header_field(name), value);
        }
        for (name, value) in &self.response_headers {
            if is_sensitive_header(name) {
                continue;
            }
            visitor.field_string(&ferric_observability::response_header_field(name), value);
        }
        if let Some(trace_context) = &self.trace_context {
            visitor.field_string("trace_id", &trace_context.trace_id.to_string());
            visitor.field_string("span_id", &trace_context.span_id.to_string());
        }
        if let Some(custom_fields) = &self.custom_fields {
            for (name, value) in custom_fields {
                match value {
                    CustomAccessLogField::String(s) => visitor.field_string(name.as_str(), s),
                    CustomAccessLogField::U64(u) => visitor.field_u64(name.as_str(), *u),
                    CustomAccessLogField::F64(f) => visitor.field_f64(name.as_str(), *f),
                    CustomAccessLogField::Bool(b) => visitor.field_bool(name.as_str(), *b),
                }
            }
        }
    }
}

#[inline]
pub(super) fn next_span_key(prefix: &str) -> String {
    format!(
        "{prefix}:{}",
        SPAN_KEY_COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// How a request's trace context is chosen, from the `http { trace }` and
/// `trace_sampling` settings.
#[derive(Debug, Clone, Copy)]
pub(super) struct TraceContextPolicy<'a> {
    /// Generate a trace context for requests that arrive without one.
    pub generate: bool,
    /// Which generated trace contexts are sampled.
    pub sampling: &'a TraceSamplingMode,
    /// Use the incoming `traceparent`, `tracestate` and `baggage` headers.
    pub trust_request: bool,
}

/// Joins the lines of a list header into one. `None` if it is not there, or if a
/// part of it is not visible ASCII.
///
/// Both `tracestate` and `baggage` can come on several lines, which are one list
/// (W3C Trace Context, section 3.3.1.1, and W3C Baggage, section 3.1).
fn joined_lines(headers: &http::HeaderMap, name: &str) -> Option<String> {
    let mut lines = headers.get_all(name).iter();
    let mut joined = lines.next()?.to_str().ok()?.to_owned();
    for line in lines {
        let line = line.to_str().ok()?;
        if !joined.is_empty() && !line.is_empty() {
            joined.push(',');
        }
        joined.push_str(line);
    }
    Some(joined)
}

#[inline]
pub(super) fn resolve_request_trace_context(
    request: &HttpRequest,
    policy: TraceContextPolicy<'_>,
    has_traces: bool,
) -> (Option<trace_context::TraceContext>, Option<Parent>) {
    let TraceContextPolicy {
        generate: generate_enabled,
        sampling,
        trust_request,
    } = policy;
    if trust_request {
        let incoming = request
            .headers()
            .get("traceparent")
            .and_then(|tp_val| tp_val.to_str().ok())
            .and_then(trace_context::parse_traceparent)
            .map(|mut trace_context| {
                trace_context.tracestate = joined_lines(request.headers(), "tracestate");
                trace_context
            });

        if let Some(mut context) = incoming {
            context.baggage = joined_lines(request.headers(), "baggage");

            let parent_trace_id = context.trace_id;
            let parent_span_id = context.span_id;
            let parent_sampled = context.sampled;
            let baggage = context.baggage.clone();
            if has_traces {
                // Generate a new span ID for the request if tracing is enabled,
                // so to not break the trace context
                context.span_id = trace_context::generate_span_id();
            }
            return (
                Some(context),
                Some(Parent::ById {
                    trace_id: parent_trace_id,
                    span_id: parent_span_id,
                    sampled: Some(parent_sampled),
                    baggage,
                }),
            );
        }
    }

    if generate_enabled {
        let mut context = trace_context::generate_traceparent(sampling);
        if trust_request {
            context.baggage = joined_lines(request.headers(), "baggage");
        }
        return (Some(context), None);
    }

    (None, None)
}

#[inline]
pub(super) const fn http_version_access_string(version: http::Version) -> &'static str {
    match version {
        http::Version::HTTP_09 => "HTTP/0.9",
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_11 => "HTTP/1.1",
        http::Version::HTTP_2 => "HTTP/2.0",
        http::Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/unknown",
    }
}

#[inline]
const fn http_version_string(version: http::Version) -> Option<&'static str> {
    match version {
        http::Version::HTTP_09 => Some("0.9"),
        http::Version::HTTP_10 => Some("1.0"),
        http::Version::HTTP_11 => Some("1.1"),
        http::Version::HTTP_2 => Some("2"),
        http::Version::HTTP_3 => Some("3"),
        _ => None,
    }
}

/// Categorize an HTTP method into a bounded set for metric dimensions.
///
/// Standard methods are kept as-is; unknown methods are collapsed into `_other`
/// to prevent high-cardinality label explosion from custom/fuzzed HTTP methods.
const fn categorize_http_method(method: &http::Method) -> &'static str {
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

#[inline]
pub(super) fn build_metric_attributes(
    request: &HttpRequest,
    encrypted: bool,
    previous_error: Option<u16>,
) -> Vec<(&'static str, MetricAttributeValue)> {
    let mut attrs = Vec::with_capacity(5);
    attrs.push((
        "http.request.method",
        MetricAttributeValue::StaticStr(categorize_http_method(request.method())),
    ));
    attrs.push((
        "url.scheme",
        MetricAttributeValue::StaticStr(if encrypted { "https" } else { "http" }),
    ));
    attrs.push((
        "network.protocol.name",
        MetricAttributeValue::StaticStr("http"),
    ));
    if let Some(http_ver) = http_version_string(request.version()) {
        attrs.push((
            "network.protocol.version",
            MetricAttributeValue::StaticStr(http_ver),
        ));
    }
    if let Some(error_code) = previous_error {
        attrs.push((
            "ferric.http.request.error_status_code",
            MetricAttributeValue::I64(i64::from(error_code)),
        ));
    }
    attrs
}

#[inline]
#[must_use]
pub(super) fn get_error_log_attributes(
    error_type: &'static str,
    error_message: Option<String>,
    local_address: Option<SocketAddr>,
    remote_address: Option<SocketAddr>,
    unix_socket_path: Option<std::path::PathBuf>,
) -> Vec<(&'static str, LogAttributeValue)> {
    let mut attrs = Vec::with_capacity(6);
    attrs.push(("error.type", LogAttributeValue::StaticStr(error_type)));
    if let Some(error_message) = error_message {
        attrs.push(("error.message", LogAttributeValue::String(error_message)));
    }
    if let Some(remote_address) = remote_address {
        attrs.push((
            "client.address",
            LogAttributeValue::String(remote_address.ip().to_string()),
        ));
        attrs.push((
            "client.port",
            LogAttributeValue::I64(i64::from(remote_address.port())),
        ));
    }
    if let Some(local_address) = local_address {
        attrs.push((
            "server.address",
            LogAttributeValue::String(local_address.ip().to_string()),
        ));
        attrs.push((
            "server.port",
            LogAttributeValue::I64(i64::from(local_address.port())),
        ));
    }
    if let Some(unix_socket_path) = unix_socket_path {
        // OTel semantic conventions
        attrs.push((
            "server.address",
            LogAttributeValue::String(unix_socket_path.to_string_lossy().into_owned()),
        ));
    }

    attrs
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[test]
    fn method_cardinality_is_bounded() {
        // At most 10 unique label values (9 standard + 1 _other)
        let mut values = std::collections::HashSet::new();
        for method in &[
            http::Method::GET,
            http::Method::HEAD,
            http::Method::POST,
            http::Method::PUT,
            http::Method::DELETE,
            http::Method::CONNECT,
            http::Method::OPTIONS,
            http::Method::TRACE,
            http::Method::PATCH,
        ] {
            values.insert(categorize_http_method(method));
        }
        values.insert(categorize_http_method(
            &http::Method::from_bytes(b"CUSTOM").unwrap(),
        ));
        assert_eq!(values.len(), 10, "bounded to 9 standard + 1 _other");
    }

    // Requirement: credentials in headers stay out of the access log, in any
    // letter case, and other headers are kept.
    #[test]
    fn headers_that_carry_credentials_are_sensitive() {
        for name in ["Authorization", "set-cookie", "X-API-Key", "X-Auth-Token"] {
            assert!(is_sensitive_header(name), "{name}");
        }
        for name in ["host", "Content-Type", "User-Agent"] {
            assert!(!is_sensitive_header(name), "{name}");
        }
    }

    fn trace_context_request(headers: &[(&str, &str)]) -> HttpRequest {
        use bytes::Bytes;
        use http_body_util::Empty;

        let mut builder = http::Request::builder().method("GET");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap()
    }

    #[test]
    fn trusted_tracestate_is_preserved_not_overwritten() {
        // When the caller started the trace, its `tracestate` is authoritative.
        let request = trace_context_request(&[
            (
                "traceparent",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            ),
            ("tracestate", "vendor=abc"),
        ]);
        let (context, parent) = resolve_request_trace_context(
            &request,
            TraceContextPolicy {
                generate: true,
                sampling: &TraceSamplingMode::TraceIdRatioBased { ratio: 0.1 },
                trust_request: true,
            },
            true,
        );

        assert!(parent.is_some(), "the incoming context becomes the parent");
        assert_eq!(
            context.expect("trace context").tracestate.as_deref(),
            Some("vendor=abc")
        );
    }

    // Requirement: a trusted `tracestate` or `baggage` on several lines is one list in their order
    // (W3C Trace Context, section 3.3.1.1).
    #[test]
    fn all_lines_of_the_trace_headers_are_kept() {
        for (lines, joined) in [
            (&["a=1"][..], Some("a=1")),
            (&["a=1", "b=2,c=3", "d=4"], Some("a=1,b=2,c=3,d=4")),
            (&["", "a=1", ""], Some("a=1")),
            (&[], None),
        ] {
            let mut headers = vec![(
                "traceparent",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            )];
            for &line in lines {
                headers.extend([("tracestate", line), ("baggage", line)]);
            }
            let policy = TraceContextPolicy {
                generate: true,
                sampling: &TraceSamplingMode::AlwaysOn,
                trust_request: true,
            };
            let request = trace_context_request(&headers);
            let (context, _) = resolve_request_trace_context(&request, policy, true);
            let context = context.unwrap();
            assert_eq!(context.tracestate.as_deref(), joined);
            assert_eq!(context.baggage.as_deref(), joined);
        }
    }

    #[test]
    fn build_metric_attributes_uses_bounded_method() {
        use bytes::Bytes;
        use http_body_util::Empty;

        let request = http::Request::builder()
            .method("FROBULATE")
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();

        let attrs = build_metric_attributes(&request, false, None);
        let method_attr = attrs
            .iter()
            .find(|(k, _)| *k == "http.request.method")
            .expect("method attr must exist");

        let MetricAttributeValue::StaticStr(method) = &method_attr.1 else {
            panic!("method should be StaticStr after categorization");
        };
        assert_eq!(*method, "_other");
    }

    struct RecordingSink {
        events: parking_lot::Mutex<Vec<Event>>,
    }

    impl Default for RecordingSink {
        fn default() -> Self {
            Self {
                events: parking_lot::Mutex::new(Vec::new()),
            }
        }
    }

    impl ferric_observability::EventSink for RecordingSink {
        fn emit(&self, event: Event) {
            self.events.lock().push(event);
        }

        fn processes_traces(&self) -> bool {
            true
        }
    }

    struct DummyStage;

    #[async_trait::async_trait(?Send)]
    impl ferric_core::pipeline::Stage<ferric_http::HttpContext> for DummyStage {
        fn name(&self) -> &'static str {
            "dummy"
        }

        async fn run(
            &self,
            _ctx: &mut ferric_http::HttpContext,
        ) -> Result<ferric_core::pipeline::StageOutcome, ferric_core::pipeline::PipelineError>
        {
            Ok(StageOutcome::Continue)
        }
    }

    #[tokio::test]
    async fn timeout_flush_attaches_staged_span_attributes() {
        use ferric_core::pipeline::StageHooks;

        let recorder = std::sync::Arc::new(RecordingSink::default());
        let events = CompositeEventSink::new(vec![recorder.clone()]);
        let mut hooks = PerStageSpanHooks::new(&events, Some("parent"), "http", None);

        // Simulate a stage that started but was cancelled by a timeout: its
        // `after_stage` hook never runs.
        hooks.before_stage(&DummyStage).await;

        // Attributes staged by the stage before the timeout fired.
        let mut ctx = ferric_http::HttpContext::default();
        ctx.get_span_attributes().insert(
            "ferric.proxy.backend_url",
            TraceAttributeValue::String("http://backend:8080".to_string()),
        );

        hooks.flush_with_context(&mut ctx);

        let events = std::mem::take(&mut *recorder.events.lock());
        assert_eq!(events.len(), 2, "expected StartSpan followed by EndSpan");
        let Event::Trace(TraceEvent::EndSpan {
            name,
            error,
            attributes,
            ..
        }) = &events[1]
        else {
            panic!("expected the second event to be the stage EndSpan");
        };
        assert_eq!(name.as_ref(), "ferric.stage.dummy");
        assert!(error.is_some(), "timed-out span must carry an error");
        assert!(
            attributes.iter().any(|(key, value)| {
                *key == "ferric.proxy.backend_url"
                    && *value == TraceAttributeValue::String("http://backend:8080".to_string())
            }),
            "timed-out span must keep staged backend attributes"
        );
        assert!(
            ctx.get_span_attributes().is_empty(),
            "staged attributes must be drained by the flush"
        );
    }

    #[test]
    fn route_template_joins_matched_location_segments() {
        let segments = |v: &[&str]| -> Vec<String> {
            v.iter().map(std::string::ToString::to_string).collect()
        };

        assert_eq!(
            route_template(&segments(&["api"])),
            Some("/api".to_string())
        );
        assert_eq!(
            route_template(&segments(&["api", "users", ":id"])),
            Some("/api/users/:id".to_string())
        );
    }

    #[test]
    fn route_template_is_none_without_location_match() {
        // A request that matches only a host or IP block has no route template, so
        // `http.route` must be omitted rather than reported as a placeholder.
        assert_eq!(route_template(&[]), None);
    }

    /// `ferric.host` is a builder attribute, which means it is visible to the
    /// sampler before the request is routed. Attribute-based sampling rules for a
    /// single virtual host only work if that holds.
    #[test]
    fn ferric_host_is_visible_to_attribute_based_sampling() {
        use ferric_observability::sampler::{
            AttributeBasedDefaultAction, AttributeMatcher, AttributeSamplingRule,
            TraceSamplingConfig, TraceSamplingMode,
        };

        let rule = AttributeSamplingRule {
            attribute: "ferric.host".to_string(),
            matcher: AttributeMatcher::Exact("admin.example.com".to_string()),
        };

        let config = TraceSamplingConfig {
            mode: TraceSamplingMode::AttributeBased {
                rules: vec![rule],
                default_action: AttributeBasedDefaultAction::Drop,
            },
        };
        let sampler = ferric_observability::sampler::TraceSampler::new(&config);

        let admin = TraceAttributeValue::String("admin.example.com".to_string());
        assert!(
            sampler.should_sample(None, None, &[("ferric.host", &admin)]),
            "the sampled virtual host must be sampled"
        );

        let www = TraceAttributeValue::String("www.example.com".to_string());
        assert!(
            !sampler.should_sample(None, None, &[("ferric.host", &www)]),
            "a different virtual host must fall through to the default action"
        );
    }
}
