use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

use ferric_observability::baggage::{self, BaggageKeyPromotion, SignalSet};
use ferric_observability::{AccessEvent, AccessVisitor};

use crate::proto::opentelemetry::proto::common::v1::{AnyValue, KeyValue};
use crate::proto::opentelemetry::proto::logs::v1::LogRecord;

use super::context::{decode_span_id, decode_trace_id};
use super::{any_bool, any_double, any_int, any_string, kv, nanos};

/// Build an OTLP log record from an access event.
///
/// The body is a short summary, and the fields of the event are mapped onto OTEL
/// semantic-convention attributes.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn build_access_log_record(
    event: &Arc<dyn AccessEvent>,
    promotions: &[BaggageKeyPromotion],
    control_plane_metadata: Option<&Arc<BTreeMap<String, String>>>,
    now: SystemTime,
) -> LogRecord {
    // Header fields become `http.request.header.<name>`.
    let mut visitor = OtelAccessAttributeVisitor::default();
    event.visit(&mut visitor);
    let mut attrs: Vec<KeyValue> = visitor
        .attributes
        .into_iter()
        .map(|(key, value)| kv(key, value))
        .collect();

    let (mut trace_id, mut span_id, mut flags) = (Vec::new(), Vec::new(), 0u32);
    if let Some(trace_context) = event.trace_context()
        && let (Some(t), Some(s)) = (
            decode_trace_id(&trace_context.trace_id),
            decode_span_id(&trace_context.span_id),
        )
    {
        trace_id = t.to_vec();
        span_id = s.to_vec();
        flags = u32::from(trace_context.sampled.unwrap_or(false));
    }

    // Promote configured baggage keys into access log attributes.
    if let Some(baggage_str) = event.trace_context().and_then(|c| c.baggage.as_deref()) {
        let extracted = baggage::extract_promoted_keys(baggage_str, promotions, SignalSet::LOGS);
        for attr in extracted {
            attrs.push(kv(attr.attribute_name, any_string(attr.value)));
        }
    }

    // Inject control plane metadata as access log attributes.
    // Prefer event-level metadata over provider-level metadata.
    let effective_metadata = event
        .control_plane_metadata()
        .or_else(|| control_plane_metadata.map(Arc::as_ref));
    if let Some(metadata) = effective_metadata {
        for (attr_key, value) in metadata {
            attrs.push(kv(
                format!("ferric.control_plane.{attr_key}"),
                any_string(value),
            ));
        }
    }

    let observed = nanos(now);
    let time_unix_nano = event.event_time().map_or(observed, nanos);
    LogRecord {
        time_unix_nano,
        observed_time_unix_nano: observed,
        severity_number: 0,
        severity_text: String::new(),
        body: Some(any_string(format!("Access log ({})", event.protocol()))),
        attributes: attrs,
        dropped_attributes_count: 0,
        flags,
        trace_id,
        span_id,
        event_name: String::new(),
    }
}

/// Captures access-log fields as typed OTEL semantic-convention attributes.
///
/// This visitor drives [`AccessEvent::visit`] and translates the
/// field names of access logs (e.g. `client_ip`, `status`, `header_user_agent`) into their
/// OTEL semantic-convention equivalents (e.g. `client.address`,
/// `http.response.status_code`, `http.request.header.user_agent`).
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct OtelAccessAttributeVisitor {
    pub attributes: Vec<(String, AnyValue)>,
}

impl OtelAccessAttributeVisitor {
    #[inline]
    fn push(&mut self, key: impl Into<String>, value: AnyValue) {
        self.attributes.push((key.into(), value));
    }
}

impl AccessVisitor for OtelAccessAttributeVisitor {
    #[inline]
    fn field_string(&mut self, name: &str, value: &str) {
        match name {
            "path" => self.push("url.path", any_string(value)),
            "path_and_query" => self.push("url.full", any_string(value)),
            "method" => self.push("http.request.method", any_string(value)),
            "version" => self.push("network.protocol.version", any_string(value)),
            "scheme" => self.push("url.scheme", any_string(value)),
            "client_ip_canonical" => self.push("client.address", any_string(value)),
            "server_ip_canonical" => self.push("server.address", any_string(value)),
            "auth_user" => self.push("user.name", any_string(value)),
            "timestamp" | "trace_id" | "span_id" | "client_ip" | "server_ip" => {
                // The record has its own timestamp and trace context, and the
                // canonical addresses are used instead of these.
            }
            "content_length" => {
                if let Ok(value) = str::parse::<i64>(value) {
                    self.push("http.response.body.size", any_int(value));
                }
            }
            f if f.contains('.') => {
                self.push(f, any_string(value));
            }
            _ => {
                if let Some(header) =
                    name.strip_prefix(ferric_observability::REQUEST_HEADER_FIELD_PREFIX)
                {
                    self.push(format!("http.request.header.{header}"), any_string(value));
                } else if let Some(header) =
                    name.strip_prefix(ferric_observability::RESPONSE_HEADER_FIELD_PREFIX)
                {
                    self.push(format!("http.response.header.{header}"), any_string(value));
                } else {
                    self.push(format!("ferric.custom.{name}"), any_string(value));
                }
            }
        }
    }

    #[inline]
    fn field_u64(&mut self, name: &str, value: u64) {
        let int = i64::try_from(value).unwrap_or(i64::MAX);
        match name {
            "status" => self.push("http.response.status_code", any_int(int)),
            "client_port" => self.push("client.port", any_int(int)),
            "server_port" => self.push("server.port", any_int(int)),
            "content_length" => self.push("http.response.body.size", any_int(int)),
            f if f.contains('.') => {
                self.push(f, any_int(int));
            }
            s => self.push(format!("ferric.custom.{s}"), any_int(int)),
        }
    }

    #[inline]
    fn field_f64(&mut self, name: &str, value: f64) {
        if name == "duration_secs" {
            self.push("http.server.request.duration", any_double(value));
        } else if name.contains('.') {
            self.push(name, any_double(value));
        } else {
            self.push(format!("ferric.custom.{name}"), any_double(value));
        }
    }

    #[inline]
    fn field_bool(&mut self, name: &str, value: bool) {
        if name.contains('.') {
            self.push(name, any_bool(value));
        } else {
            self.push(format!("ferric.custom.{name}"), any_bool(value));
        }
    }
}
