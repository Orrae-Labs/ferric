//! Event types for the observability subsystem.
//!
//! Every observable action in Ferron is represented as an [`Event`].
//! Sinks receive events and forward them to their respective backends
//! (logs to file, metrics to Prometheus, traces to OTLP, etc.).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::{SpanId, TraceId};

pub use super::access::*;

/// A top-level observability event.
///
/// Modules construct and emit events through a [`CompositeEventSink`](crate::CompositeEventSink).
/// The sink dispatches each variant to the sinks that handle it.
#[derive(Clone)]
pub enum Event {
    /// A structured access log event (e.g. HTTP request/response).
    Access(Arc<dyn AccessEvent>),
    /// A traditional application log message.
    Log(LogEvent),
    /// A numeric metric (counter, gauge, histogram).
    Metric(MetricEvent),
    /// A distributed trace event (span start or end).
    Trace(TraceEvent),
}

/// A traditional full-text log message (used by `console` and `file` sinks, and by
/// OTLP `log_style legacy`).
///
/// In OTLP `log_style modern`, the `summary` field is used as the log body and
/// `attributes` are emitted as typed OpenTelemetry attributes instead.
#[derive(Clone)]
pub struct LogEvent {
    pub level: LogLevel,
    /// Traditional full-text message. Always rendered by `console` and `file`
    /// sinks and by OTLP `log_style legacy`.
    pub message: String,
    /// Short summary used by OTLP `log_style modern` as the log body.
    pub summary: Cow<'static, str>,
    /// Module or component that produced this log (e.g. `"ferron_http_server"`).
    pub target: &'static str,
    /// Typed structured attributes. Emitted as OpenTelemetry log record
    /// attributes in OTLP `log_style modern`. Ignored by other sinks.
    pub attributes: Vec<(&'static str, LogAttributeValue)>,
    pub trace_context: Option<EventTraceContext>,
}

/// Mirrors OTEL semantic convention attribute types.
#[derive(Clone, Debug, PartialEq)]
pub enum LogAttributeValue {
    String(String),
    StaticStr(&'static str),
    Bool(bool),
    I64(i64),
    F64(f64),
}

/// Log severity level.
#[derive(Copy, Clone)]
pub enum LogLevel {
    /// Error: something failed and requires attention.
    Error,
    /// Warn: something unexpected but non-fatal happened.
    Warn,
    /// Info: normal operational messages.
    Info,
    /// Debug: detailed diagnostic information.
    Debug,
}

#[derive(Clone)]
pub struct MetricEvent {
    pub name: &'static str,
    pub attributes: Vec<(&'static str, MetricAttributeValue)>,
    pub measurement: Measurement,
    pub unit: Option<&'static str>,
    pub description: Option<&'static str>,
    pub trace_context: Option<EventTraceContext>,
}

/// The kind of a metric with the number that the event reports for it.
#[derive(Clone, Debug, PartialEq)]
pub enum Measurement {
    /// An amount to add to a total that only grows.
    Counter(UnsignedOrFloat),
    /// A change of a total that can also shrink.
    UpDownCounter(SignedOrFloat),
    /// The current level.
    Gauge(MetricValue),
    Histogram {
        /// The upper bounds of the explicit buckets. `None` leaves them to the
        /// backend.
        buckets: Option<Cow<'static, [f64]>>,
        sample: UnsignedOrFloat,
    },
}

impl Measurement {
    #[must_use]
    pub const fn value(&self) -> MetricValue {
        match self {
            Self::Counter(UnsignedOrFloat::U64(value))
            | Self::Histogram {
                sample: UnsignedOrFloat::U64(value),
                ..
            } => MetricValue::U64(*value),
            Self::Counter(UnsignedOrFloat::F64(value))
            | Self::UpDownCounter(SignedOrFloat::F64(value))
            | Self::Histogram {
                sample: UnsignedOrFloat::F64(value),
                ..
            } => MetricValue::F64(*value),
            Self::UpDownCounter(SignedOrFloat::I64(value)) => MetricValue::I64(*value),
            Self::Gauge(value) => *value,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum UnsignedOrFloat {
    U64(u64),
    F64(f64),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SignedOrFloat {
    I64(i64),
    F64(f64),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum MetricValue {
    F64(f64),
    U64(u64),
    I64(i64),
}

#[derive(Clone, Debug, PartialEq)]
pub enum MetricAttributeValue {
    String(String),
    StaticStr(&'static str),
    Bool(bool),
    I64(i64),
    F64(f64),
}

/// Mirrors OTEL semantic convention attribute types.
#[derive(Clone, Debug, PartialEq)]
pub enum TraceAttributeValue {
    String(String),
    StaticStr(&'static str),
    Bool(bool),
    I64(i64),
    F64(f64),
}

impl TraceAttributeValue {
    /// The text of a string value, and `None` for a value of another type.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text),
            Self::StaticStr(text) => Some(text),
            Self::Bool(_) | Self::I64(_) | Self::F64(_) => None,
        }
    }
}

/// W3C trace context attached to an event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventTraceContext {
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub baggage: Option<String>,
    pub tracestate: Option<String>,
    /// Whether the trace was sampled, if known.
    pub sampled: Option<bool>,
}

/// Identifies a span to link to, optionally with attributes.
///
/// Span links connect causally related spans that do not have a direct
/// parent-child relationship. For example, a control plane event that
/// triggers multiple data plane requests would link to each resulting
/// request span.
#[derive(Clone, Debug)]
pub struct SpanLink {
    pub trace_id: TraceId,
    pub span_id: SpanId,
    /// Whether the linked span was sampled.
    pub sampled: Option<bool>,
    pub attributes: Vec<(String, TraceAttributeValue)>,
}

/// Identifies a span's parent, either by lookup key or by explicit trace/span IDs.
#[derive(Clone)]
pub enum Parent {
    /// Reference a parent span by a logical key (resolved at emission time).
    ByKey(String),
    /// Reference a parent span by explicit trace and span IDs.
    ById {
        trace_id: TraceId,
        span_id: SpanId,
        /// Whether the parent span was sampled.
        sampled: Option<bool>,
        /// W3C baggage associated with the parent span.
        baggage: Option<String>,
    },
}

/// A distributed trace event: either start or end a span.
#[derive(Clone)]
#[expect(
    clippy::large_enum_variant,
    reason = "a span start is built once and moved into the sink; boxing it adds an allocation per span"
)]
pub enum TraceEvent {
    /// Start a new span with the given name, optional parent, and attributes.
    ///
    /// `builder_attributes` are set on the `SpanBuilder` **before** the span is
    /// built, making them visible to the sampler. `attributes` are set **after**
    /// the span is built and are not visible to the sampler.
    /// `links` connect this span to causally related spans without a
    /// parent-child relationship.
    StartSpan {
        /// Unique key identifying this span (used to match StartSpan/EndSpan).
        key: Cow<'static, str>,
        /// Human-readable span name (e.g. `"GET /api/users"`).
        name: Cow<'static, str>,
        /// Parent span reference, if any.
        parent: Option<Parent>,
        /// W3C trace context for this span.
        trace_context: Option<EventTraceContext>,
        /// Attributes set on the `SpanBuilder` before building (visible to the sampler).
        builder_attributes: Vec<(Cow<'static, str>, TraceAttributeValue)>,
        /// Attributes set after the span is built (not visible to the sampler).
        attributes: Vec<(&'static str, TraceAttributeValue)>,
        /// Links to causally related spans.
        links: Vec<SpanLink>,
        /// Control plane metadata to include as `ferron.control_plane.*` attributes.
        control_plane_metadata: Option<Arc<BTreeMap<String, String>>>,
    },
    /// End the span with the given name, optional error description, and final attributes.
    /// Attributes here are merged with those from `StartSpan` and are useful for values
    /// only known at response time (e.g. `http.response.status_code`).
    EndSpan {
        /// Unique key identifying this span (must match the corresponding `StartSpan`).
        key: Cow<'static, str>,
        /// Human-readable span name (should match the corresponding `StartSpan`).
        name: Cow<'static, str>,
        /// Optional error description if the span ended with a failure.
        error: Option<String>,
        /// Final attributes merged with those from `StartSpan` (e.g. response status code).
        attributes: Vec<(&'static str, TraceAttributeValue)>,
        /// Control plane metadata to include as `ferron.control_plane.*` attributes.
        control_plane_metadata: Option<Arc<BTreeMap<String, String>>>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_attribute_value_partial_eq() {
        assert_eq!(LogAttributeValue::Bool(true), LogAttributeValue::Bool(true));
        assert_ne!(
            LogAttributeValue::Bool(true),
            LogAttributeValue::Bool(false)
        );
        assert_eq!(LogAttributeValue::I64(42), LogAttributeValue::I64(42));
        assert_eq!(
            LogAttributeValue::String("x".to_string()),
            LogAttributeValue::String("x".to_string())
        );
        assert_eq!(
            LogAttributeValue::StaticStr("x"),
            LogAttributeValue::StaticStr("x")
        );
        assert_eq!(LogAttributeValue::F64(1.5), LogAttributeValue::F64(1.5));
    }

    #[test]
    fn log_event_round_trip_struct_literal() {
        let event = LogEvent {
            level: LogLevel::Info,
            message: "full text message".to_string(),
            summary: "short".into(),
            target: "ferron-test",
            attributes: vec![(
                "client.address",
                LogAttributeValue::String("127.0.0.1".to_string()),
            )],
            trace_context: None,
        };
        assert_eq!(event.message, "full text message");
        assert_eq!(event.summary, "short");
        assert_eq!(event.target, "ferron-test");
        assert_eq!(event.attributes.len(), 1);
        assert_eq!(
            event.attributes[0],
            (
                "client.address",
                LogAttributeValue::String("127.0.0.1".to_string())
            )
        );
    }
}
