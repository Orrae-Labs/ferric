use std::time::SystemTime;

use ferric_observability::baggage::{BaggageKeyPromotion, SignalSet};
use ferric_observability::{LogAttributeValue, LogEvent, LogLevel};

use crate::proto::opentelemetry::proto::common::v1::KeyValue;
use crate::proto::opentelemetry::proto::logs::v1::{LogRecord, SeverityNumber};

use super::context::RecordContext;
use super::{any_bool, any_double, any_int, any_string, kv, nanos, push_promoted};

/// Build an OTLP log record from a domain log event.
///
/// The log body is the short OTEL summary, and per-event attributes are
/// published as typed values.
#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn build_log_record(
    event: &LogEvent,
    promotions: &[BaggageKeyPromotion],
    now: SystemTime,
) -> LogRecord {
    let mut attrs: Vec<KeyValue> = Vec::with_capacity(event.attributes.len() + 2);
    attrs.push(kv("log.target", any_string(event.target)));

    for (key, value) in &event.attributes {
        attrs.push(log_kv(key, value));
    }

    let (severity_number, severity_text) = match event.level {
        LogLevel::Error => (i32::from(SeverityNumber::Error), "ERROR"),
        LogLevel::Warn => (i32::from(SeverityNumber::Warn), "WARN"),
        LogLevel::Info => (i32::from(SeverityNumber::Info), "INFO"),
        LogLevel::Debug => (i32::from(SeverityNumber::Debug), "DEBUG"),
    };

    let trace_context = event.trace_context.as_ref();
    let RecordContext {
        trace_id,
        span_id,
        flags,
    } = RecordContext::of(trace_context);
    push_promoted(&mut attrs, trace_context, promotions, SignalSet::LOGS);

    let timestamp = nanos(now);
    LogRecord {
        time_unix_nano: timestamp,
        observed_time_unix_nano: timestamp,
        severity_number,
        severity_text: severity_text.to_string(),
        body: Some(any_string(event.summary.as_ref())),
        attributes: attrs,
        dropped_attributes_count: 0,
        flags,
        trace_id,
        span_id,
        event_name: String::new(),
    }
}

/// Convert a [`LogAttributeValue`] into an OTLP key-value preserving its
/// underlying type (string, bool, integer, float).
#[inline]
fn log_kv(key: &'static str, value: &LogAttributeValue) -> KeyValue {
    match value {
        LogAttributeValue::String(s) => kv(key, any_string(s)),
        LogAttributeValue::StaticStr(s) => kv(key, any_string(*s)),
        LogAttributeValue::Bool(b) => kv(key, any_bool(*b)),
        LogAttributeValue::I64(i) => kv(key, any_int(*i)),
        LogAttributeValue::F64(f) => kv(key, any_double(*f)),
    }
}
