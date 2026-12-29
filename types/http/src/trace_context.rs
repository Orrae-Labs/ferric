//! W3C Trace Context support for distributed tracing.
//!
//! This module provides types and functions for parsing, generating, and
//! injecting W3C `traceparent`, `tracestate`, and `baggage` headers.
//! The [`TraceContext`] is stored in [`HttpContext::extensions`](crate::HttpContext::extensions)
//! via the [`TraceContextKey`] and is available throughout the request pipeline.

use http::HeaderMap;
use http::header::HeaderValue;
use rand::Rng;

use ferric_observability::HexId;
use ferric_observability::sampler::TraceSamplingMode;
pub use ferric_observability::{InvalidHexId, SpanId, TraceId};

fn random_id<const DIGITS: usize>() -> HexId<DIGITS> {
    let mut random_bytes = [0; DIGITS];
    rand::rng().fill_bytes(&mut random_bytes);
    HexId::from_low_nibbles(random_bytes)
}

/// A W3C Trace Context representation for distributed tracing.
///
/// Carries trace ID, span ID, sampling decision, and optional baggage
/// and tracestate values. Used to propagate context across service boundaries.
#[derive(Debug, Clone)]
pub struct TraceContext {
    pub trace_id: TraceId,
    pub span_id: SpanId,
    /// Whether this span should be sampled.
    pub sampled: bool,
    /// Optional W3C Baggage value.
    pub baggage: Option<String>,
    /// Optional W3C Tracestate value.
    pub tracestate: Option<String>,
}

/// Parse a `traceparent` header value into `TraceContext` (without tracestate).
///
/// Returns `None` for a value that must be ignored (W3C Trace Context, section
/// 3.2.2). Higher versions than 00 can have more fields after the known ones.
#[inline]
#[must_use]
pub fn parse_traceparent(s: &str) -> Option<TraceContext> {
    // Expected format: version-traceid-parentid-flags
    let mut fields = s.trim().split('-');
    let version = fields.next().filter(|version| is_lowercase_hex(version))?;
    let trace_id = fields.next().filter(|id| is_valid_id(id))?.parse().ok()?;
    let span_id = fields.next().filter(|id| is_valid_id(id))?.parse().ok()?;
    let flags = fields.next().filter(|flags| is_lowercase_hex(flags))?;
    let has_more = fields.next().is_some();
    if version.len() != 2 || version == "ff" || (version == "00" && has_more) || flags.len() != 2 {
        return None;
    }
    let flags_val = u8::from_str_radix(flags, 16).ok()?;
    let sampled = (flags_val & 0x01) == 0x01;
    Some(TraceContext {
        trace_id,
        span_id,
        sampled,
        baggage: None,
        tracestate: None,
    })
}

fn is_lowercase_hex(field: &str) -> bool {
    field
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// An id of zeros stands for none.
fn is_valid_id(id: &str) -> bool {
    is_lowercase_hex(id) && id.bytes().any(|digit| digit != b'0')
}

#[inline]
#[must_use]
pub fn generate_span_id() -> SpanId {
    random_id()
}

/// Starts a trace with the sampling decision of `sampling`.
///
/// When a ratio keeps the trace, `tracestate` gets the OpenTelemetry `ot` entry
/// with the threshold, from which backends compute how many traces this one
/// stands for.
#[must_use]
pub fn generate_traceparent(sampling: &TraceSamplingMode) -> TraceContext {
    let trace_id = random_id();
    let sampled = sampling.keeps_root(&trace_id);
    TraceContext {
        trace_id,
        span_id: generate_span_id(),
        baggage: None,
        sampled,
        tracestate: sampling
            .root_threshold()
            .filter(|_| sampled)
            .map(|threshold| format!("ot=th:{threshold}")),
    }
}

#[must_use]
pub fn format_traceparent(tc: &TraceContext) -> String {
    let flags = u8::from(tc.sampled);
    format!("00-{}-{}-{:02x}", tc.trace_id, tc.span_id, flags)
}

/// Replaces the `traceparent`, `tracestate` and `baggage` headers. One that `tc`
/// has no value for is removed.
pub fn inject_trace_headers(headers: &mut HeaderMap, tc: &TraceContext) {
    headers.remove("traceparent");
    headers.remove("tracestate");
    headers.remove("baggage");

    let tp = format_traceparent(tc);
    if let Ok(v) = HeaderValue::from_str(&tp) {
        headers.insert("traceparent", v);
    }
    if let Some(ts) = &tc.tracestate
        && let Ok(v) = HeaderValue::from_str(ts)
    {
        headers.insert("tracestate", v);
    }
    if let Some(b) = &tc.baggage
        && let Ok(v) = HeaderValue::from_str(b)
    {
        headers.insert("baggage", v);
    }
}

use typemap_rev::TypeMapKey;

/// `TypeMap` key for storing a [`TraceContext`] in [`HttpContext::extensions`](crate::HttpContext::extensions).
pub struct TraceContextKey;
impl TypeMapKey for TraceContextKey {
    type Value = TraceContext;
}

#[must_use]
pub fn to_event_trace_context(
    trace_context: &TraceContext,
) -> ferric_observability::EventTraceContext {
    ferric_observability::EventTraceContext {
        trace_id: trace_context.trace_id,
        span_id: trace_context.span_id,
        baggage: trace_context.baggage.clone(),
        tracestate: trace_context.tracestate.clone(),
        sampled: Some(trace_context.sampled),
    }
}

pub fn current_event_trace_context(
    ctx: &crate::HttpContext,
) -> Option<ferric_observability::EventTraceContext> {
    ctx.get::<TraceContextKey>().map(to_event_trace_context)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_valid_traceparent() {
        let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let tc = parse_traceparent(tp).unwrap();
        assert_eq!(tc.trace_id.to_string(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(tc.span_id.to_string(), "00f067aa0ba902b7");
        assert!(tc.sampled);
    }

    #[test]
    fn events_carry_the_hex_digits_of_the_ids() {
        let tc =
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
        let event = to_event_trace_context(&tc);
        assert_eq!(
            event.trace_id.as_bytes(),
            b"4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(event.span_id.as_bytes(), b"00f067aa0ba902b7");
    }

    #[test]
    fn test_parse_invalid_traceparent() {
        assert!(parse_traceparent("invalid").is_none());
        assert!(parse_traceparent("00-short-00f067aa0ba902b7-01").is_none());
        assert!(parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-short-01").is_none());
        assert!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-xx").is_none()
        );
    }

    // Requirement: an invalid version or id makes the whole value invalid, and a higher version is
    // read like version 00, whatever follows the known fields (W3C Trace Context, sections 3.2.2 and
    // 4.3).
    #[test]
    fn a_traceparent_has_a_valid_version_and_ids() {
        const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
        const SPAN: &str = "00f067aa0ba902b7";
        let zeros = |digits: usize| "0".repeat(digits);
        for (value, is_valid) in [
            (format!("00-{TRACE}-{SPAN}-00"), true),
            (format!("01-{TRACE}-{SPAN}-01"), true),
            (format!("cc-{TRACE}-{SPAN}-01-more-fields"), true),
            (format!("cc-{TRACE}-{SPAN}-01-"), true),
            (format!("cc-{TRACE}-{SPAN}-01.more"), false),
            (format!("00-{TRACE}-{SPAN}-01-more"), false),
            (format!("00-{TRACE}-{SPAN}-01-"), false),
            (format!("ff-{TRACE}-{SPAN}-01"), false),
            (format!("0-{TRACE}-{SPAN}-01"), false),
            (format!("0g-{TRACE}-{SPAN}-01"), false),
            (format!("CC-{TRACE}-{SPAN}-01"), false),
            (format!("-{TRACE}-{SPAN}-01"), false),
            (format!("00-{}-{SPAN}-01", zeros(32)), false),
            (format!("00-{TRACE}-{}-01", zeros(16)), false),
            (format!("00-{}-{SPAN}-01", TRACE.to_uppercase()), false),
            (format!("00-{TRACE}-{}-01", SPAN.to_uppercase()), false),
            (format!("00-{TRACE}-{SPAN}-0A"), false),
            (format!("00-{TRACE}-{SPAN}-1"), false),
            (format!("00-{TRACE}-{SPAN}"), false),
        ] {
            assert_eq!(parse_traceparent(&value).is_some(), is_valid, "{value}");
        }
    }

    #[test]
    fn test_format_traceparent() {
        let tc = TraceContext {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".parse().unwrap(),
            span_id: "00f067aa0ba902b7".parse().unwrap(),
            sampled: true,
            baggage: None,
            tracestate: None,
        };
        let formatted = format_traceparent(&tc);
        assert_eq!(
            formatted,
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        );
    }

    #[test]
    fn test_generate_traceparent() {
        let tc = generate_traceparent(&TraceSamplingMode::AlwaysOn);
        assert!(tc.sampled);
        let is_lowercase_hex = |id: &str| {
            id.bytes()
                .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
        };
        let (trace_id, span_id) = (tc.trace_id.to_string(), tc.span_id.to_string());
        assert_eq!(trace_id.len(), 32);
        assert_eq!(span_id.len(), 16);
        assert!(is_lowercase_hex(&trace_id), "{trace_id}");
        assert!(is_lowercase_hex(&span_id), "{span_id}");
    }

    // Requirement: a trace that a ratio kept carries the sampling threshold
    // (OpenTelemetry, `TraceState: Probability Sampling`), and one that it
    // dropped is neither flagged as sampled nor carries it.
    #[test]
    fn a_ratio_decides_about_a_new_trace_and_reports_its_threshold() {
        let sampling = TraceSamplingMode::TraceIdRatioBased { ratio: 0.5 };
        let contexts: Vec<_> = (0..128).map(|_| generate_traceparent(&sampling)).collect();
        for context in &contexts {
            let kept = context.trace_id.low_u64() & (1 << 55) != 0;
            assert_eq!(context.sampled, kept, "{context:?}");
            assert_eq!(
                context.tracestate.as_deref(),
                kept.then_some("ot=th:8"),
                "{context:?}"
            );
        }
        assert!(contexts.iter().any(|context| context.sampled));
        assert!(contexts.iter().any(|context| !context.sampled));
    }

    #[test]
    fn a_trace_without_a_ratio_has_no_threshold() {
        for (sampling, sampled) in [
            (TraceSamplingMode::AlwaysOn, true),
            (TraceSamplingMode::ParentBasedAlwaysOn, true),
            (TraceSamplingMode::AlwaysOff, false),
        ] {
            let context = generate_traceparent(&sampling);
            assert_eq!(context.sampled, sampled, "{sampling:?}");
            assert_eq!(context.tracestate, None, "{sampling:?}");
        }
    }

    #[test]
    fn test_inject_trace_headers() {
        let mut headers = HeaderMap::new();
        let tc = TraceContext {
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".parse().unwrap(),
            span_id: "00f067aa0ba902b7".parse().unwrap(),
            sampled: false,
            baggage: Some("key=value".to_string()),
            tracestate: Some("conntype=1".to_string()),
        };
        inject_trace_headers(&mut headers, &tc);
        assert_eq!(
            headers.get("traceparent").unwrap().to_str().unwrap(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"
        );
        assert_eq!(
            headers.get("tracestate").unwrap().to_str().unwrap(),
            "conntype=1"
        );
        assert_eq!(
            headers.get("baggage").unwrap().to_str().unwrap(),
            "key=value"
        );
    }
}
