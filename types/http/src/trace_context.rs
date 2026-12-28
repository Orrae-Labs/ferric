//! W3C Trace Context support for distributed tracing.
//!
//! This module provides types and functions for parsing, generating, and
//! injecting W3C `traceparent`, `tracestate`, and `baggage` headers.
//! The [`TraceContext`] is stored in [`HttpContext::extensions`](crate::HttpContext::extensions)
//! via the [`TraceContextKey`] and is available throughout the request pipeline.

use std::fmt;
use std::str::FromStr;

use http::HeaderMap;
use http::header::HeaderValue;
use rand::Rng;

/// An id of `DIGITS` lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HexId<const DIGITS: usize>([u8; DIGITS]);

pub type TraceId = HexId<32>;
pub type SpanId = HexId<16>;

impl<const DIGITS: usize> HexId<DIGITS> {
    fn random() -> Self {
        let mut random_bytes = [0; DIGITS];
        rand::rng().fill_bytes(&mut random_bytes);
        Self(random_bytes.map(low_nibble_digit))
    }
}

const fn low_nibble_digit(byte: u8) -> u8 {
    match byte & 0x0f {
        nibble @ 0..=9 => b'0' + nibble,
        nibble => b'a' + (nibble - 10),
    }
}

/// The text is not as many hex digits as the id has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidHexId;

impl fmt::Display for InvalidHexId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid trace or span id")
    }
}

impl std::error::Error for InvalidHexId {}

impl<const DIGITS: usize> FromStr for HexId<DIGITS> {
    type Err = InvalidHexId;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let digits: [u8; DIGITS] = text.as_bytes().try_into().map_err(|_| InvalidHexId)?;
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return Err(InvalidHexId);
        }
        Ok(Self(digits.map(|digit| digit.to_ascii_lowercase())))
    }
}

impl<const DIGITS: usize> fmt::Display for HexId<DIGITS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .try_for_each(|&digit| fmt::Write::write_char(f, char::from(digit)))
    }
}

impl<const DIGITS: usize> fmt::Debug for HexId<DIGITS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{self}\"")
    }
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
// FIXME: the W3C recommendation makes version `ff` and ids of only zeros
// invalid, but they are accepted, as is any text in place of the version.
#[inline]
#[must_use]
pub fn parse_traceparent(s: &str) -> Option<TraceContext> {
    // Expected format: version-traceid-parentid-flags
    let parts: Vec<&str> = s.trim().split('-').collect();
    let [_version, trace_id, parent_id, flags] = parts.as_slice() else {
        return None;
    };
    let trace_id = trace_id.parse().ok()?;
    let span_id = parent_id.parse().ok()?;
    if flags.len() != 2 || !flags.bytes().all(|byte| byte.is_ascii_hexdigit()) {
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

#[inline]
#[must_use]
pub fn generate_span_id() -> SpanId {
    SpanId::random()
}

/// Generate a new traceparent `TraceContext` (version 00) with random ids.
#[inline]
#[must_use]
pub fn generate_traceparent(sampled: bool) -> TraceContext {
    TraceContext {
        trace_id: TraceId::random(),
        span_id: generate_span_id(),
        baggage: None,
        sampled,
        tracestate: None,
    }
}

#[must_use]
pub fn format_traceparent(tc: &TraceContext) -> String {
    let flags = u8::from(tc.sampled);
    format!("00-{}-{}-{:02x}", tc.trace_id, tc.span_id, flags)
}

/// Build a W3C `tracestate` value carrying the OpenTelemetry sampling probability.
///
/// Backends use `ot` to extrapolate counts from traces that were only partially
/// sampled. Without it, a trace sampled at 10% reports one request per stored
/// trace and the totals silently disagree with the unsampled metrics.
///
/// Returns `None` when there is nothing to report: probabilities of `1.0` drop
/// no traces, and anything outside `(0.0, 1.0)` or non-finite is rejected rather
/// than written as a value a backend would have to guess about.
#[must_use]
pub fn format_sampling_tracestate(probability: f64) -> Option<String> {
    // NaN fails the range check, and the open range excludes the infinities.
    if !(probability > 0.0 && probability < 1.0) {
        return None;
    }
    // Render with enough precision to round-trip a typical ratio, then drop
    // trailing zeros so `0.10000000000000001` does not become a long literal.
    let mut rendered = format!("{probability:.6}");
    if rendered.contains('.') {
        rendered = rendered
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_string();
    }
    Some(format!("ot={rendered}"))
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
) -> ferron_observability::EventTraceContext {
    ferron_observability::EventTraceContext {
        trace_id: trace_context.trace_id.0,
        span_id: trace_context.span_id.0,
        baggage: trace_context.baggage.clone(),
        tracestate: trace_context.tracestate.clone(),
        sampled: Some(trace_context.sampled),
    }
}

pub fn current_event_trace_context(
    ctx: &crate::HttpContext,
) -> Option<ferron_observability::EventTraceContext> {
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
    fn ids_are_lowercase_hex_digits_of_an_exact_count() {
        let id: SpanId = "00F067AA0ba902b7".parse().unwrap();
        assert_eq!(id.to_string(), "00f067aa0ba902b7");
        for text in [
            "",
            "00f067aa0ba902b",
            "00f067aa0ba902b70",
            "00f067aa0ba902bg",
        ] {
            assert_eq!(text.parse::<SpanId>(), Err(InvalidHexId), "{text}");
        }
    }

    #[test]
    fn every_random_nibble_has_its_hex_digit() {
        let digits: Vec<u8> = (0xf0..=0xff).map(low_nibble_digit).collect();
        assert_eq!(digits, b"0123456789abcdef");
    }

    #[test]
    fn events_carry_the_hex_digits_of_the_ids() {
        let tc =
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
        let event = to_event_trace_context(&tc);
        assert_eq!(&event.trace_id, b"4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(&event.span_id, b"00f067aa0ba902b7");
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
        let tc = generate_traceparent(true);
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

    #[test]
    fn test_format_sampling_tracestate() {
        assert_eq!(format_sampling_tracestate(0.1), Some("ot=0.1".to_string()));
        assert_eq!(
            format_sampling_tracestate(0.25),
            Some("ot=0.25".to_string())
        );
        assert_eq!(
            format_sampling_tracestate(0.001),
            Some("ot=0.001".to_string())
        );
    }

    #[test]
    fn test_format_sampling_tracestate_skips_uninformative_values() {
        // 1.0 drops no traces, so there is nothing to extrapolate.
        assert_eq!(format_sampling_tracestate(1.0), None);
        // 0.0 means no trace is sampled at all.
        assert_eq!(format_sampling_tracestate(0.0), None);
        // Out-of-range and non-finite values would be a guess, not a probability.
        assert_eq!(format_sampling_tracestate(1.5), None);
        assert_eq!(format_sampling_tracestate(-0.1), None);
        assert_eq!(format_sampling_tracestate(f64::NAN), None);
        assert_eq!(format_sampling_tracestate(f64::INFINITY), None);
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
