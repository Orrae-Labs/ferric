#![no_main]

use ferric_http::trace_context::parse_traceparent;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Ok(s) = core::str::from_utf8(input) else {
        return;
    };

    if let Some(tc) = parse_traceparent(s) {
        let trace_id = tc.trace_id.to_string();
        let span_id = tc.span_id.to_string();
        // Invariant 1: trace_id must be exactly 32 hex chars
        assert_eq!(
            trace_id.len(),
            32,
            "trace_id must be 32 hex chars, got {}",
            trace_id.len()
        );
        // Invariant 2: span_id must be exactly 16 hex chars
        assert_eq!(
            span_id.len(),
            16,
            "span_id must be 16 hex chars, got {}",
            span_id.len()
        );
        // Invariant 3: both must be lowercase hex
        assert!(
            trace_id
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, 'a'..='f')),
            "trace_id must be lowercase hex: {}",
            trace_id
        );
        assert!(
            span_id
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, 'a'..='f')),
            "span_id must be lowercase hex: {}",
            span_id
        );
    }
});
