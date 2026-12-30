use ferric_core::config::ServerConfigurationBlock;

use super::types::{CircuitBreakerConfig, RetryBudgetConfig};
use super::{last_duration, last_flag, last_float, last_number, last_positive_u64, last_str};
use crate::types::health::{
    ExpectedStatusCodes, HealthCheckMethod, StatusRange, UpstreamHealthCheckConfig,
};

/// Parses a list of classes such as `2xx`, codes and ranges of codes, with commas between them.
///
/// # Errors
///
/// Names the first item that is none of these, or has a code outside 100 to 599.
fn parse_expected_status(expected: &str) -> Result<ExpectedStatusCodes, String> {
    let code = |code: &str| code.trim().parse::<u16>().ok();
    expected
        .split(',')
        .map(|item| {
            let item = item.trim();
            let range = item.strip_suffix("xx").map_or_else(
                || {
                    let (first, last) = item.split_once('-').unwrap_or((item, item));
                    code(first)
                        .zip(code(last))
                        .and_then(|(first, last)| StatusRange::new(first, last))
                },
                |class| code(class).and_then(StatusRange::class),
            );
            range.ok_or_else(|| {
                format!(
                    "Invalid `expect_status`: `{item}` is not a status code from 100 to 599, a range such as `200-299` or a class such as `2xx`"
                )
            })
        })
        .collect()
}

/// The method of an `active_check` block and the text that the body has to contain. What the
/// block does not have comes from `outer`.
///
/// # Errors
///
/// Returns an error for an unknown method, or if there would be no body to check.
fn parse_method(
    block: &ServerConfigurationBlock,
    outer: &HealthCheckMethod,
) -> Result<HealthCheckMethod, String> {
    let last = |name| {
        block
            .directives
            .get(name)
            .and_then(|entries| last_str(entries))
    };
    let body_match = last("body_match").map(str::to_owned);
    let is_head = match last("method") {
        Some(method) if method.eq_ignore_ascii_case("GET") => false,
        Some(method) if method.eq_ignore_ascii_case("HEAD") => true,
        Some(method) => {
            return Err(format!(
                "Invalid `active_check.method`: `{method}` is neither `GET` nor `HEAD`"
            ));
        }
        None => matches!(outer, HealthCheckMethod::Head),
    };
    match (is_head, body_match) {
        (false, None) => Ok(match outer {
            HealthCheckMethod::Get { .. } => outer.clone(),
            HealthCheckMethod::Head => HealthCheckMethod::Get { body_match: None },
        }),
        (false, body_match) => Ok(HealthCheckMethod::Get { body_match }),
        (true, None) => Ok(HealthCheckMethod::Head),
        (true, Some(_)) => Err(
            "Invalid `active_check.body_match`: a response to `HEAD` has no body. Use `method GET`"
                .to_string(),
        ),
    }
}

/// Parses an `active_check` sub-block. Unknown directives are ignored.
///
/// # Errors
///
/// Returns an error for an unknown `method`, a `body_match` with `HEAD`, or an invalid
/// `expect_status`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_active_health_check(
    block: &ServerConfigurationBlock,
    health_check_config: &mut UpstreamHealthCheckConfig,
) -> Result<(), String> {
    health_check_config.method = parse_method(block, &health_check_config.method)?;
    for (name, entries) in block.directives.iter() {
        match name.as_str() {
            "uri" => {
                if let Some(uri) = last_str(entries) {
                    health_check_config.uri = uri.to_string();
                }
            }
            "interval" => {
                if let Some(interval) = last_duration(entries) {
                    health_check_config.interval = interval;
                }
            }
            "timeout" => {
                if let Some(timeout) = last_duration(entries) {
                    health_check_config.timeout = timeout;
                }
            }
            "expect_status" => {
                if let Some(expected) = last_str(entries) {
                    health_check_config.expect_status = parse_expected_status(expected)?;
                }
            }
            "response_time_threshold" => {
                if let Some(threshold) = last_duration(entries) {
                    health_check_config.response_time_threshold = Some(threshold);
                }
            }
            "consecutive_fails" => {
                if let Some(count) = last_positive_u64(entries) {
                    health_check_config.consecutive_fails = count;
                }
            }
            "consecutive_passes" => {
                if let Some(count) = last_positive_u64(entries) {
                    health_check_config.consecutive_passes = count;
                }
            }
            "no_verification" => {
                if let Some(flag) = last_flag(entries) {
                    health_check_config.no_verification = flag;
                }
            }
            _ => {}
        }
    }

    Ok(())
}

/// Parses a `retry_budget` sub-block. Out-of-range values are ignored.
#[inline]
pub(super) fn parse_retry_budget(
    block: &ServerConfigurationBlock,
    retry_budget_config: &mut RetryBudgetConfig,
) {
    for (name, entries) in block.directives.iter() {
        match name.as_str() {
            "max_retry_rate" => {
                // An integer is a percentage; a float is a fraction.
                let rate = last_number(entries)
                    .map(|percent| ferric_core::cast::i64_to_f64(percent) / 100.0)
                    .or_else(|| last_float(entries));
                if let Some(rate) = rate
                    && (0.0..=1.0).contains(&rate)
                {
                    retry_budget_config.max_retry_rate = rate;
                }
            }
            "max_tokens" => {
                if let Some(tokens) = last_positive_u64(entries) {
                    retry_budget_config.max_tokens = tokens;
                }
            }
            "refill_rate" => {
                let rate = last_number(entries)
                    .map(ferric_core::cast::i64_to_f64)
                    .or_else(|| last_float(entries));
                if let Some(rate) = rate
                    && rate >= 0.0
                {
                    retry_budget_config.refill_rate = rate;
                }
            }
            _ => {}
        }
    }
}

/// Parses a `circuit_breaker` sub-block. Out-of-range values are ignored.
pub(super) fn parse_circuit_breaker(
    block: &ServerConfigurationBlock,
    circuit_breaker_config: &mut CircuitBreakerConfig,
) {
    for (name, entries) in block.directives.iter() {
        match name.as_str() {
            "max_fails" => {
                if let Some(count) = last_positive_u64(entries) {
                    circuit_breaker_config.max_fails = count;
                }
            }
            "window" => {
                if let Some(window) = last_duration(entries) {
                    circuit_breaker_config.window = window;
                }
            }
            "open_duration" => {
                if let Some(duration) = last_duration(entries) {
                    circuit_breaker_config.open_duration = duration;
                }
            }
            "consecutive_passes" => {
                if let Some(count) = last_positive_u64(entries) {
                    circuit_breaker_config.consecutive_passes = count;
                }
            }
            "record_5xx" => {
                if let Some(flag) = last_flag(entries) {
                    circuit_breaker_config.record_5xx = flag;
                }
            }
            "latency_threshold" => {
                if let Some(threshold) = last_duration(entries) {
                    circuit_breaker_config.latency_threshold = Some(threshold);
                }
            }
            "flapping_transitions" => {
                // Zero turns flapping detection off.
                if let Some(count) = last_number(entries).and_then(|count| count.try_into().ok()) {
                    circuit_breaker_config.flapping_transitions = count;
                }
            }
            "flapping_window" => {
                if let Some(window) = last_duration(entries) {
                    circuit_breaker_config.flapping_window = window;
                }
            }
            "slow_start" => {
                if let Some(duration) = last_duration(entries) {
                    circuit_breaker_config.slow_start_duration = duration;
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_core::config::{ServerConfigurationDirectiveEntry, ServerConfigurationValue};
    use std::sync::Arc;

    // Requirement: `expect_status` is a list of classes, codes and ranges, with or without spaces.
    #[test]
    fn expected_statuses_are_classes_codes_and_ranges() {
        for (expected, matching, other, shown) in [
            ("2xx", &[200, 299][..], &[199, 300][..], "2xx"),
            ("3xx", &[300, 399], &[299, 400], "3xx"),
            ("2xx, 3xx", &[200, 399], &[199, 400], "2xx, 3xx"),
            ("3xx,2xx", &[200, 399], &[199, 400], "3xx, 2xx"),
            ("204", &[204], &[203, 205], "204"),
            (
                " 200 , 401-403 ,5xx",
                &[200, 402, 503],
                &[201, 404],
                "200, 401-403, 5xx",
            ),
        ] {
            let parsed = parse_expected_status(expected).unwrap();
            assert!(
                matching.iter().all(|status| parsed.matches(*status)),
                "{expected}"
            );
            assert!(
                !other.iter().any(|status| parsed.matches(*status)),
                "{expected}"
            );
            assert_eq!(parsed.to_string(), shown);
        }
        for expected in [
            "", "2xx,", "ok", "999", "99", "6xx", "0xx", "xx", "204-200", "200-600",
        ] {
            let error = parse_expected_status(expected).unwrap_err();
            assert!(error.contains("`expect_status`"), "{expected}: {error}");
        }
    }

    // Requirement: a check of a body that no response has is refused (a response to HEAD has no
    // content, RFC 9110 section 9.3.2).
    #[test]
    fn a_body_is_only_checked_with_get() {
        let get = |body_match: Option<&str>| HealthCheckMethod::Get {
            body_match: body_match.map(str::to_owned),
        };
        for (method, body_match, outer, expected) in [
            (None, Some("ok"), get(None), Some(get(Some("ok")))),
            (Some("get"), None, get(Some("ok")), Some(get(Some("ok")))),
            (Some("GET"), None, HealthCheckMethod::Head, Some(get(None))),
            (
                Some("head"),
                None,
                get(Some("ok")),
                Some(HealthCheckMethod::Head),
            ),
            (Some("HEAD"), Some("ok"), get(None), None),
            (None, Some("ok"), HealthCheckMethod::Head, None),
            (Some("POST"), None, get(None), None),
        ] {
            let directives = [("method", method), ("body_match", body_match)];
            let entries = directives.into_iter().filter_map(|(name, value)| {
                let value = ServerConfigurationValue::String(value?.to_owned(), None);
                let entry = ServerConfigurationDirectiveEntry {
                    args: vec![value],
                    ..ServerConfigurationDirectiveEntry::default()
                };
                Some((name.to_owned(), vec![entry]))
            });
            let block = ServerConfigurationBlock {
                directives: Arc::new(entries.collect()),
                ..ServerConfigurationBlock::default()
            };
            let parsed = parse_method(&block, &outer).ok();
            assert_eq!(parsed, expected, "{method:?} {body_match:?}");
        }
    }

    // Requirement: `flapping_transitions 0` turns flapping detection off.
    #[test]
    fn flapping_transitions_can_be_zero() {
        for count in [0, 7] {
            let entry = ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Number(count, None)],
                ..ServerConfigurationDirectiveEntry::default()
            };
            let directives = std::iter::once(("flapping_transitions".to_owned(), vec![entry]));
            let block = ServerConfigurationBlock {
                directives: Arc::new(directives.collect()),
                ..ServerConfigurationBlock::default()
            };
            let mut config = CircuitBreakerConfig::default();
            parse_circuit_breaker(&block, &mut config);
            assert_eq!(i64::try_from(config.flapping_transitions), Ok(count));
        }
    }
}
