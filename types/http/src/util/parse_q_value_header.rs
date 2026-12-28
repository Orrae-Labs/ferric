//! HTTP quality-value header parsing.
//!
//! Parses headers like `Accept`, `Accept-Encoding`, and `Accept-Language`
//! that use the `value; q=weight` format.

use super::q_value::sorted_by_weight;

/// Parse an HTTP quality-value header into a sorted list of values.
///
/// Values are returned in descending quality order. Values without an
/// explicit `q` parameter have the quality `1`. Values with the same quality
/// retain their original order. Values with the quality `0` are not acceptable
/// and are left out.
///
/// # Example
///
/// ```ignore
/// let values = parse_q_value_header("text/html; q=0.8, text/plain; q=0.5");
/// assert_eq!(values, vec!["text/html", "text/plain"]);
/// ```
#[must_use]
pub fn parse_q_value_header(header: &str) -> Vec<String> {
    sorted_by_weight(header)
        .into_iter()
        .map(|value| value.value.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_q_value_header() {
        let header = "text/html; q=0.8, text/plain; q=0.5, text/xml; q=0.3";
        let expected = vec!["text/html", "text/plain", "text/xml"];
        assert_eq!(parse_q_value_header(header), expected);
    }

    #[test]
    fn test_parse_q_value_header_with_out_of_order_and_sparse_q_values() {
        let header = "text/html; q=0.8, application/javascript, text/javascript; q=0.4, text/plain; q=0.5, text/xml; q=0.3";
        let expected = vec![
            "application/javascript",
            "text/html",
            "text/plain",
            "text/javascript",
            "text/xml",
        ];
        assert_eq!(parse_q_value_header(header), expected);
    }

    #[test]
    fn test_nan_weights_do_not_panic_and_are_left_out() {
        // `sort_by` notices an inconsistent order only for some inputs.
        for count in 21..=64_usize {
            for step in 1..=16_usize {
                let acceptable = (0..count).filter(|i| !matches!((i * step) % 7, 0 | 3));
                let header = (0..count)
                    .map(|i| match (i * step) % 7 {
                        0 | 3 => format!("a{i};q=nan"),
                        digit => format!("a{i};q=0.{digit}"),
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                assert_eq!(parse_q_value_header(&header).len(), acceptable.count());
            }
        }
        assert_eq!(parse_q_value_header("br;q=nan, gzip;q=0.5"), vec!["gzip"]);
    }
}
