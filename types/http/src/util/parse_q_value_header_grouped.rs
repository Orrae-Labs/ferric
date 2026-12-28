//! HTTP quality-value header parsing with q-value grouping.
//!
//! Like [`parse_q_value_header`](crate::util::parse_q_value_header::parse_q_value_header),
//! but groups values that share the same quality weight into sets. This is
//! useful for content negotiation where multiple values at the same quality
//! are equivalent and can be tried in any order.

use std::collections::BTreeSet;

use super::q_value::sorted_by_weight;

/// Parse an HTTP quality-value header into groups of values sorted by quality.
///
/// Values with the same quality weight are grouped into a single [`BTreeSet`].
/// Groups are returned in descending quality order. Values with the quality `0`
/// are not acceptable and are left out.
///
/// # Example
///
/// ```ignore
/// let groups = parse_q_value_header_grouped(
///     "text/html; q=0.8, text/plain; q=0.8, text/xml; q=0.5"
/// );
/// // groups[0] = {"text/html", "text/plain"} (q=0.8)
/// // groups[1] = {"text/xml"} (q=0.5)
/// ```
#[must_use]
pub fn parse_q_value_header_grouped(header: &str) -> Vec<BTreeSet<String>> {
    sorted_by_weight(header)
        .chunk_by(|a, b| a.weight == b.weight)
        .map(|group| group.iter().map(|value| value.value.to_string()).collect())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_q_value_header() {
        let header = "text/html; q=0.8, text/plain; q=0.5, text/xml; q=0.3";
        let expected = vec![
            BTreeSet::from(["text/html".to_string()]),
            BTreeSet::from(["text/plain".to_string()]),
            BTreeSet::from(["text/xml".to_string()]),
        ];
        assert_eq!(parse_q_value_header_grouped(header), expected);
    }

    #[test]
    fn test_parse_q_value_header_with_out_of_order_and_sparse_q_values() {
        let header = "text/html; q=0.8, application/javascript, text/javascript; q=0.4, text/plain; q=0.5, text/xml; q=0.3";
        let expected = vec![
            BTreeSet::from(["application/javascript".to_string()]),
            BTreeSet::from(["text/html".to_string()]),
            BTreeSet::from(["text/plain".to_string()]),
            BTreeSet::from(["text/javascript".to_string()]),
            BTreeSet::from(["text/xml".to_string()]),
        ];
        assert_eq!(parse_q_value_header_grouped(header), expected);
    }

    #[test]
    fn test_parse_q_value_header_single() {
        let header = "text/html";
        let expected = vec![BTreeSet::from(["text/html".to_string()])];
        assert_eq!(parse_q_value_header_grouped(header), expected);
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
                let groups = parse_q_value_header_grouped(&header);
                assert_eq!(
                    groups.iter().map(BTreeSet::len).sum::<usize>(),
                    acceptable.count()
                );
            }
        }
        assert_eq!(
            parse_q_value_header_grouped("br;q=nan, gzip;q=0.5"),
            vec![BTreeSet::from(["gzip".to_string()])]
        );
    }
}
