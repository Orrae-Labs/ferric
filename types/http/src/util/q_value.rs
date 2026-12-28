//! The elements of `Accept`-style headers with their quality weights.

use std::cmp::Ordering;

pub(super) struct WeightedValue<'a> {
    pub(super) value: &'a str,
    pub(super) weight: f32,
}

/// The elements of `header`, the highest weight first. Elements of the same
/// weight stay in order.
///
/// An element without a parameter has the weight of the next element that has
/// one, or 1.0 if there is none. A first parameter that is not `q=<number>`
/// gives 0.0.
// FIXME: RFC 9110 section 12.4.2 gives an element without a weight the weight
// 1, whatever follows it. For `Accept`, section 12.5.1 also allows the
// parameters of the media range before `q`.
pub(super) fn sorted_by_weight(header: &str) -> Vec<WeightedValue<'_>> {
    let mut next_weight = 1.0;
    let mut values: Vec<_> = header
        .split(',')
        .rev()
        .map(|element| {
            let (value, parameters) = element
                .split_once(';')
                .map_or((element, None), |(value, rest)| (value, Some(rest)));
            if let Some(parameters) = parameters {
                let first = parameters
                    .split_once(';')
                    .map_or(parameters, |(first, _)| first);
                next_weight = first
                    .trim()
                    .strip_prefix("q=")
                    .and_then(|weight| weight.parse::<f32>().ok())
                    // `parse` accepts "nan", which has no order. `sort_by` may
                    // panic on it, and a panic stops the server.
                    .filter(|weight| !weight.is_nan())
                    .unwrap_or(0.0);
            }
            WeightedValue {
                value: value.trim(),
                weight: next_weight,
            }
        })
        .collect();
    values.reverse();
    values.sort_by(|a, b| b.weight.partial_cmp(&a.weight).unwrap_or(Ordering::Equal));
    values
}
