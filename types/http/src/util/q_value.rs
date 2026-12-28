//! The elements of `Accept`-style headers with their quality weights.

use std::cmp::Ordering;

pub(super) struct WeightedValue<'a> {
    pub(super) value: &'a str,
    pub(super) weight: f32,
}

/// The elements of `header`, the highest weight first. Elements of the same
/// weight stay in order.
///
/// An element without a parameter has the weight 1.0 (RFC 9110 section
/// 12.4.2). A first parameter that is not `q=<number>` gives 0.0.
// FIXME: for `Accept`, RFC 9110 section 12.5.1 also allows the parameters of
// the media range before `q`.
pub(super) fn sorted_by_weight(header: &str) -> Vec<WeightedValue<'_>> {
    let mut values: Vec<_> = header
        .split(',')
        .map(|element| {
            let mut parts = element.split(';');
            let value = parts.next().unwrap_or_default().trim();
            let weight = parts.next().map_or(1.0, |parameter| {
                parameter
                    .trim()
                    .strip_prefix("q=")
                    .and_then(|weight| weight.parse::<f32>().ok())
                    // `parse` accepts "nan", which has no order. `sort_by` may
                    // panic on it, and a panic stops the server.
                    .filter(|weight| !weight.is_nan())
                    .unwrap_or(0.0)
            });
            WeightedValue { value, weight }
        })
        .collect();
    values.sort_by(|a, b| b.weight.partial_cmp(&a.weight).unwrap_or(Ordering::Equal));
    values
}
