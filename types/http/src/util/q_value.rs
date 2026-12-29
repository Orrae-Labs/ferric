//! The elements of `Accept`-style headers with their quality weights.

pub(super) struct WeightedValue<'a> {
    pub(super) value: &'a str,
    /// In thousandths, the precision that RFC 9110 section 12.4.2 allows.
    pub(super) weight: u16,
}

const DEFAULT_WEIGHT: u16 = 1000;

/// The acceptable elements of `header`, the highest weight first. Elements of
/// the same weight stay in order. The weight 0 means "not acceptable", so such
/// an element is left out.
pub(super) fn sorted_by_weight(header: &str) -> Vec<WeightedValue<'_>> {
    let mut values: Vec<_> = weighted_values(header)
        .filter(|value| value.weight > 0)
        .collect();
    values.sort_by_key(|value| std::cmp::Reverse(value.weight));
    values
}

/// Every element of `header` with its weight, in order.
///
/// An element without a `q` parameter has the weight 1, and one whose weight is
/// not valid has 0 (RFC 9110 section 12.4.2). Other parameters are ignored.
pub(super) fn weighted_values(header: &str) -> impl Iterator<Item = WeightedValue<'_>> {
    header.split(',').map(|element| {
        let mut parts = element.split(';').map(str::trim);
        let value = parts.next().unwrap_or_default();
        let weight = parts
            .map(|parameter| parameter.split_once('=').unwrap_or((parameter, "")))
            .find(|(name, _)| name.eq_ignore_ascii_case("q"))
            .map_or(DEFAULT_WEIGHT, |(_, weight)| {
                parse_weight(weight).unwrap_or(0)
            });
        WeightedValue { value, weight }
    })
}

/// Parses a `qvalue` into thousandths: `0` or `1`, with up to three decimals
/// that keep it at most 1.
fn parse_weight(text: &str) -> Option<u16> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let thousandths = fraction
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(3)
        .fold(0_u16, |total, digit| total * 10 + u16::from(digit - b'0'));
    match whole {
        "0" => Some(thousandths),
        "1" if thousandths == 0 => Some(1000),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: the weight is the `q` parameter, wherever it is among the
    // parameters and in any case (RFC 9110 sections 5.6.6 and 12.5.1). One that
    // section 12.4.2 does not allow counts as 0.
    #[test]
    fn weights_follow_the_grammar() {
        for (element, expected) in [
            ("br", 1000),
            ("text/html;level=1", 1000),
            ("text/html;level=1;q=0.9", 900),
            ("text/html ; level=1 ; q=0.9 ; ext=1", 900),
            ("gzip;Q=0.5", 500),
            ("gzip;q=0", 0),
            ("gzip;q=0.", 0),
            ("gzip;q=0.001", 1),
            ("gzip;q=0.25", 250),
            ("gzip;q=1", 1000),
            ("gzip;q=1.000", 1000),
            ("gzip;q=1.001", 0),
            ("gzip;q=2", 0),
            ("gzip;q=-1", 0),
            ("gzip;q=0.1234", 0),
            ("gzip;q=.5", 0),
            ("gzip;q=1e0", 0),
            ("gzip;q=inf", 0),
            ("gzip;q=nan", 0),
            ("gzip;q=", 0),
            ("gzip;q", 0),
            ("gzip;q=0.5;q=1", 500),
        ] {
            let weights: Vec<_> = sorted_by_weight(element)
                .iter()
                .map(|value| value.weight)
                .collect();
            // A weight of 0 leaves the element out.
            let expected: Vec<_> = (expected > 0).then_some(expected).into_iter().collect();
            assert_eq!(weights, expected, "{element}");
        }
    }
}
