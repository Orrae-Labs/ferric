//! The content codings that a client accepts, from `Accept-Encoding`.

use std::cmp::Reverse;

use http::{HeaderMap, header};

use super::q_value::weighted_values;

/// The elements of `supported` that `Accept-Encoding` accepts.
///
/// The highest weight comes first. Elements of the same weight stay in the order of `supported`,
/// which is the server's preference. `token` gives the name of an element.
///
/// All lines of the field count as one list (RFC 9110 section 5.3), names are
/// case-insensitive (section 8.4.1), and `*` stands for every coding that the
/// list does not name (section 12.5.3). `x-gzip` is another name of `gzip`
/// (section 8.4.1.3). A coding that is neither named nor
/// covered by `*` is left out, also `identity`, which the client then still
/// accepts: it is the choice when the result is empty.
#[must_use]
pub fn accepted_codings<T>(
    headers: &HeaderMap,
    supported: impl IntoIterator<Item = T>,
    token: impl Fn(&T) -> &'static str,
) -> Vec<T> {
    let field = headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .map(|line| String::from_utf8_lossy(line.as_bytes()))
        .collect::<Vec<_>>()
        .join(",");
    let listed: Vec<_> = weighted_values(&field).collect();
    let weight_of = |name: &str| {
        listed
            .iter()
            .filter(|element| names_coding(element.value, name))
            .map(|element| element.weight)
            .max()
    };
    let other_weight = weight_of("*").unwrap_or(0);
    let mut accepted: Vec<(u16, T)> = supported
        .into_iter()
        .map(|coding| (weight_of(token(&coding)).unwrap_or(other_weight), coding))
        .filter(|(weight, _)| *weight > 0)
        .collect();
    accepted.sort_by_key(|(weight, _)| Reverse(*weight));
    accepted.into_iter().map(|(_, coding)| coding).collect()
}

fn names_coding(element: &str, coding: &str) -> bool {
    element.eq_ignore_ascii_case(coding)
        || (coding == "gzip" && element.eq_ignore_ascii_case("x-gzip"))
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn accepted(lines: &[&[u8]]) -> Vec<&'static str> {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(
                header::ACCEPT_ENCODING,
                HeaderValue::from_bytes(line).unwrap(),
            );
        }
        accepted_codings(&headers, ["br", "gzip", "identity"], |name| name)
    }

    // Requirement: RFC 9110 section 12.5.3, with the weights of section
    // 12.4.2 and the server's order for equal ones.
    #[test]
    fn codings_are_accepted_by_weight_then_server_order() {
        for (field, expected) in [
            ("gzip, br", &["br", "gzip"][..]),
            ("br;q=0.5, gzip", &["gzip", "br"]),
            (
                "br;q=0.4, gzip;q=0.8, identity;q=0.5",
                &["gzip", "identity", "br"],
            ),
            ("identity;q=0.3, br", &["br", "identity"]),
            ("br;q=nan, gzip;q=0.5", &["gzip"]),
            ("GZIP", &["gzip"]),
            ("*", &["br", "gzip", "identity"]),
            ("gzip, *;q=0.5", &["gzip", "br", "identity"]),
            ("gzip;q=0.5, *", &["br", "identity", "gzip"]),
            ("identity;q=0, *", &["br", "gzip"]),
            ("br;q=0, *", &["gzip", "identity"]),
            ("*;q=0, gzip", &["gzip"]),
            ("*;q=0", &[]),
            ("gzip;q=0", &[]),
            ("identity, gzip;q=0.5", &["identity", "gzip"]),
            ("lzma", &[]),
            ("", &[]),
        ] {
            assert_eq!(accepted(&[field.as_bytes()]), expected, "{field}");
        }
    }

    // Requirement: `x-gzip` is equivalent to `gzip` (RFC 9110 section 8.4.1.3),
    // with its weight and next to `*`. No other coding has such a name.
    #[test]
    fn x_gzip_is_gzip() {
        for (field, expected) in [
            ("x-gzip", &["gzip"][..]),
            ("X-GZip;q=0.5, br;q=0.2", &["gzip", "br"]),
            ("x-gzip;q=0", &[]),
            ("x-gzip;q=0, *", &["br", "identity"]),
            ("x-br", &[]),
        ] {
            assert_eq!(accepted(&[field.as_bytes()]), expected, "{field}");
        }
    }

    // Requirement: several lines are one list (RFC 9110 section 5.3). A
    // line that is not UTF-8 hides neither itself nor the others.
    #[test]
    fn all_lines_are_one_list() {
        assert_eq!(accepted(&[]), [] as [&str; 0]);
        assert_eq!(accepted(&[b"br;q=0.5", b"gzip"]), ["gzip", "br"]);
        assert_eq!(accepted(&[b"identity;q=0", b"*"]), ["br", "gzip"]);
        assert_eq!(accepted(&[b"caf\xe9, gzip", b"br"]), ["br", "gzip"]);
    }
}
