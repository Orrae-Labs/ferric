//! The fields that tell about the path of a request through proxies (RFC 9110
//! section 7.6).

use http::header::{HeaderMap, HeaderValue, MAX_FORWARDS, VIA};
use http::{Method, Version};

use crate::field_list::append_list_element;

/// Adds Ferric to the `Via` of a message that it received with `version` and
/// sends on (RFC 9110 section 7.6.3). A gateway may leave it out of responses.
///
/// Call it before the configured changes to the headers, so that they can remove
/// the field.
pub fn add_via(version: Version, headers: &mut HeaderMap) {
    let element = match version {
        Version::HTTP_09 => "0.9 ferric",
        Version::HTTP_10 => "1.0 ferric",
        Version::HTTP_2 => "2.0 ferric",
        Version::HTTP_3 => "3.0 ferric",
        _ => "1.1 ferric",
    };
    if headers.contains_key(VIA) {
        append_list_element(headers, VIA, element);
    } else {
        headers.insert(VIA, HeaderValue::from_static(element));
    }
}

/// Whether a request can be sent on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NextHop {
    Allowed,
    /// The client wants the answer of this server, which must not send the
    /// request on.
    Refused,
}

/// Counts the `Max-Forwards` of a `TRACE` or `OPTIONS` request down, before it is
/// sent on (RFC 9110 section 7.6.2). It has no meaning for other methods.
///
/// Call it once for each request. A value that is not a number is left alone.
/// If there are several, the lowest one counts.
pub fn count_down_max_forwards(method: &Method, headers: &mut HeaderMap) -> NextHop {
    if *method != Method::TRACE && *method != Method::OPTIONS {
        return NextHop::Allowed;
    }
    let lowest = headers
        .get_all(MAX_FORWARDS)
        .iter()
        .filter_map(max_forwards)
        .min();
    let Some(left) = lowest else {
        return NextHop::Allowed;
    };
    let Some(left) = left.checked_sub(1) else {
        return NextHop::Refused;
    };
    headers.insert(MAX_FORWARDS, HeaderValue::from(left));
    NextHop::Allowed
}

/// Reads `1*DIGIT`. A number that is too large becomes the largest one, which the
/// specification allows.
fn max_forwards(value: &HeaderValue) -> Option<u64> {
    let digits = value.to_str().ok()?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(digits.parse().unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: a gateway adds the version that it received and its name to the end of `Via` (RFC
    // 9110 section 7.6.3).
    #[test]
    fn via_names_the_received_version_last() {
        for (version, lines, via) in [
            (Version::HTTP_10, &[][..], "1.0 ferric"),
            (Version::HTTP_11, &[], "1.1 ferric"),
            (Version::HTTP_2, &["1.1 a"], "1.1 a, 2.0 ferric"),
            (
                Version::HTTP_3,
                &["1.0 a, 1.1 b", "1.1 c"],
                "1.0 a, 1.1 b, 1.1 c, 3.0 ferric",
            ),
        ] {
            let mut headers = HeaderMap::new();
            for line in lines {
                headers.append(VIA, HeaderValue::from_static(line));
            }
            add_via(version, &mut headers);
            assert_eq!(headers.get_all(VIA).iter().collect::<Vec<_>>(), [via]);
        }
    }

    // Requirement: a `TRACE` or `OPTIONS` request with 0 is not sent on, and any other number goes
    // down by one (RFC 9110 section 7.6.2).
    #[test]
    fn max_forwards_goes_down_until_zero() {
        for (method, lines, next_hop, forwarded) in [
            (Method::OPTIONS, &["3"][..], NextHop::Allowed, &["2"][..]),
            (Method::TRACE, &["1"], NextHop::Allowed, &["0"]),
            (Method::TRACE, &["0"], NextHop::Refused, &["0"]),
            (Method::OPTIONS, &["000"], NextHop::Refused, &["000"]),
            (Method::OPTIONS, &["5", "2"], NextHop::Allowed, &["1"]),
            (
                Method::OPTIONS,
                &["99999999999999999999"],
                NextHop::Allowed,
                &["18446744073709551614"],
            ),
            (Method::OPTIONS, &["-1"], NextHop::Allowed, &["-1"]),
            (Method::OPTIONS, &[""], NextHop::Allowed, &[""]),
            (Method::OPTIONS, &[], NextHop::Allowed, &[]),
            (Method::GET, &["0"], NextHop::Allowed, &["0"]),
        ] {
            let mut headers = HeaderMap::new();
            for line in lines {
                headers.append(MAX_FORWARDS, HeaderValue::from_static(line));
            }
            assert_eq!(
                count_down_max_forwards(&method, &mut headers),
                next_hop,
                "{method} {lines:?}"
            );
            let left: Vec<_> = headers.get_all(MAX_FORWARDS).iter().collect();
            assert_eq!(left, forwarded, "{method} {lines:?}");
        }
    }
}
