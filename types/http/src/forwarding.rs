//! The fields that tell about the path of a request through proxies (RFC 9110
//! section 7.6).

use http::Version;
use http::header::{HeaderMap, HeaderValue, VIA};

use crate::field_list::append_list_element;

/// Adds Ferric to the `Via` of a request that it received with `version` and
/// sends on (RFC 9110 section 7.6.3).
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
}
