//! The fields that belong to one connection only (RFC 9110 section 7.6.1).

use http::StatusCode;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};

use crate::client_ip::CLIENT_ADDRESS_HEADERS;
use crate::field_list::token_list_of_lines;

/// Removes the header fields that the `Connection` header names, and their
/// names from `Connection`.
///
/// Call this on a received message before Ferric adds fields of its own, so
/// that the sender cannot name those. These stay in both places:
///
/// - options and fields that whoever handles the connection reads itself, such
///   as `close`, `Upgrade` and `Proxy-Authorization`;
/// - fields that are never meant for one connection, because removing them
///   changes where the message ends, which host it is for, or which client it
///   came from. A proxy in front of Ferric could pass on a `Connection` header
///   that its client made up. `Early-Data` must stay as well, because only the
///   backend can know whether a replayed request does harm (RFC 8470 section
///   5.1).
pub fn remove_connection_fields(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = token_list_of_lines(headers.get_all(header::CONNECTION).iter())
        .into_iter()
        .filter(|option| !is_kept(option))
        .filter_map(|option| HeaderName::from_bytes(option).ok())
        .collect();
    if named.is_empty() {
        return;
    }

    let kept = token_list_of_lines(headers.get_all(header::CONNECTION).iter())
        .into_iter()
        .filter(|option| is_kept(option))
        .collect::<Vec<_>>()
        .join(&b", "[..]);
    match HeaderValue::from_bytes(&kept) {
        Ok(kept) if !kept.is_empty() => {
            headers.insert(header::CONNECTION, kept);
        }
        Ok(_) | Err(_) => {
            headers.remove(header::CONNECTION);
        }
    }
    for name in named {
        headers.remove(name);
    }
}

/// Removes the header fields that are only for the connection a message came on.
///
/// Call this for a message that goes on to another program or connection, before Ferric adds
/// fields of its own. [`remove_connection_fields`] has to come first, because this removes
/// `Connection`, which names further fields.
pub fn remove_connection_headers(headers: &mut HeaderMap) {
    for name in [
        header::CONNECTION,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        headers.remove(name);
    }
}

/// Removes the header fields of a received response that are only for the
/// connection that it came on. Call it before the response is passed on.
///
/// `Upgrade` stays where it says what became of the request: in a 101, and in a
/// 426, which has to have it (RFC 9110 section 15.5.22). In any other response,
/// it offers what the sender can do on its own connection. The HTTP server adds
/// the `Connection` for it.
///
/// `Transfer-Encoding` stays, because its removal depends on who reads the body.
pub fn remove_response_connection_fields(status: StatusCode, headers: &mut HeaderMap) {
    remove_connection_fields(headers);
    headers.remove(header::CONNECTION);
    headers.remove("keep-alive");
    headers.remove("proxy-connection");
    headers.remove(header::TE);
    if !matches!(
        status,
        StatusCode::SWITCHING_PROTOCOLS | StatusCode::UPGRADE_REQUIRED
    ) {
        headers.remove(header::UPGRADE);
    }
}

/// Removes the fields that told where a received body ends, once that is known:
/// the transfer coding, and a `Content-Length` beside one, which does not count
/// (RFC 9112 section 6.3).
pub fn remove_transfer_coding(headers: &mut HeaderMap) {
    if headers.remove(header::TRANSFER_ENCODING).is_some() {
        headers.remove(header::CONTENT_LENGTH);
    }
}

/// Removes the header fields that say how the body is sent.
///
/// Call this for a request that is sent on without its body. Otherwise the
/// recipient waits for a body, and can take the next request on the connection
/// for it.
pub fn remove_body_framing(headers: &mut HeaderMap) {
    for name in [
        header::CONTENT_LENGTH,
        header::TRANSFER_ENCODING,
        header::TRAILER,
        header::EXPECT,
    ] {
        headers.remove(name);
    }
}

/// Whether the `Connection` header has `option`, on any of its lines.
#[must_use]
pub fn has_connection_option(headers: &HeaderMap, option: &str) -> bool {
    token_list_of_lines(headers.get_all(header::CONNECTION).iter())
        .into_iter()
        .any(|token| token.eq_ignore_ascii_case(option.as_bytes()))
}

/// Whether [`remove_connection_fields`] leaves an option and its field alone.
fn is_kept(option: &[u8]) -> bool {
    const HANDLED_BY_THE_RECIPIENT: [&str; 10] = [
        "close",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    const NOT_FOR_ONE_CONNECTION: [&str; 3] = ["content-length", "early-data", "host"];
    const FORWARDED_PREFIX: &[u8] = b"x-forwarded-";

    HANDLED_BY_THE_RECIPIENT
        .iter()
        .chain(&NOT_FOR_ONE_CONNECTION)
        .chain(&CLIENT_ADDRESS_HEADERS)
        .any(|name| option.eq_ignore_ascii_case(name.as_bytes()))
        || option
            .get(..FORWARDED_PREFIX.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(FORWARDED_PREFIX))
}

/// `TypeMap` key of a module that answers a CONNECT and takes over the connection.
///
/// It belongs in [`HttpContext::extensions`](crate::HttpContext::extensions). The
/// HTTP server refuses any other success, as the client would take it for an open
/// tunnel.
pub struct OpensTunnel;

impl typemap_rev::TypeMapKey for OpensTunnel {
    type Value = ();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(lines: &[(&str, &[u8])]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in lines {
            headers.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_bytes(value).unwrap(),
            );
        }
        headers
    }

    #[test]
    fn named_fields_are_removed_whatever_the_case_line_or_neighbours() {
        let mut headers = headers(&[
            ("connection", b"X-One , keep-alive"),
            ("connection", b"caf\xe9, not a token,, x-TWO, Upgrade"),
            ("x-one", b"1"),
            ("x-one", b"again"),
            ("x-two", b"2"),
            ("x-three", b"3"),
            ("upgrade", b"websocket"),
        ]);
        remove_connection_fields(&mut headers);
        assert_eq!(headers.len(), 3, "{headers:?}");
        assert_eq!(headers["connection"], "keep-alive, Upgrade");
        assert_eq!(headers["upgrade"], "websocket");
        assert_eq!(headers["x-three"], "3");
    }

    #[test]
    fn a_connection_header_without_other_options_is_dropped() {
        let mut headers = headers(&[("connection", b"x-one"), ("x-one", b"1")]);
        remove_connection_fields(&mut headers);
        assert!(headers.is_empty(), "{headers:?}");
    }

    #[test]
    fn fields_for_every_recipient_are_kept() {
        let mut protected = headers(&[
            ("host", b"app.example"),
            ("content-length", b"5"),
            ("transfer-encoding", b"chunked"),
            ("forwarded", b"for=192.0.2.1"),
            ("x-forwarded-for", b"192.0.2.1"),
            ("x-forwarded-proto", b"https"),
            ("x-forwarded-client-cert", b"Hash=1"),
            ("x-real-ip", b"192.0.2.1"),
            ("x-client-ip", b"192.0.2.1"),
            ("x-cluster-client-ip", b"192.0.2.1"),
            ("true-client-ip", b"192.0.2.1"),
            ("cf-connecting-ip", b"192.0.2.1"),
            ("fastly-client-ip", b"192.0.2.1"),
            ("proxy-authorization", b"Basic eA=="),
            ("early-data", b"1"),
        ]);
        let names: Vec<HeaderName> = protected.keys().cloned().collect();
        for name in &names {
            let option = HeaderValue::from_str(&name.as_str().to_uppercase()).unwrap();
            protected.append(header::CONNECTION, option);
        }
        remove_connection_fields(&mut protected);
        for name in names {
            assert!(protected.contains_key(&name), "{name}");
        }
    }

    // Requirement: a proxy removes the fields that are only for the connection to the backend (RFC
    // 9110 section 7.6.1), whether or not `Connection` names them.
    #[test]
    fn a_response_keeps_nothing_of_its_connection() {
        for (status, has_upgrade) in [(200, false), (503, false), (101, true), (426, true)] {
            let mut headers = headers(&[
                ("connection", b"x-one, content-length"),
                ("connection", b"caf\xe9, X-Two, Upgrade"),
                ("keep-alive", b"timeout=5"),
                ("proxy-connection", b"keep-alive"),
                ("te", b"trailers"),
                ("x-one", b"1"),
                ("x-two", b"2"),
                ("upgrade", b"h2c"),
                ("content-length", b"5"),
                ("x-three", b"3"),
            ]);
            let status = StatusCode::from_u16(status).unwrap();
            remove_response_connection_fields(status, &mut headers);
            let mut names: Vec<&str> = headers.keys().map(HeaderName::as_str).collect();
            names.sort_unstable();
            let expected = ["content-length", "upgrade", "x-three"];
            let expected = expected
                .iter()
                .filter(|&&name| has_upgrade || name != "upgrade");
            assert_eq!(names, expected.copied().collect::<Vec<_>>(), "{status}");
        }
    }

    #[test]
    fn an_option_is_a_whole_token() {
        let headers = headers(&[
            ("connection", b"keep-alive, x-upgrade"),
            ("connection", b"UPGRADE"),
        ]);
        assert!(has_connection_option(&headers, "upgrade"));
        assert!(has_connection_option(&headers, "Keep-Alive"));
        assert!(has_connection_option(&headers, "x-upgrade"));
        assert!(!has_connection_option(&headers, "grade"));
    }
}
