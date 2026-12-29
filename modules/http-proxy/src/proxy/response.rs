//! Response processing logic.

/// Removes the header fields that are only for the connection to the backend
/// (RFC 9110 section 7.6.1), except `Upgrade`.
pub(super) fn remove_hop_by_hop_headers(headers: &mut http::HeaderMap) {
    ferric_http::connection::remove_connection_fields(headers);
    headers.remove(http::header::CONNECTION);
    headers.remove("keep-alive");
    headers.remove("proxy-connection");
}

/// Removes the fields that told where the body from the backend ends, once that
/// is known: the transfer coding, and a `Content-Length` beside one, which does
/// not count (RFC 9112 section 6.3).
pub(super) fn remove_transfer_coding(headers: &mut http::HeaderMap) {
    if headers.remove(http::header::TRANSFER_ENCODING).is_some() {
        headers.remove(http::header::CONTENT_LENGTH);
    }
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue};

    // Requirement: every field that any `Connection` line names stays on the
    // connection to the backend, and the length of the body is kept.
    #[test]
    fn every_line_of_connection_is_applied() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("connection", &b"x-one, content-length"[..]),
            ("connection", b"caf\xe9, X-Two, Upgrade"),
            ("keep-alive", b"timeout=5"),
            ("x-one", b"1"),
            ("x-two", b"2"),
            ("upgrade", b"websocket"),
            ("content-length", b"5"),
        ] {
            headers.append(name, HeaderValue::from_bytes(value).unwrap());
        }
        super::remove_hop_by_hop_headers(&mut headers);
        let mut names: Vec<&str> = headers.keys().map(http::HeaderName::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["content-length", "upgrade"]);
    }
}
