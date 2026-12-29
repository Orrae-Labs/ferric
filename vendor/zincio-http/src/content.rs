//! Which responses have content, and the length that they declare.

use http::StatusCode;

/// Whether a response always ends with its header section, because of its status
/// (RFC 9110 Section 6.4.1).
#[inline]
pub(crate) fn is_without_content(status: StatusCode) -> bool {
    status.is_informational() || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
}

/// Sets `Content-Length` where a response with a body of known length has none,
/// and removes it where it may not be (RFC 9110 Section 8.6). For HTTP/2 and
/// HTTP/3, whose framing does not depend on it. `is_connect` tells whether it
/// answers a CONNECT request.
#[cfg(any(feature = "h2", feature = "h3"))]
pub(crate) fn complete_content_length(
    response: &mut http::Response<impl http_body::Body>,
    is_connect: bool,
) {
    let status = response.status();
    if is_connect && status.is_success() {
        // The tunnel takes the place of the content (RFC 9110 Section 9.3.6).
        response.headers_mut().remove(http::header::CONTENT_LENGTH);
        return;
    }
    if status == StatusCode::NOT_MODIFIED {
        // It tells the length of the body that the client already has, which
        // only the handler can know.
        return;
    }
    if is_without_content(status) {
        response.headers_mut().remove(http::header::CONTENT_LENGTH);
        return;
    }
    if !response.body().is_end_stream()
        && let Some(length) = response.body().size_hint().exact()
    {
        response
            .headers_mut()
            .entry(http::header::CONTENT_LENGTH)
            .or_insert_with(|| length.into());
    }
}

#[cfg(all(test, any(feature = "h2", feature = "h3")))]
mod tests {
    use http::header::CONTENT_LENGTH;
    use http_body_util::Full;

    use super::*;

    // Requirement: a server sends no Content-Length in a 2xx response to CONNECT
    // (RFC 9110 Section 9.3.6). A refusal has content, and other methods too.
    #[test]
    fn a_tunnel_has_no_length() {
        for (is_connect, status, body, length) in [
            (true, StatusCode::OK, "", None),
            (true, StatusCode::NO_CONTENT, "", None),
            (true, StatusCode::ACCEPTED, "page", None),
            (true, StatusCode::FORBIDDEN, "page", Some("4")),
            (false, StatusCode::OK, "page", Some("4")),
        ] {
            for is_declared in [false, true] {
                let mut response = http::Response::new(Full::new(bytes::Bytes::from(body)));
                *response.status_mut() = status;
                if is_declared {
                    let length = body.len().into();
                    response.headers_mut().insert(CONTENT_LENGTH, length);
                }
                complete_content_length(&mut response, is_connect);
                let sent = response.headers().get(CONTENT_LENGTH);
                let sent = sent.map(|sent| sent.to_str().unwrap());
                assert_eq!(sent, length, "{is_connect} {status} {is_declared}");
            }
        }
    }
}
