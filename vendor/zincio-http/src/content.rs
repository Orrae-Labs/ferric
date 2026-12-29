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
/// HTTP/3, whose framing does not depend on it.
#[cfg(any(feature = "h2", feature = "h3"))]
pub(crate) fn complete_content_length(response: &mut http::Response<impl http_body::Body>) {
    let status = response.status();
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
