//! Response processing logic.

/// Removes the fields that told where the body from the backend ends, once that
/// is known: the transfer coding, and a `Content-Length` beside one, which does
/// not count (RFC 9112 section 6.3).
pub(super) fn remove_transfer_coding(headers: &mut http::HeaderMap) {
    if headers.remove(http::header::TRANSFER_ENCODING).is_some() {
        headers.remove(http::header::CONTENT_LENGTH);
    }
}
