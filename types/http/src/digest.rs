//! Digest fields (RFC 9530).

use http::HeaderMap;
use http::header::HeaderName;

/// Over the content of one message (RFC 9530 section 2).
pub const CONTENT_DIGEST: HeaderName = HeaderName::from_static("content-digest");
/// Over the whole selected representation (RFC 9530 section 3).
pub const REPR_DIGEST: HeaderName = HeaderName::from_static("repr-digest");

/// Removes the digests from the header or trailer section of a message whose
/// content or content coding is changed after they were computed.
pub fn remove_digests(headers: &mut HeaderMap) {
    headers.remove(CONTENT_DIGEST);
    headers.remove(REPR_DIGEST);
}
