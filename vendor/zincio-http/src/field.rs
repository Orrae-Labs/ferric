//! Rules for field values that hold in more than one HTTP version.

/// Whether SP or HTAB is at an end of a field value. HTTP/2 and HTTP/3 carry a
/// value as it is, so such a message is malformed (RFC 9113 Section 8.2.1, RFC
/// 9114 Section 10.3).
#[cfg(any(feature = "h2", feature = "h3"))]
#[inline]
pub(crate) const fn has_outer_whitespace(value: &[u8]) -> bool {
    matches!(value, [b' ' | b'\t', ..] | [.., b' ' | b'\t'])
}

/// Whether the list in a field value has `member` (RFC 9110 section 5.6.1). Commas in quoted strings
/// separate too, so this is only for a `member` that is harmless to find in one.
pub(crate) fn has_list_member(value: &[u8], member: &str) -> bool {
    value
        .split(|&byte| byte == b',')
        .any(|value| value.trim_ascii().eq_ignore_ascii_case(member.as_bytes()))
}

/// Whether the client waits for a `100 Continue` response before it sends the
/// body (RFC 9110 Section 10.1.1).
#[cfg(any(feature = "h2", feature = "h3"))]
pub(crate) fn expects_continue(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::EXPECT)
        .iter()
        .any(|value| has_list_member(value.as_bytes(), "100-continue"))
}
