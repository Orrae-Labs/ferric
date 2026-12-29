//! Rules for field values that hold in more than one HTTP version.

/// Whether SP or HTAB is at an end of a field value. HTTP/2 and HTTP/3 carry a
/// value as it is, so such a message is malformed (RFC 9113 Section 8.2.1, RFC
/// 9114 Section 10.3).
#[inline]
pub(crate) const fn has_outer_whitespace(value: &[u8]) -> bool {
    matches!(value, [b' ' | b'\t', ..] | [.., b' ' | b'\t'])
}
