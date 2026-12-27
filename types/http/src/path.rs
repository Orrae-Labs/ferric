//! The spelling of request paths that rules are compared with.

use std::borrow::Cow;

/// Whether the byte may stand unescaped in a path segment: `pchar` without the
/// escapes, per RFC 3986.
#[inline]
#[must_use]
pub const fn is_path_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        )
}

/// Escapes the characters of a path that must not stand in it as they are, such
/// as `ż`, `{` or a space, with uppercase hex digits.
///
/// [`HttpContext::routing_uri`](crate::HttpContext::routing_uri) is written
/// this way, so a configured path that is compared with it has to be as well.
/// `/` and `%` stay, as they separate segments and start escapes.
#[must_use]
pub fn escape_path(path: &str) -> Cow<'_, str> {
    let stays = |byte: u8| is_path_char(byte) || matches!(byte, b'/' | b'%');
    if path.bytes().all(stays) {
        return Cow::Borrowed(path);
    }
    let mut escaped = String::with_capacity(path.len() + 16);
    for byte in path.bytes() {
        if stays(byte) {
            escaped.push(char::from(byte));
        } else {
            escaped.push('%');
            escaped.push_str(&hex::encode_upper([byte]));
        }
    }
    Cow::Owned(escaped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_only_what_a_path_cannot_hold() {
        for (path, escaped) in [
            ("/a+b@c/%C5%BC", "/a+b@c/%C5%BC"),
            ("/ż", "/%C5%BC"),
            (
                "/{x} |\"<>^`[]?#\\",
                "/%7Bx%7D%20%7C%22%3C%3E%5E%60%5B%5D%3F%23%5C",
            ),
            ("*", "*"),
            ("", ""),
        ] {
            assert_eq!(escape_path(path), escaped);
        }
    }
}
