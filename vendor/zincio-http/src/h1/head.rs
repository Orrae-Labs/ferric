//! Checks of a request head.

use std::net::Ipv6Addr;

use http::{
    HeaderMap, HeaderName, HeaderValue, Version,
    header::{self, CONTENT_LENGTH, HOST, TRANSFER_ENCODING},
};

use crate::{FramingError, HostError, RequestRejection};

/// Why there is no next request.
pub(super) enum HeadError {
    Io(std::io::Error),
    Rejected(RequestRejection),
}

impl From<std::io::Error> for HeadError {
    #[inline]
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Where the body of a request ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BodyLength {
    Fixed(u64),
    Chunked,
}

/// Finds the length of the body, which everyone who reads these fields must agree on
/// (RFC 9112 section 6.3).
pub(super) fn body_length(
    version: Version,
    headers: &HeaderMap,
) -> Result<BodyLength, FramingError> {
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    let length = lengths.next().map(content_length).transpose()?;
    if lengths.next().is_some() {
        return Err(FramingError::SeveralContentLengths);
    }

    let mut codings = headers.get_all(TRANSFER_ENCODING).iter();
    let Some(coding) = codings.next() else {
        return Ok(BodyLength::Fixed(length.unwrap_or(0)));
    };
    if version == Version::HTTP_10 {
        return Err(FramingError::CodingInHttp10);
    }
    if length.is_some() {
        return Err(FramingError::CodingWithContentLength);
    }
    if codings.next().is_some() || !coding.as_bytes().eq_ignore_ascii_case(b"chunked") {
        return Err(FramingError::UnsupportedCoding);
    }
    Ok(BodyLength::Chunked)
}

fn content_length(value: &HeaderValue) -> Result<u64, FramingError> {
    value
        .to_str()
        .ok()
        // `parse` alone would accept a sign.
        .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse().ok())
        .ok_or(FramingError::InvalidContentLength)
}

/// Checks that there is one `Host` that everyone reads the same (RFC 9112 section 3.2).
pub(super) fn check_host(version: Version, headers: &HeaderMap) -> Result<(), HostError> {
    let mut hosts = headers.get_all(HOST).iter();
    let Some(host) = hosts.next() else {
        return if version == Version::HTTP_10 {
            Ok(())
        } else {
            Err(HostError::Missing)
        };
    };
    if hosts.next().is_some() {
        return Err(HostError::Several);
    }
    if host.to_str().is_ok_and(is_host) {
        Ok(())
    } else {
        Err(HostError::Invalid)
    }
}

/// Whether `value` is `uri-host [ ":" port ]`. It may be empty (RFC 9110 section 7.2).
fn is_host(value: &str) -> bool {
    let port = if let Some(literal) = value.strip_prefix('[') {
        let Some((address, port)) = literal.split_once(']') else {
            return false;
        };
        if address.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        port
    } else {
        let (name, port) = value.split_at(value.find(':').unwrap_or(value.len()));
        if !is_registered_name(name) {
            return false;
        }
        port
    };
    port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|port| port.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Whether `name` is a `reg-name` of RFC 3986 section 3.2.2.
fn is_registered_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    while let Some(byte) = bytes.next() {
        let is_valid = match byte {
            b'%' => (0..2).all(|_| bytes.next().is_some_and(|digit| digit.is_ascii_hexdigit())),
            b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+'
            | b',' | b';' | b'=' => true,
            _ => byte.is_ascii_alphanumeric(),
        };
        if !is_valid {
            return false;
        }
    }
    true
}

/// Whether a field may come after the body. A field that decides how the message is framed,
/// routed, authenticated or read must come before it (RFC 9110 section 6.5.1).
pub(super) fn is_allowed_trailer(name: &HeaderName) -> bool {
    !matches!(
        *name,
        header::TRANSFER_ENCODING
            | header::CONTENT_LENGTH
            | header::TRAILER
            | header::TE
            | header::CONNECTION
            | header::UPGRADE
            | header::HOST
            | header::FORWARDED
            | header::VIA
            | header::MAX_FORWARDS
            | header::AUTHORIZATION
            | header::PROXY_AUTHORIZATION
            | header::PROXY_AUTHENTICATE
            | header::WWW_AUTHENTICATE
            | header::COOKIE
            | header::SET_COOKIE
            | header::EXPECT
            | header::RANGE
            | header::IF_MATCH
            | header::IF_NONE_MATCH
            | header::IF_MODIFIED_SINCE
            | header::IF_UNMODIFIED_SINCE
            | header::IF_RANGE
            | header::CACHE_CONTROL
            | header::CONTENT_ENCODING
            | header::CONTENT_TYPE
            | header::CONTENT_RANGE
    ) && !["keep-alive", "proxy-connection", "x-real-ip"].contains(&name.as_str())
        && !name.as_str().starts_with("x-forwarded-")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: a name or address, and an optional port of digits (RFC 9110 section 7.2,
    // RFC 3986 section 3.2.2).
    #[test]
    fn a_host_is_a_name_or_address_with_an_optional_port() {
        for host in [
            "",
            "localhost",
            "app.example:8443",
            "app.example:",
            "my_app.example.",
            "a%20b",
            "192.0.2.1:80",
            "[2001:db8::1]",
            "[::1]:443",
        ] {
            assert!(is_host(host), "{host:?}");
        }
        for host in [
            "a b", "a/b", "user@a", "a, b", "a:80:81", "a:8o", "a:+80", "a%2", "a%zz", "a?b",
            "a#b", "a\\b", "::1", "[::1", "[::1]443", "[a]", "http://a",
        ] {
            assert!(!is_host(host), "{host:?}");
        }
    }
}
