//! Checks of a request head.

use std::{fmt, net::Ipv6Addr};

use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Version,
    header::{self, CONTENT_LENGTH, HOST, TRANSFER_ENCODING},
};

use crate::{FramingError, HostError, RequestRejection, field::has_list_member};

/// Why a request could not be read.
pub(super) enum RequestError {
    Io(std::io::Error),
    Rejected(RequestRejection),
}

impl RequestError {
    /// Whether the client stopped sending. It may still wait for a response.
    pub(super) fn is_end_of_stream(&self) -> bool {
        matches!(self, Self::Io(error) if error.kind() == std::io::ErrorKind::UnexpectedEof)
    }

    /// The error for the handler or the server, which can only take an [`std::io::Error`].
    pub(super) fn to_io_error(&self) -> std::io::Error {
        match self {
            Self::Io(error) => std::io::Error::new(error.kind(), error.to_string()),
            Self::Rejected(RequestRejection::Timeout) => {
                std::io::Error::new(std::io::ErrorKind::TimedOut, RequestRejection::Timeout)
            }
            Self::Rejected(rejection) => {
                std::io::Error::new(std::io::ErrorKind::InvalidData, *rejection)
            }
        }
    }
}

impl From<std::io::Error> for RequestError {
    #[inline]
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// A line of a request that is not what HTTP allows there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LineError {
    /// A line does not end with CRLF. Recipients disagree about such lines.
    Ending,
    /// The first line is not a method, a target and a version.
    RequestLine,
}

impl fmt::Display for LineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ending => "a line does not end with CRLF",
            Self::RequestLine => "bad request first line",
        })
    }
}

impl std::error::Error for LineError {}

impl From<LineError> for std::io::Error {
    fn from(error: LineError) -> Self {
        Self::new(std::io::ErrorKind::InvalidData, error)
    }
}

impl From<FramingError> for RequestError {
    #[inline]
    fn from(error: FramingError) -> Self {
        Self::Rejected(RequestRejection::Framing(error))
    }
}

impl From<LineError> for RequestError {
    fn from(error: LineError) -> Self {
        Self::Io(error.into())
    }
}

/// Finds the end of the empty line after the header fields or trailers at the start of `bytes`,
/// of which the first `searched` have been searched before.
pub(super) fn find_end_of_fields(
    bytes: &[u8],
    searched: usize,
) -> Result<Option<usize>, LineError> {
    for index in memchr::memchr_iter(b'\n', bytes.get(searched..).unwrap_or_default()) {
        let end = searched + index + 1;
        let lines = bytes.get(..end).unwrap_or(bytes);
        if !lines.ends_with(b"\r\n") {
            return Err(LineError::Ending);
        }
        if lines.len() == 2 || lines.ends_with(b"\r\n\r\n") {
            return Ok(Some(end));
        }
    }
    Ok(None)
}

/// Whether the request line at the start of `head` is there as a whole. Finds out early that the
/// client does not speak HTTP.
pub(super) fn is_request_line_complete(head: &[u8]) -> Result<bool, LineError> {
    let end = memchr::memchr2(b'\r', b'\n', head);
    let line = head.get(..end.unwrap_or(head.len())).unwrap_or(head);
    match memchr::memchr_iter(b' ', line).count() {
        3.. => Err(LineError::RequestLine),
        0 | 1 if end.is_some() => Err(LineError::RequestLine),
        0..=2 => Ok(end.is_some()),
    }
}

/// Whether `target` can be the target of a request with `method`, which the server must not repair
/// if it cannot (RFC 9112 section 3.2).
///
/// A fragment is not part of a request, and [`http::Uri`] would drop it silently. The asterisk is
/// only for `OPTIONS` (RFC 9112 section 3.2.4).
pub(super) fn is_target(method: &Method, target: &str) -> bool {
    memchr::memchr(b'#', target.as_bytes()).is_none()
        && (target != "*" || *method == Method::OPTIONS)
}

/// Whether an absolute-form `target` ends with its authority. [`http::Uri`] gives it the path `/`.
pub(super) fn is_origin(target: &str) -> bool {
    !target.starts_with('/')
        && target
            .split_once("://")
            .is_some_and(|(_, rest)| !rest.contains(['/', '?']))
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

/// Finds the length that the handler has set for a response, and leaves one plain field of it.
///
/// The same length can be there more than once (RFC 9110 section 8.6).
pub(super) fn normalize_content_length(
    headers: &mut HeaderMap,
) -> Result<Option<u64>, FramingError> {
    let mut fields = headers.get_all(CONTENT_LENGTH).iter();
    let Some(first) = fields.next() else {
        return Ok(None);
    };
    if fields.next().is_none()
        && let Ok(length) = content_length(first)
    {
        return Ok(Some(length));
    }
    let mut same_length = None;
    for field in headers.get_all(CONTENT_LENGTH) {
        let field = field
            .to_str()
            .map_err(|_value| FramingError::InvalidContentLength)?;
        for length in field.split(',') {
            let length = parse_content_length(length.trim_matches([' ', '\t']))?;
            if same_length.is_some_and(|same| same != length) {
                return Err(FramingError::SeveralContentLengths);
            }
            same_length = Some(length);
        }
    }
    if let Some(length) = same_length {
        headers.insert(CONTENT_LENGTH, length.into());
    }
    Ok(same_length)
}

fn content_length(value: &HeaderValue) -> Result<u64, FramingError> {
    value
        .to_str()
        .map_err(|_value| FramingError::InvalidContentLength)
        .and_then(parse_content_length)
}

fn parse_content_length(value: &str) -> Result<u64, FramingError> {
    // `parse` alone would accept a sign.
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(FramingError::InvalidContentLength);
    }
    value
        .parse()
        .map_err(|_number| FramingError::InvalidContentLength)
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

/// Whether a `Connection` header has `option` (RFC 9110 section 7.6.1).
pub(super) fn has_connection_option(headers: &HeaderMap, option: &str) -> bool {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .any(|value| has_list_member(value.as_bytes(), option))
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

    // Requirement: every line ends with CRLF, and the first empty one ends the fields
    // (RFC 9112 section 2.1), wherever the search begins.
    #[test]
    fn fields_end_at_the_first_empty_line() {
        for (bytes, expected) in [
            (&b"a: b\r\n\r\nc: d\r\n\r\n"[..], Ok(Some(8))),
            (b"\r\na: b\r\n\r\n", Ok(Some(2))),
            (b"a: b\r\n\r", Ok(None)),
            (b"a: b\r\n", Ok(None)),
            (b"", Ok(None)),
            (b"a: b\n\r\n", Err(LineError::Ending)),
            (b"a: b\r\n\n", Err(LineError::Ending)),
            (b"\n", Err(LineError::Ending)),
        ] {
            assert_eq!(find_end_of_fields(bytes, 0), expected, "{bytes:?}");
            let searched_until = (1..=bytes.len())
                .find(|&end| find_end_of_fields(&bytes[..end], end - 1) != Ok(None));
            let found = searched_until.map(|end| find_end_of_fields(&bytes[..end], end - 1));
            assert_eq!(found.unwrap_or(Ok(None)), expected, "{bytes:?}");
        }
    }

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
