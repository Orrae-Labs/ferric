//! Checks that everyone finds the same end of a request (RFC 9112 section 6).

use http::header::{CONTENT_LENGTH, HeaderMap, TRANSFER_ENCODING};
use http::{StatusCode, Version};

use super::HttpRequest;

/// Why it is not clear where the body of a request ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FramingError {
    SeveralContentLengths,
    InvalidContentLength,
    /// `Transfer-Encoding` in HTTP/1.0, HTTP/2 or HTTP/3.
    CodingInOtherVersion,
    CodingWithContentLength,
    /// Anything but `chunked` alone. Ferric does not decode other codings.
    UnsupportedCoding,
}

impl FramingError {
    pub(super) const fn status(self) -> StatusCode {
        match self {
            Self::SeveralContentLengths
            | Self::InvalidContentLength
            | Self::CodingInOtherVersion
            | Self::CodingWithContentLength => StatusCode::BAD_REQUEST,
            // RFC 9112 section 6.1
            Self::UnsupportedCoding => StatusCode::NOT_IMPLEMENTED,
        }
    }
}

impl std::fmt::Display for FramingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SeveralContentLengths => "more than one Content-Length header",
            Self::InvalidContentLength => "the Content-Length header is not one decimal number",
            Self::CodingInOtherVersion => {
                "the Transfer-Encoding header is only allowed in HTTP/1.1"
            }
            Self::CodingWithContentLength => "both a Transfer-Encoding and a Content-Length header",
            Self::UnsupportedCoding => "the Transfer-Encoding is not just `chunked`",
        })
    }
}

impl std::error::Error for FramingError {}

pub(super) fn check_framing(version: Version, headers: &HeaderMap) -> Result<(), FramingError> {
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    let length = lengths.next();
    if lengths.next().is_some() {
        return Err(FramingError::SeveralContentLengths);
    }
    // `parse` alone would accept a sign.
    if length.is_some_and(|length| {
        !length.as_bytes().iter().all(u8::is_ascii_digit)
            || length
                .to_str()
                .map_or(true, |length| length.parse::<u64>().is_err())
    }) {
        return Err(FramingError::InvalidContentLength);
    }

    let mut codings = headers.get_all(TRANSFER_ENCODING).iter();
    let Some(coding) = codings.next() else {
        return Ok(());
    };
    if version != Version::HTTP_11 {
        return Err(FramingError::CodingInOtherVersion);
    }
    if length.is_some() {
        return Err(FramingError::CodingWithContentLength);
    }
    if codings.next().is_some() || !coding.as_bytes().eq_ignore_ascii_case(b"chunked") {
        return Err(FramingError::UnsupportedCoding);
    }
    Ok(())
}

/// Whether an HTTP/1 connection has to end after this request, because
///
/// - it is not certain where the next one starts, or
/// - it is a request of an HTTP/1.0 client to a proxy, whose connection must not
///   persist (RFC 9112 section 9.3). The scheme tells it from a `CONNECT`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn is_last_of_connection(request: &HttpRequest) -> bool {
    request.version() <= Version::HTTP_11
        && (check_framing(request.version(), request.headers()).is_err()
            || (request.version() < Version::HTTP_11 && request.uri().scheme().is_some()))
}

#[cfg(test)]
mod tests {
    use http::header::{HeaderName, HeaderValue};
    use http_body_util::BodyExt as _;

    use super::*;

    // Requirement: a proxy does not keep a connection of an HTTP/1.0 client (RFC 9112 section 9.3).
    #[test]
    fn a_proxy_ends_the_connections_of_http_1_0_clients() {
        for (method, target, version, is_last) in [
            ("GET", "http://a.test/", Version::HTTP_10, true),
            ("GET", "http://a.test/", Version::HTTP_11, false),
            ("GET", "/", Version::HTTP_10, false),
            ("CONNECT", "a.test:443", Version::HTTP_10, false),
        ] {
            let body = http_body_util::Empty::new().map_err(|never| match never {});
            let request = http::Request::builder()
                .method(method)
                .uri(target)
                .version(version)
                .body(body.boxed_unsync())
                .unwrap();
            let result = is_last_of_connection(&request);
            assert_eq!(result, is_last, "{method} {target} {version:?}");
        }
    }

    // Requirement: a request goes on only if its header fields give its body
    // one length, whoever reads them.
    #[test]
    fn a_request_needs_a_clear_end() {
        const CL: HeaderName = CONTENT_LENGTH;
        const TE: HeaderName = TRANSFER_ENCODING;
        const H1: Version = Version::HTTP_11;

        let check = |version, fields: &[(HeaderName, &[u8])]| {
            let mut headers = HeaderMap::new();
            for (name, value) in fields {
                headers.append(name, HeaderValue::from_bytes(value).unwrap());
            }
            check_framing(version, &headers)
        };
        assert_eq!(check(H1, &[]), Ok(()));
        assert_eq!(check(Version::HTTP_10, &[(CL, b"0")]), Ok(()));
        for length in [&b"40"[..], b"007", b"18446744073709551615"] {
            assert_eq!(check(H1, &[(CL, length)]), Ok(()), "{length:?}");
        }
        for length in [
            &b""[..],
            b"18446744073709551616",
            b"+0",
            b"-1",
            b"40x",
            b"0x4",
            b"4 0",
            b"\t4",
            b"4\xff",
            b"40, 40",
        ] {
            let error = Err(FramingError::InvalidContentLength);
            assert_eq!(check(H1, &[(CL, length)]), error, "{length:?}");
            assert_eq!(check(Version::HTTP_2, &[(CL, length)]), error);
        }
        for second in [&b"40"[..], b"0"] {
            assert_eq!(
                check(H1, &[(CL, b"0"), (CL, second)]),
                Err(FramingError::SeveralContentLengths)
            );
        }

        assert_eq!(check(H1, &[(TE, b"Chunked")]), Ok(()));
        for coding in [
            &b""[..],
            b"identity",
            b"gzip, chunked",
            b"chunked, gzip",
            b"chunked\xff",
        ] {
            let error = Err(FramingError::UnsupportedCoding);
            assert_eq!(check(H1, &[(TE, coding)]), error, "{coding:?}");
            assert_eq!(check(H1, &[(TE, b"chunked"), (TE, coding)]), error);
        }
        assert_eq!(
            check(H1, &[(TE, b"chunked"), (CL, b"4")]),
            Err(FramingError::CodingWithContentLength)
        );
        for version in [Version::HTTP_10, Version::HTTP_2, Version::HTTP_3] {
            assert_eq!(
                check(version, &[(TE, b"chunked")]),
                Err(FramingError::CodingInOtherVersion)
            );
        }
    }
}
