use std::fmt;

use http::StatusCode;

/// Why a connection handler answers a request itself, without the request handler.
///
/// [`HttpProtocol::handle_with_error_fn`](crate::HttpProtocol::handle_with_error_fn) gets it to
/// build the response. The connection ends after that response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestRejection {
    /// The request head did not arrive in time.
    Timeout,
    /// The request head is not valid HTTP, or is too large.
    Malformed,
    /// The request target is longer than what the server reads.
    TargetTooLong,
    /// It is not clear which host the request is for.
    Host(HostError),
    /// It is not clear where the request ends.
    Framing(FramingError),
}

impl RequestRejection {
    /// The status code of the response.
    #[inline]
    #[must_use]
    pub const fn status(self) -> StatusCode {
        match self {
            Self::Timeout => StatusCode::REQUEST_TIMEOUT,
            Self::Malformed | Self::Host(_) => StatusCode::BAD_REQUEST,
            // RFC 9112 section 3
            Self::TargetTooLong => StatusCode::URI_TOO_LONG,
            Self::Framing(error) => error.status(),
        }
    }
}

impl fmt::Display for RequestRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("the request head did not arrive in time"),
            Self::Malformed => f.write_str("the request head is malformed"),
            Self::TargetTooLong => f.write_str("the request target is too long"),
            Self::Host(error) => error.fmt(f),
            Self::Framing(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for RequestRejection {}

/// Why the `Host` header is refused (RFC 9112 section 3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostError {
    /// HTTP/1.1 requires the header.
    Missing,
    /// There is more than one.
    Several,
    /// The value is not a host with an optional port.
    Invalid,
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "no Host header",
            Self::Several => "more than one Host header",
            Self::Invalid => "the Host header is not a host with an optional port",
        })
    }
}

impl std::error::Error for HostError {}

/// Why it is not clear where the body of a request ends (RFC 9112 section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FramingError {
    /// There is more than one `Content-Length` header.
    SeveralContentLengths,
    /// The `Content-Length` is not one decimal number, or is too large.
    InvalidContentLength,
    /// `Transfer-Encoding` does not exist in HTTP/1.0.
    CodingInHttp10,
    /// There is a `Transfer-Encoding` and a `Content-Length` header.
    CodingWithContentLength,
    /// The `Transfer-Encoding` is not `chunked` alone.
    UnsupportedCoding,
    /// A chunk does not start with its size, or does not end with CRLF.
    InvalidChunk,
    /// The trailer section is malformed or too large.
    InvalidTrailers,
}

impl FramingError {
    /// The status code of the response.
    #[inline]
    #[must_use]
    pub const fn status(self) -> StatusCode {
        match self {
            Self::SeveralContentLengths
            | Self::InvalidContentLength
            | Self::CodingInHttp10
            | Self::CodingWithContentLength
            | Self::InvalidChunk
            | Self::InvalidTrailers => StatusCode::BAD_REQUEST,
            // RFC 9112 section 6.1
            Self::UnsupportedCoding => StatusCode::NOT_IMPLEMENTED,
        }
    }
}

impl fmt::Display for FramingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SeveralContentLengths => "more than one Content-Length header",
            Self::InvalidContentLength => "the Content-Length header is not one decimal number",
            Self::CodingInHttp10 => "a Transfer-Encoding header in an HTTP/1.0 request",
            Self::CodingWithContentLength => "both a Transfer-Encoding and a Content-Length header",
            Self::UnsupportedCoding => "the Transfer-Encoding is not just `chunked`",
            Self::InvalidChunk => "a chunk of the body is malformed",
            Self::InvalidTrailers => "the trailer section is malformed or too large",
        })
    }
}

impl std::error::Error for FramingError {}
