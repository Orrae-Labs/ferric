use std::error::Error as StdError;
use std::fmt;

use http::StatusCode;

use crate::backend_message::BackendError;

#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ProxyError {
    InvalidUpstreamUrl {
        url: String,
        error: http::uri::InvalidUri,
    },
    UpstreamUrlWithoutHost,
    ConnectFailed(ConnectFailure),
    /// The backend cannot be reached at the moment.
    ConnectFailedUnavailable(ConnectFailure),
    ConnectTimedOut(ConnectFailure),
    /// The `connection_timeout` of the upstream has passed.
    ConnectionTimeoutElapsed,
    InvalidServerName {
        host: String,
        error: rustls::pki_types::InvalidDnsNameError,
    },
    TlsConfig(rustls::Error),
    TlsHandshakeFailed(std::io::Error),
    BuildProxyHeader(std::io::Error),
    WriteProxyHeader(std::io::Error),
    HttpHandshakeFailed(BackendError),
    NoRequest,
    InvalidRequestUri(http::uri::InvalidUri),
    InvalidRequestHeader(http::header::InvalidHeaderValue),
    UnreadableRequestHeader(http::header::ToStrError),
    InvalidTarget(http::uri::InvalidUriParts),
    /// `Content-Length` is not one decimal number.
    InvalidContentLength,
    /// A WebSocket client over HTTP/1.1 did not send one valid
    /// `Sec-WebSocket-Key`.
    InvalidWebSocketKey,
    /// The HTTP/2 or HTTP/3 backend does not announce extended CONNECT.
    ExtendedConnectUnsupported,
    /// The request asks for a WebTransport session, which needs HTTP/3 with WebTransport on
    /// both sides.
    WebTransportUnsupported,
    /// The backend answered an upgrade with this status, which an HTTP/2 or
    /// HTTP/3 client would take for an open tunnel.
    UpgradeNotAccepted(StatusCode),
    /// The pooled item holds no connection.
    NoConnectionToSendOn,
    SendRequestFailed {
        error: BackendError,
        /// Whether the backend cannot have acted on the request, so that any
        /// request can be sent again.
        is_unsent: bool,
    },
    /// The client did not send the whole body of the request.
    RequestBodyBrokenOff(BackendError),
    /// The header fields of the request are larger than the backend accepts.
    RequestHeadTooLarge(BackendError),
    /// Other requests used every connection that the limits allow, for this
    /// long.
    NoFreeConnection(std::time::Duration),
}

#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ConnectFailure {
    pub transport: Transport,
    pub error: std::io::Error,
}

impl fmt::Display for ConnectFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} connect failed: {}", self.transport, self.error)
    }
}

#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Transport {
    Tcp,
    #[cfg(unix)]
    Unix,
    Quic,
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "TCP",
            #[cfg(unix)]
            Self::Unix => "Unix",
            Self::Quic => "QUIC",
        })
    }
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUpstreamUrl { url, .. } => write!(f, "Invalid upstream URL: {url}"),
            Self::UpstreamUrlWithoutHost => f.write_str("upstream URL has no host"),
            Self::ConnectFailed(failure) | Self::ConnectFailedUnavailable(failure) => {
                write!(f, "Connect failed: {failure}")
            }
            Self::ConnectTimedOut(failure) => write!(f, "Timeout: {failure}"),
            Self::ConnectionTimeoutElapsed => {
                f.write_str("Timeout: configured connection timeout elapsed")
            }
            Self::InvalidServerName { host, error } => write!(
                f,
                "TLS handshake failed: invalid server name {host:?}: {error}"
            ),
            Self::TlsConfig(error) => write!(f, "TLS handshake failed: {error}"),
            Self::TlsHandshakeFailed(error) => write!(f, "TLS handshake failed: {error}"),
            Self::BuildProxyHeader(error) => write!(f, "PROXY protocol write failed: {error}"),
            Self::WriteProxyHeader(error) => write!(
                f,
                "PROXY protocol write failed: PROXY header write failed: {error}"
            ),
            Self::HttpHandshakeFailed(error) => write!(f, "HTTP handshake failed: {error}"),
            Self::NoRequest => f.write_str("Request construct failed: no request in context"),
            Self::InvalidRequestUri(error) => write!(f, "Request construct failed: {error}"),
            Self::InvalidRequestHeader(error) => write!(f, "Request construct failed: {error}"),
            Self::UnreadableRequestHeader(error) => {
                write!(f, "Request construct failed: {error}")
            }
            Self::InvalidTarget(error) => write!(f, "Request construct failed: {error}"),
            Self::InvalidContentLength => {
                f.write_str("`Content-Length` is not one decimal number")
            }
            Self::InvalidWebSocketKey => {
                f.write_str("the client did not send one valid `Sec-WebSocket-Key`")
            }
            Self::ExtendedConnectUnsupported => f.write_str(
                "the backend does not support upgrades such as WebSocket over HTTP/2 or HTTP/3 (extended CONNECT, RFC 8441 and RFC 9220)",
            ),
            Self::WebTransportUnsupported => f.write_str(
                "WebTransport needs `h3_webtransport` and a backend that supports it over HTTP/3",
            ),
            Self::UpgradeNotAccepted(status) => write!(
                f,
                "the backend answered an upgrade with status {} but did not accept it",
                status.as_u16()
            ),
            Self::NoConnectionToSendOn => {
                f.write_str("Send request failed: send_request wrapper empty")
            }
            Self::SendRequestFailed { error, .. }
            | Self::RequestBodyBrokenOff(error)
            | Self::RequestHeadTooLarge(error) => {
                write!(f, "Send request failed: {error}")
            }
            Self::NoFreeConnection(waited) => write!(
                f,
                "no free connection within {waited:?}, as other requests use all that `limit` or `proxy_concurrent_conns` allows"
            ),
        }
    }
}

impl StdError for ProxyError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        // `Display` prints the wrapped error, except for `InvalidUpstreamUrl`, and
        // for the errors of sending also its causes.
        match self {
            Self::InvalidUpstreamUrl { error, .. } => Some(error),
            Self::ConnectFailed(failure)
            | Self::ConnectFailedUnavailable(failure)
            | Self::ConnectTimedOut(failure) => failure.error.source(),
            Self::InvalidServerName { error, .. } => error.source(),
            Self::TlsConfig(error) => error.source(),
            Self::TlsHandshakeFailed(error)
            | Self::BuildProxyHeader(error)
            | Self::WriteProxyHeader(error) => error.source(),
            Self::HttpHandshakeFailed(error) => error.source(),
            Self::InvalidRequestUri(error) => error.source(),
            Self::InvalidRequestHeader(error) => error.source(),
            Self::UnreadableRequestHeader(error) => error.source(),
            Self::InvalidTarget(error) => error.source(),
            Self::InvalidContentLength
            | Self::InvalidWebSocketKey
            | Self::ExtendedConnectUnsupported
            | Self::WebTransportUnsupported
            | Self::UpgradeNotAccepted(_)
            | Self::UpstreamUrlWithoutHost
            | Self::ConnectionTimeoutElapsed
            | Self::NoRequest
            | Self::NoConnectionToSendOn
            | Self::SendRequestFailed { .. }
            | Self::RequestBodyBrokenOff(_)
            | Self::RequestHeadTooLarge(_)
            | Self::NoFreeConnection(_) => None,
        }
    }
}

impl From<BackendError> for ProxyError {
    #[inline]
    fn from(error: BackendError) -> Self {
        Self::HttpHandshakeFailed(error)
    }
}

impl From<http::uri::InvalidUri> for ProxyError {
    #[inline]
    fn from(error: http::uri::InvalidUri) -> Self {
        Self::InvalidRequestUri(error)
    }
}

impl From<http::header::ToStrError> for ProxyError {
    #[inline]
    fn from(error: http::header::ToStrError) -> Self {
        Self::UnreadableRequestHeader(error)
    }
}

impl From<http::header::InvalidHeaderValue> for ProxyError {
    #[inline]
    fn from(error: http::header::InvalidHeaderValue) -> Self {
        Self::InvalidRequestHeader(error)
    }
}

impl ProxyError {
    /// Whether the connection limits kept the request from being tried on the
    /// backend. That says nothing about the health of the backend.
    #[inline]
    #[must_use]
    pub(crate) const fn is_connection_limit_reached(&self) -> bool {
        match self {
            Self::NoFreeConnection(_) => true,
            Self::InvalidUpstreamUrl { .. }
            | Self::UpstreamUrlWithoutHost
            | Self::ConnectFailed(_)
            | Self::ConnectFailedUnavailable(_)
            | Self::ConnectTimedOut(_)
            | Self::ConnectionTimeoutElapsed
            | Self::InvalidServerName { .. }
            | Self::TlsConfig(_)
            | Self::TlsHandshakeFailed(_)
            | Self::BuildProxyHeader(_)
            | Self::WriteProxyHeader(_)
            | Self::HttpHandshakeFailed(_)
            | Self::NoRequest
            | Self::InvalidRequestUri(_)
            | Self::InvalidRequestHeader(_)
            | Self::UnreadableRequestHeader(_)
            | Self::InvalidTarget(_)
            | Self::InvalidContentLength
            | Self::InvalidWebSocketKey
            | Self::ExtendedConnectUnsupported
            | Self::WebTransportUnsupported
            | Self::UpgradeNotAccepted(_)
            | Self::NoConnectionToSendOn
            | Self::SendRequestFailed { .. }
            | Self::RequestBodyBrokenOff(_)
            | Self::RequestHeadTooLarge(_) => false,
        }
    }

    /// Whether the request failed because of itself, or because it asks for an
    /// upgrade that the backend does not do. That says nothing about the health
    /// of the backend, and Ferric tries no other one.
    #[inline]
    #[must_use]
    pub(crate) const fn is_request_at_fault(&self) -> bool {
        match self {
            Self::NoRequest
            | Self::InvalidRequestUri(_)
            | Self::InvalidRequestHeader(_)
            | Self::UnreadableRequestHeader(_)
            | Self::InvalidTarget(_)
            | Self::InvalidContentLength
            | Self::InvalidWebSocketKey
            | Self::ExtendedConnectUnsupported
            | Self::WebTransportUnsupported
            | Self::UpgradeNotAccepted(_)
            | Self::RequestBodyBrokenOff(_)
            | Self::RequestHeadTooLarge(_) => true,
            Self::InvalidUpstreamUrl { .. }
            | Self::UpstreamUrlWithoutHost
            | Self::ConnectFailed(_)
            | Self::ConnectFailedUnavailable(_)
            | Self::ConnectTimedOut(_)
            | Self::ConnectionTimeoutElapsed
            | Self::InvalidServerName { .. }
            | Self::TlsConfig(_)
            | Self::TlsHandshakeFailed(_)
            | Self::BuildProxyHeader(_)
            | Self::WriteProxyHeader(_)
            | Self::HttpHandshakeFailed(_)
            | Self::NoConnectionToSendOn
            | Self::SendRequestFailed { .. }
            | Self::NoFreeConnection(_) => false,
        }
    }

    /// Whether the request failed when it was sent on a connection. An idle
    /// connection from the pool can have ended by then.
    #[inline]
    #[must_use]
    pub(crate) const fn is_send_failure(&self) -> bool {
        match self {
            Self::NoConnectionToSendOn | Self::SendRequestFailed { .. } => true,
            Self::InvalidUpstreamUrl { .. }
            | Self::UpstreamUrlWithoutHost
            | Self::ConnectFailed(_)
            | Self::ConnectFailedUnavailable(_)
            | Self::ConnectTimedOut(_)
            | Self::ConnectionTimeoutElapsed
            | Self::InvalidServerName { .. }
            | Self::TlsConfig(_)
            | Self::TlsHandshakeFailed(_)
            | Self::BuildProxyHeader(_)
            | Self::WriteProxyHeader(_)
            | Self::HttpHandshakeFailed(_)
            | Self::NoRequest
            | Self::InvalidRequestUri(_)
            | Self::InvalidRequestHeader(_)
            | Self::UnreadableRequestHeader(_)
            | Self::InvalidTarget(_)
            | Self::InvalidContentLength
            | Self::InvalidWebSocketKey
            | Self::ExtendedConnectUnsupported
            | Self::WebTransportUnsupported
            | Self::UpgradeNotAccepted(_)
            | Self::RequestBodyBrokenOff(_)
            | Self::RequestHeadTooLarge(_)
            | Self::NoFreeConnection(_) => false,
        }
    }

    /// Whether the backend cannot have acted on the request.
    #[inline]
    #[must_use]
    pub(crate) const fn is_unsent(&self) -> bool {
        matches!(
            self,
            Self::SendRequestFailed {
                is_unsent: true,
                ..
            }
        )
    }

    /// The value of the `error.type` attribute.
    #[inline]
    #[must_use]
    pub(crate) const fn error_type(&self) -> &'static str {
        match self {
            Self::InvalidUpstreamUrl { .. } => "invalid_upstream_url",
            Self::UpstreamUrlWithoutHost => "other",
            Self::ConnectFailed(_) | Self::ConnectFailedUnavailable(_) => "connect_failed",
            Self::ConnectTimedOut(_) | Self::ConnectionTimeoutElapsed => "timeout",
            Self::InvalidServerName { .. } | Self::TlsConfig(_) | Self::TlsHandshakeFailed(_) => {
                "tls_handshake_failed"
            }
            Self::BuildProxyHeader(_) | Self::WriteProxyHeader(_) => "proxy_protocol_write_failed",
            Self::HttpHandshakeFailed(_) => "hyper_error",
            Self::NoRequest
            | Self::InvalidRequestUri(_)
            | Self::InvalidRequestHeader(_)
            | Self::UnreadableRequestHeader(_)
            | Self::InvalidTarget(_) => "request_construct_error",
            Self::InvalidContentLength => "invalid_content_length",
            Self::InvalidWebSocketKey => "invalid_websocket_key",
            Self::ExtendedConnectUnsupported => "extended_connect_unsupported",
            Self::WebTransportUnsupported => "webtransport_unsupported",
            Self::UpgradeNotAccepted(_) => "upgrade_not_accepted",
            Self::NoConnectionToSendOn | Self::SendRequestFailed { .. } => "send_request_error",
            Self::RequestBodyBrokenOff(_) => "request_body_error",
            Self::RequestHeadTooLarge(_) => "request_headers_too_large",
            Self::NoFreeConnection(_) => "no_free_connection",
        }
    }

    #[inline]
    #[must_use]
    pub(crate) const fn summary(&self) -> &'static str {
        match self {
            Self::InvalidUpstreamUrl { .. } => "Reverse proxy: invalid upstream URL",
            Self::UpstreamUrlWithoutHost => "Reverse proxy: other error",
            Self::ConnectFailed(_) => "Reverse proxy: connect failed",
            Self::ConnectFailedUnavailable(_) => "Reverse proxy: connect failed (unavailable)",
            Self::ConnectTimedOut(_) | Self::ConnectionTimeoutElapsed => "Reverse proxy: timeout",
            Self::InvalidServerName { .. } | Self::TlsConfig(_) | Self::TlsHandshakeFailed(_) => {
                "Reverse proxy: TLS handshake failed"
            }
            Self::BuildProxyHeader(_) | Self::WriteProxyHeader(_) => {
                "Reverse proxy: PROXY protocol write failed"
            }
            Self::HttpHandshakeFailed(_) => "Reverse proxy: hyper client error",
            Self::NoRequest
            | Self::InvalidRequestUri(_)
            | Self::InvalidRequestHeader(_)
            | Self::UnreadableRequestHeader(_)
            | Self::InvalidTarget(_) => "Reverse proxy: request construction failed",
            Self::InvalidContentLength => "Reverse proxy: invalid Content-Length",
            Self::InvalidWebSocketKey => "Reverse proxy: invalid WebSocket key",
            Self::ExtendedConnectUnsupported => {
                "Reverse proxy: backend does not support upgrades over HTTP/2 or HTTP/3"
            }
            Self::WebTransportUnsupported => "Reverse proxy: WebTransport is not supported",
            Self::UpgradeNotAccepted(_) => "Reverse proxy: backend did not accept the upgrade",
            Self::NoConnectionToSendOn | Self::SendRequestFailed { .. } => {
                "Reverse proxy: sending request failed"
            }
            Self::RequestBodyBrokenOff(_) => "Reverse proxy: client broke the request off",
            Self::RequestHeadTooLarge(_) => {
                "Reverse proxy: request headers too large for the backend"
            }
            Self::NoFreeConnection(_) => "Reverse proxy: no free connection",
        }
    }

    /// The status of the response to the client.
    #[inline]
    #[must_use]
    pub(crate) const fn http_status(&self) -> StatusCode {
        match self {
            Self::ConnectFailedUnavailable(_) | Self::NoFreeConnection(_) => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Self::ConnectTimedOut(_) | Self::ConnectionTimeoutElapsed => {
                StatusCode::GATEWAY_TIMEOUT
            }
            Self::RequestBodyBrokenOff(_)
            | Self::InvalidContentLength
            | Self::InvalidWebSocketKey => StatusCode::BAD_REQUEST,
            Self::RequestHeadTooLarge(_) => StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            Self::InvalidUpstreamUrl { .. }
            | Self::UpstreamUrlWithoutHost
            | Self::ConnectFailed(_)
            | Self::InvalidServerName { .. }
            | Self::TlsConfig(_)
            | Self::TlsHandshakeFailed(_)
            | Self::BuildProxyHeader(_)
            | Self::WriteProxyHeader(_)
            | Self::HttpHandshakeFailed(_)
            | Self::NoRequest
            | Self::InvalidRequestUri(_)
            | Self::InvalidRequestHeader(_)
            | Self::UnreadableRequestHeader(_)
            | Self::InvalidTarget(_)
            | Self::ExtendedConnectUnsupported
            | Self::UpgradeNotAccepted(_)
            | Self::NoConnectionToSendOn
            | Self::SendRequestFailed { .. } => StatusCode::BAD_GATEWAY,
            Self::WebTransportUnsupported => StatusCode::METHOD_NOT_ALLOWED,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_observability::log_output::with_causes;

    fn refused() -> std::io::Error {
        std::io::Error::other("refused")
    }

    // Requirement: the log names the cause of a failure once, and the error type
    // and the status tell the kinds of failure apart.
    #[test]
    fn each_failure_has_its_text_type_and_status() {
        let connect = |transport| ConnectFailure {
            transport,
            error: refused(),
        };
        let header = http::HeaderValue::from_str("\n").unwrap_err();
        let header_text = format!("Request construct failed: {header}");
        for (error, text, error_type, status) in [
            (
                ProxyError::UpstreamUrlWithoutHost,
                "upstream URL has no host",
                "other",
                502,
            ),
            (
                ProxyError::ConnectFailed(connect(Transport::Tcp)),
                "Connect failed: TCP connect failed: refused",
                "connect_failed",
                502,
            ),
            (
                ProxyError::ConnectFailedUnavailable(connect(Transport::Tcp)),
                "Connect failed: TCP connect failed: refused",
                "connect_failed",
                503,
            ),
            (
                ProxyError::ConnectTimedOut(connect(Transport::Tcp)),
                "Timeout: TCP connect failed: refused",
                "timeout",
                504,
            ),
            (
                ProxyError::ConnectionTimeoutElapsed,
                "Timeout: configured connection timeout elapsed",
                "timeout",
                504,
            ),
            (
                ProxyError::TlsHandshakeFailed(refused()),
                "TLS handshake failed: refused",
                "tls_handshake_failed",
                502,
            ),
            (
                ProxyError::WriteProxyHeader(refused()),
                "PROXY protocol write failed: PROXY header write failed: refused",
                "proxy_protocol_write_failed",
                502,
            ),
            (
                ProxyError::NoRequest,
                "Request construct failed: no request in context",
                "request_construct_error",
                502,
            ),
            (
                ProxyError::InvalidRequestHeader(header),
                header_text.as_str(),
                "request_construct_error",
                502,
            ),
            (
                ProxyError::NoConnectionToSendOn,
                "Send request failed: send_request wrapper empty",
                "send_request_error",
                502,
            ),
        ] {
            assert_eq!(error.to_string(), text);
            assert_eq!(with_causes(&error), text);
            assert_eq!(error.error_type(), error_type, "{text}");
            assert_eq!(error.http_status().as_u16(), status, "{text}");
        }
    }

    // Requirement: the message names only the URL, and the source says what is
    // wrong with it.
    #[test]
    fn an_invalid_upstream_url_keeps_its_cause() {
        let cause = "http://".parse::<http::Uri>().unwrap_err();
        let cause_text = cause.to_string();
        let error = ProxyError::InvalidUpstreamUrl {
            url: "http://".to_owned(),
            error: cause,
        };
        assert_eq!(error.to_string(), "Invalid upstream URL: http://");
        assert_eq!(error.source().unwrap().to_string(), cause_text);
        assert_eq!(error.error_type(), "invalid_upstream_url");
        assert_eq!(error.http_status(), StatusCode::BAD_GATEWAY);
    }
}
