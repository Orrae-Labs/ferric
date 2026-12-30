//! Typed errors for the HTTP forward proxy.

use std::fmt;
use std::io::ErrorKind;

use ferric_observability::{LogAttributeValue, LogLevel};
use http::StatusCode;

#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ForwardProxyError {
    /// CONNECT method is disabled in configuration.
    ConnectDisabled,
    /// CONNECT request without a host or a valid port.
    BadConnectRequest,
    /// Destination port denied by ACL.
    PortDenied { port: u16 },
    /// Destination domain denied by ACL.
    DomainDenied { domain: String },
    /// Unsupported URI scheme (e.g., `https://` in a plain forward request).
    UnsupportedScheme(String),
    /// Missing host in request URI.
    MissingHost,
    /// A body without a declared length, for a target that gets HTTP/1.0.
    LengthRequired,
    /// The name has no addresses, or the lookup failed.
    DnsUnresolved {
        host: String,
        error: Option<std::io::Error>,
    },
    /// The runtime for DNS lookups did not run the lookup.
    DnsUnavailable { host: String },
    /// Resolved IP is in the denied IP list.
    DnsDeniedIp { host: String, ip: std::net::IpAddr },
    /// Any transport/connection failure in the CONNECT tunnel path.
    ConnectError {
        target: String,
        kind: ConnectErrorKind,
    },
    /// Any transport/connection failure in the HTTP forward path.
    ForwardError {
        address: String,
        kind: ForwardErrorKind,
    },
}

/// Kinds of errors that can occur during CONNECT tunnel setup.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ConnectErrorKind {
    /// HTTP CONNECT upgrade future returned `None` or was absent.
    Upgrade,
    /// TCP connection to the target failed.
    Connect(std::io::Error),
    /// Bidirectional copy between client and target failed.
    Copy { error: String },
}

/// Kinds of errors that can occur during HTTP forwarding.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ForwardErrorKind {
    /// TCP connection to the upstream failed.
    Connect(std::io::Error),
    /// Hyper HTTP/1 handshake failed.
    Handshake(hyper::Error),
    /// Sending the request to the upstream failed.
    SendRequest(hyper::Error),
    /// The target answered with a 101, which no request asks for.
    SwitchedProtocols,
}

impl fmt::Display for ForwardProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectDisabled => {
                write!(f, "CONNECT method is disabled for forward proxy")
            }
            Self::BadConnectRequest => {
                write!(f, "CONNECT request without a host or a valid port")
            }
            Self::PortDenied { port } => {
                write!(f, "port {port} denied by ACL")
            }
            Self::DomainDenied { domain } => {
                write!(f, "domain '{domain}' denied by domain ACL")
            }
            Self::UnsupportedScheme(scheme) => {
                write!(f, "unsupported scheme '{scheme}'")
            }
            Self::MissingHost => write!(f, "missing host in request URI"),
            Self::LengthRequired => {
                write!(f, "HTTP/1.0 cannot carry a body without a declared length")
            }
            Self::DnsUnresolved { host, error: None } => {
                write!(f, "can't resolve {host}: it has no addresses")
            }
            Self::DnsUnresolved {
                host,
                error: Some(error),
            } => {
                write!(f, "can't resolve {host}: {error}")
            }
            Self::DnsUnavailable { host } => {
                write!(f, "the runtime for DNS lookups did not resolve {host}")
            }
            Self::DnsDeniedIp { host, ip } => {
                write!(f, "host '{host}' resolved to denied IP {ip}")
            }
            Self::ConnectError { target, kind } => match kind {
                ConnectErrorKind::Upgrade => {
                    write!(f, "no upgrade future for CONNECT {target}")
                }
                ConnectErrorKind::Connect(error) => {
                    write!(f, "cannot connect to {target}: {error}")
                }
                ConnectErrorKind::Copy { error } => {
                    write!(f, "CONNECT tunnel error for {target}: {error}")
                }
            },
            Self::ForwardError { address, kind } => match kind {
                ForwardErrorKind::Connect(error) => {
                    write!(f, "cannot connect to {address}: {error}")
                }
                ForwardErrorKind::Handshake(error) => {
                    write!(f, "HTTP/1 handshake with {address} failed: {error}")
                }
                ForwardErrorKind::SendRequest(error) => {
                    write!(f, "request to {address} failed: {error}")
                }
                ForwardErrorKind::SwitchedProtocols => {
                    write!(f, "{address} switched protocols, which it was not asked to")
                }
            },
        }
    }
}

impl std::error::Error for ForwardProxyError {}

impl ForwardProxyError {
    /// Machine-friendly error type identifier.
    #[inline]
    #[must_use]
    pub(crate) const fn error_type(&self) -> &'static str {
        match self {
            Self::ConnectDisabled => "connect_disabled",
            Self::BadConnectRequest | Self::MissingHost => "bad_request",
            Self::PortDenied { .. } | Self::DomainDenied { .. } => "acl_denied",
            Self::UnsupportedScheme(_) => "unsupported_scheme",
            Self::LengthRequired => "length_required",
            Self::DnsUnresolved { .. } => "dns_unresolved",
            Self::DnsUnavailable { .. } => "dns_unavailable",
            Self::DnsDeniedIp { .. } => "dns_denied_ip",
            Self::ConnectError { kind, .. } => match kind {
                ConnectErrorKind::Upgrade => "upgrade_failed",
                ConnectErrorKind::Connect(_) => "backend_connect_error",
                ConnectErrorKind::Copy { .. } => "tunnel_error",
            },
            Self::ForwardError { kind, .. } => match kind {
                ForwardErrorKind::Connect(_) => "backend_connect_error",
                ForwardErrorKind::Handshake(_) => "handshake_failed",
                ForwardErrorKind::SendRequest(_) | ForwardErrorKind::SwitchedProtocols => {
                    "send_request_failed"
                }
            },
        }
    }

    /// Short human-readable summary suitable for `LogEvent::summary`.
    #[inline]
    #[must_use]
    pub(crate) const fn summary(&self) -> &'static str {
        match self {
            Self::ConnectDisabled => "Forward proxy: CONNECT disabled",
            Self::BadConnectRequest => "Forward proxy: bad CONNECT request",
            Self::PortDenied { .. } => "Forward proxy: port denied by ACL",
            Self::DomainDenied { .. } => "Forward proxy: domain denied by ACL",
            Self::UnsupportedScheme(_) => "Forward proxy: unsupported scheme",
            Self::MissingHost => "Forward proxy: missing host",
            Self::LengthRequired => "Forward proxy: body without a length",
            Self::DnsUnresolved { .. } => "Forward proxy: DNS resolution failed",
            Self::DnsUnavailable { .. } => "Forward proxy: DNS runtime unavailable",
            Self::DnsDeniedIp { .. } => "Forward proxy: resolved IP denied",
            Self::ConnectError { kind, .. } => match kind {
                ConnectErrorKind::Upgrade => "Forward proxy: CONNECT upgrade failed",
                ConnectErrorKind::Connect(_) => "Forward proxy: connection to target failed",
                ConnectErrorKind::Copy { .. } => "Forward proxy: CONNECT tunnel error",
            },
            Self::ForwardError { kind, .. } => match kind {
                ForwardErrorKind::Connect(_) => "Forward proxy: upstream connect failed",
                ForwardErrorKind::Handshake(_) => "Forward proxy: HTTP/1 handshake failed",
                ForwardErrorKind::SendRequest(_) | ForwardErrorKind::SwitchedProtocols => {
                    "Forward proxy: request to backend failed"
                }
            },
        }
    }

    /// The status that the client gets. A plain request gets 503 if the target is down.
    #[inline]
    #[must_use]
    pub(crate) fn status(&self) -> StatusCode {
        match self {
            Self::ConnectDisabled
            | Self::DomainDenied { .. }
            | Self::PortDenied { .. }
            | Self::DnsDeniedIp { .. } => StatusCode::FORBIDDEN,
            Self::BadConnectRequest | Self::UnsupportedScheme(_) | Self::MissingHost => {
                StatusCode::BAD_REQUEST
            }
            Self::LengthRequired => StatusCode::LENGTH_REQUIRED,
            Self::DnsUnavailable { .. } => StatusCode::SERVICE_UNAVAILABLE,
            Self::ConnectError {
                kind: ConnectErrorKind::Connect(error),
                ..
            }
            | Self::ForwardError {
                kind: ForwardErrorKind::Connect(error),
                ..
            } if error.kind() == ErrorKind::TimedOut => StatusCode::GATEWAY_TIMEOUT,
            Self::ForwardError {
                kind: ForwardErrorKind::Connect(error),
                ..
            } if matches!(
                error.kind(),
                ErrorKind::ConnectionRefused | ErrorKind::NotFound | ErrorKind::HostUnreachable
            ) =>
            {
                StatusCode::SERVICE_UNAVAILABLE
            }
            // RFC 9209 section 2.3.2 recommends 502 for `dns_error`.
            Self::DnsUnresolved { .. } | Self::ConnectError { .. } | Self::ForwardError { .. } => {
                StatusCode::BAD_GATEWAY
            }
        }
    }

    pub(crate) const fn log_level(&self) -> LogLevel {
        match self {
            Self::ConnectDisabled
            | Self::BadConnectRequest
            | Self::PortDenied { .. }
            | Self::DomainDenied { .. }
            | Self::UnsupportedScheme(_)
            | Self::MissingHost
            | Self::LengthRequired
            | Self::DnsUnresolved { .. }
            | Self::DnsUnavailable { .. }
            | Self::DnsDeniedIp { .. }
            | Self::ConnectError {
                kind: ConnectErrorKind::Copy { .. },
                ..
            } => LogLevel::Warn,
            Self::ConnectError {
                kind: ConnectErrorKind::Upgrade | ConnectErrorKind::Connect(_),
                ..
            }
            | Self::ForwardError { .. } => LogLevel::Error,
        }
    }

    /// The part of the request that the error is about.
    pub(crate) fn log_attribute(&self) -> Option<(&'static str, LogAttributeValue)> {
        let (name, value) = match self {
            Self::PortDenied { port } => {
                return Some((
                    "network.destination.port",
                    LogAttributeValue::I64(i64::from(*port)),
                ));
            }
            Self::DomainDenied { domain } => ("network.destination.name", domain),
            Self::UnsupportedScheme(scheme) => ("url.scheme", scheme),
            Self::DnsUnresolved { host, .. }
            | Self::DnsUnavailable { host }
            | Self::DnsDeniedIp { host, .. } => ("dns.name", host),
            Self::ConnectError { target, .. } => ("forward_proxy.target", target),
            Self::ForwardError { address, .. } => ("upstream.address", address),
            Self::ConnectDisabled
            | Self::BadConnectRequest
            | Self::MissingHost
            | Self::LengthRequired => return None,
        };
        Some((name, LogAttributeValue::String(value.clone())))
    }
}
