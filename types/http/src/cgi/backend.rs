//! The application behind a `FastCGI` or SCGI directive.

use std::collections::HashMap;
use std::fmt;
use std::io::{Error, ErrorKind};
#[cfg(unix)]
use std::path::PathBuf;

use ferric_core::config::validator::{ConfigurationValidationError, entry_span};
use ferric_core::config::{
    ServerConfigurationDirectiveEntry, ServerConfigurationInterpolatedStringPart,
    ServerConfigurationValue,
};
use ferric_observability::LogLevel;
use http::uri::Authority;

/// The directive for the URL in the block of a `FastCGI` or SCGI directive.
const BACKEND: &str = "backend";

/// Where an application listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendAddress {
    /// The host and the port, as in `127.0.0.1:9000`.
    Tcp(String),
    #[cfg(unix)]
    Unix(PathBuf),
}

/// Why a text is not the URL of an application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidBackendUrl {
    Scheme,
    /// The URL has no valid host and port, or more than that.
    HostAndPort,
    RelativeSocketPath,
    UnixUnsupported,
}

impl fmt::Display for InvalidBackendUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Scheme => {
                "the URL of the backend has to start with `tcp://` or `unix://`"
            }
            Self::HostAndPort => {
                "the URL of a TCP backend needs a host and a port and nothing else, as in `tcp://127.0.0.1:9000`"
            }
            Self::RelativeSocketPath => {
                "the URL of a Unix socket needs an absolute path, as in `unix:///run/app.sock`"
            }
            Self::UnixUnsupported => "this system has no Unix sockets",
        })
    }
}

impl std::error::Error for InvalidBackendUrl {}

impl BackendAddress {
    /// Reads `tcp://host:port` or `unix:///path/to/socket`.
    ///
    /// # Errors
    ///
    /// Returns an error for any other text, and for a Unix socket on a system without them.
    pub fn parse(url: &str) -> Result<Self, InvalidBackendUrl> {
        if let Some(path) = url.strip_prefix("unix://") {
            if !path.starts_with('/') || path.len() == 1 {
                return Err(InvalidBackendUrl::RelativeSocketPath);
            }
            return cfg_select! {
                unix => Ok(Self::Unix(PathBuf::from(path))),
                _ => Err(InvalidBackendUrl::UnixUnsupported),
            };
        }
        let address = url
            .strip_prefix("tcp://")
            .ok_or(InvalidBackendUrl::Scheme)?;
        let address = address.strip_suffix('/').unwrap_or(address);
        let authority = address
            .parse::<Authority>()
            .map_err(|_| InvalidBackendUrl::HostAndPort)?;
        let has_host_and_port = !authority.host().is_empty()
            && !address.contains('@')
            && authority.port_u16().is_some_and(|port| port != 0);
        if !has_host_and_port {
            return Err(InvalidBackendUrl::HostAndPort);
        }
        Ok(Self::Tcp(address.to_owned()))
    }
}

/// Why a client gets no response of an application.
#[derive(Debug)]
pub enum BackendFailure {
    /// The URL has a part of the request in it and is not valid with that.
    InvalidUrl(InvalidBackendUrl),
    /// Nothing listens at the address.
    Unavailable(Error),
    ConnectTimedOut(Error),
    ConnectFailed(Error),
    UploadBrokenOff(Error),
    InvalidResponse(Error),
    /// The connection ended before a response.
    NoResponse(Error),
}

impl BackendFailure {
    /// The failure for an error of a connection attempt.
    #[must_use]
    pub fn of_connecting(error: Error) -> Self {
        let kind = error.kind();
        if kind == ErrorKind::TimedOut {
            Self::ConnectTimedOut(error)
        } else if matches!(
            kind,
            ErrorKind::ConnectionRefused
                | ErrorKind::NotFound
                | ErrorKind::HostUnreachable
                | ErrorKind::NetworkUnreachable
        ) {
            Self::Unavailable(error)
        } else {
            Self::ConnectFailed(error)
        }
    }

    /// The status for the client (RFC 9110 sections 15.5.1 and 15.6).
    #[must_use]
    pub const fn status(&self) -> u16 {
        match self {
            Self::UploadBrokenOff(_) => 400,
            Self::InvalidUrl(_) => 500,
            Self::ConnectFailed(_) | Self::InvalidResponse(_) | Self::NoResponse(_) => 502,
            Self::Unavailable(_) => 503,
            Self::ConnectTimedOut(_) => 504,
        }
    }

    /// The `error.type` of the metrics and spans.
    #[must_use]
    pub const fn error_type(&self) -> &'static str {
        match self {
            Self::InvalidUrl(_) => "invalid_url",
            Self::Unavailable(_) => "service_unavailable",
            Self::ConnectTimedOut(_) => "connect_timeout",
            Self::ConnectFailed(_) => "connect_failed",
            Self::UploadBrokenOff(_) => "request_body_error",
            Self::InvalidResponse(_) => "invalid_response",
            Self::NoResponse(_) => "no_response",
        }
    }

    /// Only a client can break an upload off.
    #[must_use]
    pub const fn log_level(&self) -> LogLevel {
        match self {
            Self::UploadBrokenOff(_) => LogLevel::Warn,
            Self::InvalidUrl(_)
            | Self::Unavailable(_)
            | Self::ConnectTimedOut(_)
            | Self::ConnectFailed(_)
            | Self::InvalidResponse(_)
            | Self::NoResponse(_) => LogLevel::Error,
        }
    }

    /// The failure in a few words, which follow the name of the protocol.
    #[must_use]
    pub const fn summary(&self) -> &'static str {
        match self {
            Self::InvalidUrl(_) => "backend URL invalid",
            Self::Unavailable(_) => "service unavailable",
            Self::ConnectTimedOut(_) => "connection timed out",
            Self::ConnectFailed(_) => "connection failed",
            Self::UploadBrokenOff(_) => "request broken off by the client",
            Self::InvalidResponse(_) => "response invalid",
            Self::NoResponse(_) => "backend sent no response",
        }
    }
}

impl fmt::Display for BackendFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(error) => error.fmt(f),
            Self::Unavailable(error)
            | Self::ConnectTimedOut(error)
            | Self::ConnectFailed(error)
            | Self::UploadBrokenOff(error)
            | Self::InvalidResponse(error)
            | Self::NoResponse(error) => error.fmt(f),
        }
    }
}

/// Whether `value` has a variable other than `env.NAME`.
fn depends_on_request(value: &ServerConfigurationValue) -> bool {
    match value {
        ServerConfigurationValue::InterpolatedString(parts, _) => {
            parts.iter().any(|part| match part {
                ServerConfigurationInterpolatedStringPart::Variable(name) => {
                    !name.starts_with("env.")
                }
                ServerConfigurationInterpolatedStringPart::String(_) => false,
            })
        }
        ServerConfigurationValue::String(..)
        | ServerConfigurationValue::Number(..)
        | ServerConfigurationValue::Float(..)
        | ServerConfigurationValue::Boolean(..) => false,
    }
}

/// Checks the argument and each `backend` of a `FastCGI` or SCGI directive: `false`, or one URL in
/// one of both places. A URL with a variable of the request can be checked only later.
///
/// # Errors
///
/// Returns an error without a URL, for an invalid one, and for one in both places.
pub fn validate_backend(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<(), ConfigurationValidationError> {
    let backends = entry
        .children
        .as_ref()
        .and_then(|block| block.directives.get(BACKEND))
        .map_or_default(Vec::as_slice);
    for backend in backends {
        match backend.args.as_slice() {
            [url] => check_url(url),
            _ => Err("`backend` needs one URL".to_owned()),
        }
        .map_err(|problem| error_at(&problem, backend))?;
    }
    match (entry.args.as_slice(), backends) {
        ([ServerConfigurationValue::Boolean(false, _)], _)
        | ([] | [ServerConfigurationValue::Boolean(true, _)], [_, ..]) => Ok(()),
        ([] | [ServerConfigurationValue::Boolean(true, _)], []) => {
            Err("no backend; give a URL as the argument, or with `backend` in the block".to_owned())
        }
        ([url], []) => check_url(url),
        ([_], [_, ..]) => {
            Err("the URL is there twice, as the argument and with `backend`".to_owned())
        }
        ([_, _, ..], _) => Err("expected one argument".to_owned()),
    }
    .map_err(|problem| error_at(&problem, entry))
}

fn error_at(
    problem: &str,
    entry: &ServerConfigurationDirectiveEntry,
) -> ConfigurationValidationError {
    ConfigurationValidationError::from(format!("Invalid backend: {problem}"))
        .with_span(entry_span(entry))
}

/// # Errors
///
/// Says why `url` cannot be the URL of an application.
fn check_url(url: &ServerConfigurationValue) -> Result<(), String> {
    if depends_on_request(url) {
        return Ok(());
    }
    let url = url
        .as_string_with_interpolations(&HashMap::new())
        .ok_or("the URL has to be a string")?;
    BackendAddress::parse(&url)
        .map(drop)
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferric_core::config::ServerConfigurationBlock;

    use super::*;

    #[test]
    fn urls_name_a_port_or_a_socket() {
        let tcp = |address: &str| Ok(BackendAddress::Tcp(address.to_owned()));
        for (url, expected) in [
            ("tcp://127.0.0.1:9000", tcp("127.0.0.1:9000")),
            ("tcp://php:9000/", tcp("php:9000")),
            ("tcp://[::1]:9000", tcp("[::1]:9000")),
            ("tcp://php", Err(InvalidBackendUrl::HostAndPort)),
            ("tcp://php:0", Err(InvalidBackendUrl::HostAndPort)),
            ("tcp://:9000", Err(InvalidBackendUrl::HostAndPort)),
            ("tcp://user@php:9000", Err(InvalidBackendUrl::HostAndPort)),
            ("tcp://php:9000/app", Err(InvalidBackendUrl::HostAndPort)),
            (
                "unix://run/app.sock",
                Err(InvalidBackendUrl::RelativeSocketPath),
            ),
            ("unix:///", Err(InvalidBackendUrl::RelativeSocketPath)),
            ("http://php:9000", Err(InvalidBackendUrl::Scheme)),
            ("127.0.0.1:9000", Err(InvalidBackendUrl::Scheme)),
        ] {
            assert_eq!(BackendAddress::parse(url), expected, "{url}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_path_is_taken_as_it_is() {
        let path = "/run/my app/a%20b.sock";
        let address = BackendAddress::parse(&format!("unix://{path}"));
        assert_eq!(address, Ok(BackendAddress::Unix(PathBuf::from(path))));
    }

    #[cfg(windows)]
    #[test]
    fn unix_sockets_are_refused_on_windows() {
        let address = BackendAddress::parse("unix:///run/app.sock");
        assert_eq!(address, Err(InvalidBackendUrl::UnixUnsupported));
    }

    fn entry(
        args: Vec<ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        }
    }

    // Requirement: a directive that no request could use is refused when the configuration is
    // loaded.
    #[test]
    fn a_directive_needs_one_usable_backend() {
        let string = |value: &str| ServerConfigurationValue::String(value.to_owned(), None);
        let flag = |value| ServerConfigurationValue::Boolean(value, None);
        let variable = |name: &str| {
            let part = ServerConfigurationInterpolatedStringPart::Variable(name.to_owned());
            ServerConfigurationValue::InterpolatedString(vec![part], None)
        };
        let url = || string("tcp://127.0.0.1:9000");
        for (args, backend, is_valid) in [
            (vec![url()], None, true),
            (vec![variable("request.host")], None, true),
            (vec![variable("env.FERRIC_TEST_UNSET")], None, false),
            (vec![string("127.0.0.1:9000")], None, false),
            (vec![], Some(url()), true),
            (vec![flag(true)], Some(url()), true),
            (vec![], Some(string("tcp://php")), false),
            (vec![], Some(flag(true)), false),
            (vec![], None, false),
            (vec![flag(true)], None, false),
            (vec![flag(false)], None, true),
            (vec![url()], Some(url()), false),
            (vec![url(), url()], None, false),
        ] {
            let case = format!("{args:?} {backend:?}");
            let children = backend.map(|url| ServerConfigurationBlock {
                directives: Arc::new(
                    std::iter::once((BACKEND.to_owned(), vec![entry(vec![url], None)])).collect(),
                ),
                ..Default::default()
            });
            let result = validate_backend(&entry(args, children));
            assert_eq!(result.is_ok(), is_valid, "{case}: {result:?}");
        }
    }

    // Requirement: RFC 9110 section 15.6. An application that cannot be reached for now is a 503,
    // one that does not answer in time a 504, and any other failure of it a 502.
    #[test]
    fn a_failure_to_connect_has_a_status() {
        for (kind, status) in [
            (ErrorKind::ConnectionRefused, 503),
            (ErrorKind::NotFound, 503),
            (ErrorKind::NetworkUnreachable, 503),
            (ErrorKind::TimedOut, 504),
            (ErrorKind::PermissionDenied, 502),
        ] {
            let failure = BackendFailure::of_connecting(kind.into());
            assert_eq!(failure.status(), status, "{kind:?}");
        }
    }
}
