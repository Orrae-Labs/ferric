//! The address of a Valkey server and how to sign in to it, from its URL.

use std::fmt;

use percent_encoding::percent_decode_str;
use rustls::pki_types::ServerName;
use url::Url;

const DEFAULT_PORT: u16 = 6379;

/// Why a URL can't be used.
///
/// The messages don't contain the URL, because it can hold a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum InvalidUrl {
    Malformed(url::ParseError),
    Scheme,
    NoHost,
    /// The host is not one that a certificate can have.
    TlsHost,
    /// There is a user, but no password.
    NoPassword,
    /// The path is not the number of a database.
    Database,
    /// There is a query or a fragment.
    Parameters,
}

impl fmt::Display for InvalidUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(error) => error.fmt(f),
            Self::Scheme => f.write_str("the URL must start with `valkey://` or `valkeys://`"),
            Self::NoHost => f.write_str("the URL has no host"),
            Self::TlsHost => f.write_str("the host of the URL can't have a certificate"),
            Self::NoPassword => f.write_str("the URL has a user, but no password"),
            Self::Database => f.write_str("the path of the URL must be the number of a database"),
            Self::Parameters => f.write_str("the URL must not have a query or a fragment"),
        }
    }
}

impl std::error::Error for InvalidUrl {}

/// A Valkey server and how to sign in to it.
#[derive(Clone, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Server {
    /// The host and the port, as `host:port`.
    pub(super) address: String,
    pub(super) credentials: Option<Credentials>,
    pub(super) database: u32,
    /// The name that the certificate of the server must have. `None` without TLS.
    pub(super) tls_name: Option<ServerName<'static>>,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Credentials {
    /// The default user of the server if there is none.
    pub(super) user: Option<Vec<u8>>,
    pub(super) password: Vec<u8>,
}

impl Server {
    /// Reads `valkey://[[user]:password@]host[:port][/database]`, or the same with
    /// `valkeys://` for TLS.
    ///
    /// # Errors
    ///
    /// Returns an error if the URL has another form.
    pub(crate) fn from_url(url: &str) -> Result<Self, InvalidUrl> {
        let url = Url::parse(url).map_err(InvalidUrl::Malformed)?;
        let has_tls = match url.scheme() {
            "valkey" => false,
            "valkeys" => true,
            _ => return Err(InvalidUrl::Scheme),
        };
        let host = url
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or(InvalidUrl::NoHost)?;
        if url.query().is_some() || url.fragment().is_some() {
            return Err(InvalidUrl::Parameters);
        }
        let tls_name = if has_tls {
            let name = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned();
            Some(ServerName::try_from(name).map_err(|_error| InvalidUrl::TlsHost)?)
        } else {
            None
        };
        let database = match url.path().trim_start_matches('/') {
            "" => 0,
            database => database.parse().map_err(|_error| InvalidUrl::Database)?,
        };
        Ok(Self {
            address: format!("{host}:{}", url.port().unwrap_or(DEFAULT_PORT)),
            credentials: Credentials::from_url(&url)?,
            database,
            tls_name,
        })
    }

    pub(crate) const fn has_tls(&self) -> bool {
        self.tls_name.is_some()
    }

    /// The host and the port, without the credentials.
    pub(crate) fn address(&self) -> &str {
        &self.address
    }
}

impl Credentials {
    fn from_url(url: &Url) -> Result<Option<Self>, InvalidUrl> {
        let decode = |text: &str| percent_decode_str(text).collect();
        let user = Some(url.username()).filter(|user| !user.is_empty());
        match url.password().filter(|password| !password.is_empty()) {
            Some(password) => Ok(Some(Self {
                user: user.map(decode),
                password: decode(password),
            })),
            None if user.is_some() => Err(InvalidUrl::NoPassword),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_url_names_the_server_and_the_credentials() {
        for (url, address, credentials, database) in [
            ("valkey://cache", "cache:6379", None, 0),
            ("VALKEY://127.0.0.1:7000/", "127.0.0.1:7000", None, 0),
            ("valkey://[::1]/3", "[::1]:6379", None, 3),
            (
                "valkey://:p@ss@cache/0",
                "cache:6379",
                Some((None, "p@ss")),
                0,
            ),
            (
                "valkey://us%3Aer:p%2Fw%25@cache:1/15",
                "cache:1",
                Some((Some("us:er"), "p/w%")),
                15,
            ),
        ] {
            let server = Server::from_url(url).unwrap();
            assert_eq!(server.address(), address);
            assert_eq!(server.database, database);
            assert!(!server.has_tls());
            let expected = credentials.map(|(user, password)| Credentials {
                user: user.map(|user| user.as_bytes().to_vec()),
                password: password.as_bytes().to_vec(),
            });
            assert!(server.credentials == expected, "{url}");
        }
    }

    #[test]
    fn a_url_for_tls_names_the_certificate() {
        for (url, address, name) in [
            ("valkeys://cache.test", "cache.test:6379", "cache.test"),
            ("valkeys://127.0.0.1:1", "127.0.0.1:1", "127.0.0.1"),
            ("valkeys://[::1]:1", "[::1]:1", "::1"),
        ] {
            let server = Server::from_url(url).unwrap();
            assert_eq!(server.address(), address);
            assert_eq!(server.tls_name, Some(ServerName::try_from(name).unwrap()));
        }
    }

    #[test]
    fn other_urls_are_refused_without_showing_the_password() {
        for (url, expected) in [
            ("http://cache", InvalidUrl::Scheme),
            ("valkeys://a%20b", InvalidUrl::TlsHost),
            ("valkey:cache", InvalidUrl::NoHost),
            ("valkey:///0", InvalidUrl::NoHost),
            ("valkey://user@cache", InvalidUrl::NoPassword),
            ("valkey://:secret@cache/zero", InvalidUrl::Database),
            ("valkey://:secret@cache/-1", InvalidUrl::Database),
            (
                "valkey://:secret@cache/0?protocol=3",
                InvalidUrl::Parameters,
            ),
            (
                "valkey://:secret@cache:port",
                InvalidUrl::Malformed(url::ParseError::InvalidPort),
            ),
        ] {
            let error = Server::from_url(url).err().unwrap();
            assert_eq!(error, expected, "{url}");
            assert!(!error.to_string().contains("secret"));
        }
    }
}
