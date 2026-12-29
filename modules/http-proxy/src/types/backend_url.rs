//! The URLs of backends.

use std::net::IpAddr;

use http::Uri;
use http::uri::Scheme;

/// The URL of an `upstream`: `http` or `https`, a host, and maybe a port and a
/// path.
///
/// Different spellings of one URL are equal. The scheme and the host are in
/// lowercase, and slashes at the end of the path are left out.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct BackendUrl {
    text: String,
    uses_tls: bool,
    /// Without the brackets of an IPv6 address.
    host: String,
    port: u16,
}

impl BackendUrl {
    /// # Errors
    ///
    /// Says what is wrong with `url`.
    pub(crate) fn parse(url: &str) -> Result<Self, String> {
        Self::try_parse(url).map_err(|reason| format!("Invalid upstream URL `{url}`: {reason}"))
    }

    fn try_parse(url: &str) -> Result<Self, String> {
        let uri: Uri = url.parse().map_err(|error| format!("{error}"))?;
        let scheme = uri
            .scheme()
            .filter(|scheme| **scheme == Scheme::HTTP || **scheme == Scheme::HTTPS)
            .ok_or("it has to start with `http://` or `https://`")?;
        let uses_tls = *scheme == Scheme::HTTPS;
        // The parser drops a fragment without a word.
        if uri.query().is_some() || url.contains('#') {
            return Err("it can have a path, but no query or fragment".to_owned());
        }
        let authority = uri.authority().ok_or("it has no host")?;
        if authority.as_str().contains('@') {
            return Err("it cannot have a user name or password".to_owned());
        }
        let host = authority.host().to_ascii_lowercase();
        if host.is_empty() {
            return Err("it has no host".to_owned());
        }
        // RFC 3986 section 3.2.3 allows a colon without a port.
        let given_port = authority
            .as_str()
            .get(host.len()..)
            .and_then(|rest| rest.strip_prefix(':'))
            .filter(|port| !port.is_empty())
            .map(|port| match port.parse::<u16>() {
                Ok(port) if port > 0 => Ok(port),
                Ok(_) | Err(_) => Err(format!("`{port}` is not a port")),
            })
            .transpose()?;

        let path = uri.path().trim_end_matches('/');
        let port_text = given_port.map_or_else(String::new, |port| format!(":{port}"));
        Ok(Self {
            text: format!("{scheme}://{host}{port_text}{path}"),
            uses_tls,
            port: given_port.unwrap_or(if uses_tls { 443 } else { 80 }),
            host: host
                .strip_prefix('[')
                .and_then(|host| host.strip_suffix(']'))
                .map_or_else(|| host.clone(), str::to_owned),
        })
    }

    #[must_use]
    pub(crate) const fn uses_tls(&self) -> bool {
        self.uses_tls
    }

    #[must_use]
    pub(super) fn host(&self) -> &str {
        &self.host
    }

    #[must_use]
    pub(super) const fn port(&self) -> u16 {
        self.port
    }

    /// Whether the host is an IP address or names this machine.
    #[must_use]
    pub(super) fn needs_no_lookup(&self) -> bool {
        self.host.parse::<IpAddr>().is_ok()
            || self.host == "localhost"
            || [".localhost", ".localdomain", ".localdomain6"]
                .iter()
                .any(|suffix| self.host.ends_with(suffix))
    }
}

impl std::fmt::Display for BackendUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: the scheme and the host have no case (RFC 3986 section
    // 3.1 and 3.2.2), and a backend has one identity however its URL is spelled.
    #[test]
    fn spellings_of_one_url_are_equal() {
        for (url, text, host, port, uses_tls) in [
            ("http://backend", "http://backend", "backend", 80, false),
            ("HTTPS://Backend/", "https://backend", "backend", 443, true),
            ("http://a:8080/App/", "http://a:8080/App", "a", 8080, false),
            ("http://a:", "http://a", "a", 80, false),
            (
                "HTTP://[2001:DB8::1]:81",
                "http://[2001:db8::1]:81",
                "2001:db8::1",
                81,
                false,
            ),
            ("https://[::1]", "https://[::1]", "::1", 443, true),
        ] {
            let parsed = BackendUrl::parse(url).unwrap();
            assert_eq!(parsed.to_string(), text);
            assert_eq!(parsed.host(), host);
            assert_eq!(parsed.port(), port, "{url}");
            assert_eq!(parsed.uses_tls(), uses_tls, "{url}");
            assert_eq!(BackendUrl::parse(text).unwrap(), parsed);
        }
    }

    // Requirement: a URL that Ferric would not use as it is written is an error.
    #[test]
    fn a_url_that_names_no_backend_is_refused() {
        for (url, reason) in [
            ("backend", "`https://`"),
            ("backend:8080", "`https://`"),
            ("/path", "`https://`"),
            ("ftp://backend", "`https://`"),
            ("http://", "URL"),
            ("http://:80", "no host"),
            ("http://a b", "URL"),
            ("http://a:0", "`0` is not a port"),
            ("http://a:99999", "`99999` is not a port"),
            ("http://a:port", "port"),
            ("http://user@backend", "user name"),
            ("http://backend?x", "query"),
            ("http://backend/#x", "fragment"),
        ] {
            let error = BackendUrl::parse(url).unwrap_err();
            assert!(error.contains(&format!("`{url}`")), "{error}");
            assert!(error.contains(reason), "{url}: {error}");
        }
    }

    #[test]
    fn addresses_need_no_dns_lookup() {
        for url in [
            "http://192.0.2.1",
            "HTTP://192.0.2.1",
            "https://192.0.2.1:8443/app",
            "http://[2001:db8::1]",
            "https://[::1]:8443/app",
            "http://localhost:3000",
            "http://APP.localhost",
        ] {
            assert!(BackendUrl::parse(url).unwrap().needs_no_lookup(), "{url}");
        }
        for url in ["http://backend", "https://backend.example:8443/[::1]"] {
            assert!(!BackendUrl::parse(url).unwrap().needs_no_lookup(), "{url}");
        }
    }
}
