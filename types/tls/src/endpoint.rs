use ferric_core::config::validator::{ConfigurationValidationError, entry_span};
use ferric_core::config::{SecretError, ServerConfigurationBlock, ServerConfigurationSpan};
use http::uri::PathAndQuery;
use http::{HeaderValue, Uri};

/// The absolute URL of an HTTP or HTTPS endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpEndpoint(Uri);

impl HttpEndpoint {
    /// Reads the URL from the last `directive` of `config`. Returns `None` when
    /// there is no such directive.
    ///
    /// # Errors
    ///
    /// Returns an error when the value is missing, blank, not a string, holds a
    /// variable without a value, or is not an absolute HTTP or HTTPS URL.
    pub fn from_directive(
        config: &ServerConfigurationBlock,
        directive: &'static str,
    ) -> Result<Option<Self>, InvalidEndpoint> {
        let Some(url) = secret_value(config, directive)? else {
            return Ok(None);
        };
        let uri = url
            .parse::<Uri>()
            .map_err(|error| InvalidEndpoint::new(directive, InvalidValue::Url(error)))?;
        let is_http = matches!(uri.scheme_str(), Some("http" | "https"));
        if !is_http || uri.host().is_none_or(str::is_empty) {
            return Err(InvalidEndpoint::new(directive, InvalidValue::NotHttp));
        }
        Ok(Some(Self(uri)))
    }

    #[must_use]
    pub const fn uri(&self) -> &Uri {
        &self.0
    }

    /// The URL with `domain=<domain>` added to its query.
    ///
    /// # Errors
    ///
    /// Returns an error when the result is not a valid URL, for example because
    /// it is too long.
    pub fn for_domain(&self, domain: &str) -> Result<Uri, http::Error> {
        let mut parts = self.0.clone().into_parts();
        let path = self.0.path();
        let domain = urlencoding::encode(domain);
        let path_and_query = self.0.query().map_or_else(
            || format!("{path}?domain={domain}"),
            |query| format!("{path}?{query}&domain={domain}"),
        );
        parts.path_and_query = Some(PathAndQuery::try_from(path_and_query)?);
        Ok(Uri::from_parts(parts)?)
    }
}

/// The approval endpoint of `on_demand_ask`, with the credential of
/// `on_demand_ask_auth`.
#[derive(Clone, PartialEq, Eq)]
pub struct AskEndpoint {
    url: HttpEndpoint,
    /// Value of the `Authorization` header.
    auth: Option<HeaderValue>,
}

impl AskEndpoint {
    /// Reads the approval endpoint. Returns `None` when no endpoint is set.
    ///
    /// # Errors
    ///
    /// Returns an error when `on_demand_ask` is not a usable URL (see
    /// [`HttpEndpoint::from_directive`]), or `on_demand_ask_auth` is not a usable
    /// header value.
    pub fn from_config(config: &ServerConfigurationBlock) -> Result<Option<Self>, InvalidEndpoint> {
        let auth = secret_value(config, AUTH_DIRECTIVE)?
            .map(|auth| {
                let mut auth = HeaderValue::try_from(auth)
                    .map_err(|_| InvalidEndpoint::new(AUTH_DIRECTIVE, InvalidValue::NotHeader))?;
                auth.set_sensitive(true);
                Ok(auth)
            })
            .transpose()?;
        let url = HttpEndpoint::from_directive(config, "on_demand_ask")?;
        Ok(url.map(|url| Self { url, auth }))
    }

    /// Checks the approval endpoint for a configuration validator.
    ///
    /// # Errors
    ///
    /// Returns an error that names the directive when [`Self::from_config`]
    /// does.
    pub fn validate(config: &ServerConfigurationBlock) -> Result<(), ConfigurationValidationError> {
        match Self::from_config(config) {
            Ok(_) => Ok(()),
            Err(error) => Err(error.into_validation_error(config)),
        }
    }

    /// The request that asks whether `domain` can have a certificate.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`HttpEndpoint::for_domain`].
    pub fn request<Body: Default>(&self, domain: &str) -> Result<http::Request<Body>, http::Error> {
        let mut request = http::Request::get(self.url.for_domain(domain)?);
        if let Some(auth) = &self.auth {
            request = request.header(http::header::AUTHORIZATION, auth);
        }
        request.body(Body::default())
    }
}

const AUTH_DIRECTIVE: &str = "on_demand_ask_auth";

fn secret_value(
    config: &ServerConfigurationBlock,
    directive: &'static str,
) -> Result<Option<String>, InvalidEndpoint> {
    config
        .directives
        .get(directive)
        .and_then(|entries| entries.last())
        .map(ferric_core::config::ServerConfigurationDirectiveEntry::get_secret)
        .transpose()
        .map_err(|error| InvalidEndpoint::new(directive, InvalidValue::Unusable(error)))
}

/// Why a directive does not describe an endpoint. Never shows the value, which
/// can hold a credential.
#[derive(Debug)]
pub struct InvalidEndpoint {
    directive: &'static str,
    reason: InvalidValue,
}

#[derive(Debug)]
enum InvalidValue {
    Unusable(SecretError),
    Url(http::uri::InvalidUri),
    NotHttp,
    NotHeader,
}

impl InvalidEndpoint {
    const fn new(directive: &'static str, reason: InvalidValue) -> Self {
        Self { directive, reason }
    }

    /// Converts the error for a configuration validator, with the position of
    /// the directive in `config`.
    #[must_use]
    pub fn into_validation_error(
        self,
        config: &ServerConfigurationBlock,
    ) -> ConfigurationValidationError {
        let span: Option<ServerConfigurationSpan> = config
            .directives
            .get(self.directive)
            .and_then(|entries| entries.last())
            .and_then(entry_span);
        ConfigurationValidationError::from(self.to_string()).with_span(span)
    }
}

impl std::fmt::Display for InvalidEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Invalid `{}` - ", self.directive)?;
        match &self.reason {
            InvalidValue::Unusable(error) => error.fmt(f),
            InvalidValue::Url(error) => write!(f, "the value is not a URL: {error}"),
            InvalidValue::NotHttp => f.write_str(
                "the value must be a URL that starts with `https://` or `http://` and a host",
            ),
            InvalidValue::NotHeader => {
                f.write_str("the value has characters that an HTTP header cannot hold")
            }
        }
    }
}

impl std::error::Error for InvalidEndpoint {}

#[cfg(test)]
mod tests {
    use ferric_core::config::{ServerConfigurationDirectiveEntry, ServerConfigurationValue};

    use super::*;

    fn config(directives: &[(&str, Option<&str>)]) -> ServerConfigurationBlock {
        let entry = |value: Option<&str>| ServerConfigurationDirectiveEntry {
            args: value
                .iter()
                .map(|value| ServerConfigurationValue::String((*value).to_string(), None))
                .collect(),
            ..ServerConfigurationDirectiveEntry::default()
        };
        ServerConfigurationBlock {
            directives: std::sync::Arc::new(
                directives
                    .iter()
                    .map(|(name, value)| ((*name).to_string(), vec![entry(*value)]))
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    // Requirement: a directive whose value is missing or not an HTTP URL is an
    // error, as the absence of an endpoint approves every hostname.
    #[test]
    fn an_unusable_ask_endpoint_is_an_error() {
        assert!(AskEndpoint::from_config(&config(&[])).unwrap().is_none());
        assert!(AskEndpoint::validate(&config(&[])).is_ok());
        for url in ["https://ask.example.com", "http://127.0.0.1:8080/ask?key=1"] {
            let config = config(&[("on_demand_ask", Some(url))]);
            assert!(AskEndpoint::from_config(&config).unwrap().is_some());
            assert!(AskEndpoint::validate(&config).is_ok());
        }
        for url in [
            None,
            Some(""),
            Some("  "),
            Some("ask.example.com"),
            Some("/ask"),
            Some("ftp://ask.example.com"),
            Some("https://ask example.com"),
        ] {
            let config = config(&[("on_demand_ask", url)]);
            assert!(AskEndpoint::from_config(&config).is_err(), "{url:?}");
            let error = AskEndpoint::validate(&config).unwrap_err().to_string();
            assert!(error.contains("`on_demand_ask`"), "{error}");
        }
    }

    // Requirement: a credential that cannot be sent is an error, which does not
    // show it.
    #[test]
    fn an_unusable_credential_is_an_error() {
        let url = ("on_demand_ask", Some("https://ask.example.com"));
        for auth in [None, Some(""), Some("s3cr3t\r\nX-Admin: yes")] {
            let config = config(&[url, ("on_demand_ask_auth", auth)]);
            let error = AskEndpoint::validate(&config).unwrap_err().to_string();
            assert!(error.contains("`on_demand_ask_auth`"), "{error}");
            assert!(!error.contains("s3cr3t"), "{error}");
        }
    }

    // Requirement: the request names the domain in the query, after the query of
    // the configured URL, and has the credential.
    #[test]
    fn the_request_names_the_domain() {
        for (url, expected) in [
            ("https://a.test", "https://a.test/?domain=x%26y.test"),
            ("https://a.test/ask", "https://a.test/ask?domain=x%26y.test"),
            (
                "https://a.test/ask?key=1",
                "https://a.test/ask?key=1&domain=x%26y.test",
            ),
        ] {
            let config = config(&[
                ("on_demand_ask", Some(url)),
                ("on_demand_ask_auth", Some("Bearer token")),
            ]);
            let ask = AskEndpoint::from_config(&config).unwrap().unwrap();
            let request = ask.request::<()>("x&y.test").unwrap();
            assert_eq!(request.uri(), expected);
            assert_eq!(request.headers()["authorization"], "Bearer token");
        }
    }
}
