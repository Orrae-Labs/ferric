use std::fmt::{self, Write};
use std::net::IpAddr;

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine};
use bytes::Bytes;
use http::Response;
use serde::de::{self, DeserializeOwned};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;

/// An error of the ACME client.
#[derive(Debug, Error)]
pub enum Error {
    /// A problem document (RFC 7807) of the ACME server.
    #[error(transparent)]
    Api(#[from] Problem),
    #[error("cryptographic operation failed")]
    Crypto,
    #[error("the ACME account key is not an ECDSA P-384 private key in PKCS#8")]
    AccountKey,
    #[error("invalid request to the ACME server: {0}")]
    Request(#[from] http::Error),
    #[error("request to the ACME server failed: {0}")]
    Transport(#[source] Box<dyn std::error::Error + Send + Sync + 'static>),
    #[error("failed to (de)serialize JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("timed out waiting for an order update")]
    Timeout,
    #[error("the ACME server has no renewal information (ARI)")]
    NoRenewalInformation,
    /// RFC 9773 section 5: a server that accepts `replaces` has it in its response.
    #[error("the order does not name the certificate that it replaces")]
    ReplacesNotReflected,
    #[error("unexpected response of the ACME server: {0}")]
    Response(#[from] ResponseFault),
}

/// What is wrong with a response that is not a problem document.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum ResponseFault {
    #[error("the newNonce request failed")]
    NonceRefused,
    #[error("the response has no nonce")]
    NoNonce,
    #[error("the response has no account URL")]
    NoAccountUrl,
    #[error("the response has no order URL")]
    NoOrderUrl,
    #[error("the order has no certificate URL")]
    NoCertificateUrl,
    #[error("the order is invalid")]
    OrderInvalid,
    #[error("the response has no Retry-After header")]
    NoRetryAfter,
    #[error("the certificate is not UTF-8")]
    CertificateNotUtf8,
}

/// A problem document (RFC 7807) of the ACME server (RFC 8555 section 6.7).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Problem {
    pub r#type: Option<String>,
    pub detail: Option<String>,
    pub status: Option<u16>,
    /// The problems of single identifiers (RFC 8555 section 6.7.1).
    #[serde(default)]
    pub subproblems: Vec<Subproblem>,
}

impl Problem {
    pub(super) fn check<T: DeserializeOwned>(response: Response<Bytes>) -> Result<T, Error> {
        Ok(serde_json::from_slice(&Self::from_response(response)?)?)
    }

    /// The body of a response that is not an error.
    pub(super) fn from_response(response: Response<Bytes>) -> Result<Bytes, Error> {
        let status = response.status();
        let body = response.into_body();
        if status.is_informational() || status.is_success() || status.is_redirection() {
            Ok(body)
        } else {
            Err(serde_json::from_slice::<Self>(&body)?.into())
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("API error")?;
        if let Some(detail) = &self.detail {
            write!(f, ": {detail}")?;
        }

        if let Some(r#type) = &self.r#type {
            write!(f, " ({type})")?;
        }

        if !self.subproblems.is_empty() {
            let count = self.subproblems.len();
            write!(f, ": {count} subproblems: ")?;
            for (i, subproblem) in self.subproblems.iter().enumerate() {
                write!(f, "{subproblem}")?;
                if i != count - 1 {
                    f.write_str(", ")?;
                }
            }
        }

        Ok(())
    }
}

impl std::error::Error for Problem {}

/// A subproblem of a [`Problem`] (RFC 8555 section 6.7.1).
#[derive(Clone, Debug, Deserialize)]
pub struct Subproblem {
    pub identifier: Option<Identifier>,
    pub r#type: Option<String>,
    pub detail: Option<String>,
}

impl fmt::Display for Subproblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(identifier) = &self.identifier {
            write!(f, r#"for "{}""#, identifier.authorized(false))?;
        }

        if let Some(detail) = &self.detail {
            write!(f, ": {detail}")?;
        }

        if let Some(r#type) = &self.r#type {
            write!(f, " ({type})")?;
        }

        Ok(())
    }
}

/// What to order, see [`Account::new_order()`](crate::Account::new_order()).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewOrder<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) replaces: Option<CertificateIdentifier>,
    identifiers: &'a [Identifier],
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<&'a str>,
}

impl<'a> NewOrder<'a> {
    #[must_use]
    pub const fn new(identifiers: &'a [Identifier]) -> Self {
        Self {
            identifiers,
            replaces: None,
            profile: None,
        }
    }

    /// Names the certificate that the new one replaces (RFC 9773 section 5). At least one of the
    /// identifiers has to be in that certificate.
    #[must_use]
    pub fn replaces(mut self, replaces: CertificateIdentifier) -> Self {
        self.replaces = Some(replaces);
        self
    }

    /// The profile of the certificate.
    #[must_use]
    pub const fn profile(mut self, profile: &'a str) -> Self {
        self.profile = Some(profile);
        self
    }
}

/// The data of a new account, see [`AccountBuilder::create()`](crate::AccountBuilder::create()).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewAccount<'a> {
    /// Contact URIs, such as `mailto:info@example.com`.
    pub contact: &'a [&'a str],
    pub terms_of_service_agreed: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum AuthorizationStatus {
    Pending,
    Valid,
    Invalid,
    Revoked,
    Expired,
    Deactivated,
}

/// What a certificate is for (RFC 8555 section 9.7.7, RFC 8738).
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(tag = "type", content = "value", rename_all = "kebab-case")]
pub enum Identifier {
    Dns(String),
    Ip(IpAddr),
}

impl Identifier {
    pub(super) const fn authorized(&self, wildcard: bool) -> AuthorizedIdentifier<'_> {
        AuthorizedIdentifier {
            identifier: self,
            wildcard,
        }
    }
}

/// An [`Identifier`] that knows whether it is a wildcard, which its `Display` shows.
#[derive(Debug)]
pub struct AuthorizedIdentifier<'a> {
    pub identifier: &'a Identifier,
    /// Only for DNS names.
    pub wildcard: bool,
}

impl fmt::Display for AuthorizedIdentifier<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.wildcard, self.identifier) {
            (true, Identifier::Dns(dns)) => f.write_fmt(format_args!("*.{dns}")),
            (false, Identifier::Dns(dns)) => f.write_str(dns),
            (_, Identifier::Ip(addr)) => write!(f, "{addr}"),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub enum ChallengeType {
    #[serde(rename = "http-01")]
    Http01,
    #[serde(rename = "dns-01")]
    Dns01,
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn01,
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum OrderStatus {
    Pending,
    Ready,
    Processing,
    Valid,
    Invalid,
}

/// The identifier of a certificate for renewal information (RFC 9773 section 4.1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateIdentifier {
    /// The base64url encoded `keyIdentifier` of the authority key identifier extension
    authority_key_identifier: String,
    /// The base64url encoded serial number
    serial: String,
}

impl CertificateIdentifier {
    /// `authority_key_identifier` is the content of the `keyIdentifier` field, and `serial` the
    /// content octets of the DER encoded serial number, not a big integer.
    #[must_use]
    pub fn new(authority_key_identifier: &[u8], serial: &[u8]) -> Self {
        Self {
            authority_key_identifier: BASE64_URL_SAFE_NO_PAD.encode(authority_key_identifier),
            serial: BASE64_URL_SAFE_NO_PAD.encode(serial),
        }
    }
}

impl<'de> Deserialize<'de> for CertificateIdentifier {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        match text.split_once('.') {
            Some((authority_key_identifier, serial)) if !serial.contains('.') => Ok(Self {
                authority_key_identifier: authority_key_identifier.to_owned(),
                serial: serial.to_owned(),
            }),
            Some(_) | None => Err(de::Error::invalid_value(
                de::Unexpected::Str(&text),
                &"two parts delimited by one '.'",
            )),
        }
    }
}

impl Serialize for CertificateIdentifier {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl fmt::Display for CertificateIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.authority_key_identifier)?;
        f.write_char('.')?;
        f.write_str(&self.serial)
    }
}

/// Renewal information of a certificate (RFC 9773 section 4.2).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenewalInfo {
    pub suggested_window: SuggestedWindow,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuggestedWindow {
    #[serde(with = "time::serde::rfc3339")]
    pub start: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub end: OffsetDateTime,
}

#[cfg(test)]
mod tests {
    use super::*;

    // https://datatracker.ietf.org/doc/html/rfc8555#section-7.6
    #[test]
    fn problem() {
        const PROBLEM: &str = r#"{
          "type": "urn:ietf:params:acme:error:unauthorized",
          "detail": "No authorization provided for name example.org"
        }"#;

        let problem = serde_json::from_str::<Problem>(PROBLEM).unwrap();
        assert_eq!(
            problem.r#type,
            Some("urn:ietf:params:acme:error:unauthorized".into())
        );
        assert_eq!(
            problem.detail,
            Some("No authorization provided for name example.org".into())
        );
        assert!(problem.subproblems.is_empty());
    }

    // https://www.rfc-editor.org/rfc/rfc8555#section-6.7.1
    #[test]
    fn subproblems() {
        const PROBLEM: &str = r#"{
            "type": "urn:ietf:params:acme:error:malformed",
            "detail": "Some of the identifiers requested were rejected",
            "subproblems": [
                {
                    "type": "urn:ietf:params:acme:error:malformed",
                    "detail": "Invalid underscore in DNS name \"_example.org\"",
                    "identifier": {
                        "type": "dns",
                        "value": "_example.org"
                    }
                },
                {
                    "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                    "detail": "This CA will not issue for \"example.net\"",
                    "identifier": {
                        "type": "dns",
                        "value": "example.net"
                    }
                }
            ]
        }"#;

        let problem = serde_json::from_str::<Problem>(PROBLEM).unwrap();
        assert_eq!(
            problem.r#type,
            Some("urn:ietf:params:acme:error:malformed".into())
        );
        assert_eq!(
            problem.detail,
            Some("Some of the identifiers requested were rejected".into())
        );

        let subproblems = &problem.subproblems;
        assert_eq!(subproblems.len(), 2);

        let first_subproblem = subproblems.first().unwrap();
        assert_eq!(
            first_subproblem.identifier,
            Some(Identifier::Dns("_example.org".into()))
        );
        assert_eq!(
            first_subproblem.r#type,
            Some("urn:ietf:params:acme:error:malformed".into())
        );
        assert_eq!(
            first_subproblem.detail,
            Some(r#"Invalid underscore in DNS name "_example.org""#.into())
        );

        let second_subproblem = subproblems.get(1).unwrap();
        assert_eq!(
            second_subproblem.identifier,
            Some(Identifier::Dns("example.net".into()))
        );
        assert_eq!(
            second_subproblem.r#type,
            Some("urn:ietf:params:acme:error:rejectedIdentifier".into())
        );
        assert_eq!(
            second_subproblem.detail,
            Some(r#"This CA will not issue for "example.net""#.into())
        );

        let expected_display = "\
    API error: Some of the identifiers requested were rejected (urn:ietf:params:acme:error:malformed): \
    2 subproblems: \
    for \"_example.org\": Invalid underscore in DNS name \"_example.org\" (urn:ietf:params:acme:error:malformed), \
    for \"example.net\": This CA will not issue for \"example.net\" (urn:ietf:params:acme:error:rejectedIdentifier)";
        assert_eq!(format!("{problem}"), expected_display);
    }

    // https://www.rfc-editor.org/rfc/rfc9773.html#section-4.2
    #[test]
    fn renewal_info() {
        const INFO: &str = r#"{
          "suggestedWindow": {
            "start": "2025-01-02T04:00:00Z",
            "end": "2025-01-03T04:00:00Z"
          },
          "explanationURL": "https://acme.example.com/docs/ari"
        }
        "#;

        let info = serde_json::from_str::<RenewalInfo>(INFO).unwrap();
        let window = info.suggested_window;
        assert_eq!(window.start.day(), 2);
        assert_eq!(window.end.day(), 3);
    }
}
