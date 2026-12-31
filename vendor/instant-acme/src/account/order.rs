use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use std::{fmt, slice};

use aws_lc_rs::digest::{SHA256, digest};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, sleep};

use super::AccountInner;
use super::jose::Empty;
use crate::types::{
    AuthorizationStatus, AuthorizedIdentifier, CertificateIdentifier, ChallengeType, Identifier,
    OrderStatus, Problem, ResponseFault,
};
use crate::{Error, nonce_from_response, retry_after};

mod link;

/// An ACME order (RFC 8555 section 7.1.3).
pub struct Order {
    account: Arc<AccountInner>,
    nonce: Option<String>,
    retry_after: Option<SystemTime>,
    url: String,
    state: OrderState,
}

impl Order {
    pub(super) const fn new(
        account: Arc<AccountInner>,
        url: String,
        nonce: Option<String>,
        state: OrderState,
    ) -> Self {
        Self {
            account,
            nonce,
            retry_after: None,
            url,
            state,
        }
    }

    /// The authorizations of the order. Each is fetched when it is first yielded.
    pub fn authorizations(&mut self) -> Authorizations<'_> {
        Authorizations {
            inner: AuthStream {
                remaining: self.state.authorizations.iter_mut(),
                nonce: &mut self.nonce,
                account: &self.account,
            },
        }
    }

    /// The identifiers of the authorizations of the order.
    pub fn identifiers(&mut self) -> Identifiers<'_> {
        Identifiers {
            inner: AuthStream {
                remaining: self.state.authorizations.iter_mut(),
                nonce: &mut self.nonce,
                account: &self.account,
            },
        }
    }

    /// Asks for the certificate of the DER encoded certificate signing request `csr_der`. Get it
    /// with [`Order::poll_certificate()`].
    ///
    /// # Errors
    ///
    /// Returns an error when the request fails or the server refuses it.
    pub async fn finalize_csr(&mut self, csr_der: &[u8]) -> Result<(), Error> {
        let response = self
            .account
            .post(
                Some(&FinalizeRequest::new(csr_der)),
                self.nonce.take(),
                &self.state.finalize,
            )
            .await?;

        self.nonce = nonce_from_response(&response);
        self.state = Problem::check::<OrderState>(response)?;
        Ok(())
    }

    /// Fetches the certificate of the order, which is `valid`.
    async fn download(&mut self, format: CertificateFormat) -> Result<IssuedCertificate, Error> {
        let Some(certificate_url) = &self.state.certificate else {
            return Err(ResponseFault::NoCertificateUrl.into());
        };

        let response = self
            .account
            .post_accepting(
                None::<&Empty>,
                self.nonce.take(),
                certificate_url,
                format.accept(),
            )
            .await?;

        self.nonce = nonce_from_response(&response);
        let optional_alternate =
            link::find(response.headers(), OPTIONAL_ALTERNATE, certificate_url);
        let body = Problem::from_response(response)?;
        Ok(IssuedCertificate {
            chain: String::from_utf8(body.to_vec())
                .map_err(|_| ResponseFault::CertificateNotUtf8)?,
            optional_alternate,
        })
    }

    /// Polls the order until it is `ready` or `invalid`, and returns that status. It waits
    /// 250 ms before the first request and doubles the delay after each, or waits as long as the
    /// server says, and gives up after 30 seconds.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails, the order has an error, or the time is over.
    pub async fn poll_ready(&mut self) -> Result<OrderStatus, Error> {
        let mut schedule = PollSchedule::new();
        self.retry_after = None;
        loop {
            if schedule.wait(self.retry_after.take()).await.is_break() {
                return Err(Error::Timeout);
            }

            let state = self.refresh().await?;
            if let Some(error) = &state.error {
                return Err(Error::Api(error.clone()));
            }
            match state.status {
                OrderStatus::Ready | OrderStatus::Invalid => return Ok(state.status),
                OrderStatus::Pending | OrderStatus::Processing | OrderStatus::Valid => {}
            }
        }
    }

    /// Polls the order until it is `valid`, like [`Order::poll_ready()`], and fetches its
    /// certificate.
    ///
    /// # Errors
    ///
    /// Returns an error when a request fails, the order has an error or is `invalid`, or the time
    /// is over.
    pub async fn poll_certificate(
        &mut self,
        format: CertificateFormat,
    ) -> Result<IssuedCertificate, Error> {
        let mut schedule = PollSchedule::new();
        self.retry_after = None;
        loop {
            if schedule.wait(self.retry_after.take()).await.is_break() {
                return Err(Error::Timeout);
            }

            let state = self.refresh().await?;
            if let Some(error) = &state.error {
                return Err(Error::Api(error.clone()));
            }
            match state.status {
                OrderStatus::Valid => return self.download(format).await,
                OrderStatus::Invalid => return Err(ResponseFault::OrderInvalid.into()),
                OrderStatus::Pending | OrderStatus::Ready | OrderStatus::Processing => {}
            }
        }
    }

    /// Fetches the current state of the order.
    ///
    /// # Errors
    ///
    /// Returns an error when the request fails or the server refuses it.
    pub async fn refresh(&mut self) -> Result<&OrderState, Error> {
        let response = self
            .account
            .post(None::<&Empty>, self.nonce.take(), &self.url)
            .await?;

        self.nonce = nonce_from_response(&response);
        self.retry_after = retry_after(&response);
        self.state = Problem::check::<OrderState>(response)?;
        Ok(&self.state)
    }
}

/// The link relation type of draft-ietf-plants-merkle-tree-certs-09, section 9.1
const OPTIONAL_ALTERNATE: &str = "acme-optional-alternate";

/// The state of an order (RFC 8555 section 7.1.3).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrderState {
    status: OrderStatus,
    authorizations: Vec<Authorization>,
    pub error: Option<Problem>,
    finalize: String,
    certificate: Option<String>,
    #[serde(default)]
    pub(super) replaces: Option<CertificateIdentifier>,
}

/// The URL of an authorization, and its state once it is fetched.
#[derive(Debug)]
struct Authorization {
    url: String,
    state: Option<AuthorizationState>,
}

impl<'de> Deserialize<'de> for Authorization {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self {
            url: String::deserialize(deserializer)?,
            state: None,
        })
    }
}

/// The state of an authorization (RFC 8555 section 7.1.4).
#[derive(Debug, Deserialize)]
struct AuthorizationState {
    identifier: Identifier,
    status: AuthorizationStatus,
    challenges: Vec<Challenge>,
    #[serde(default)]
    wildcard: bool,
}

impl AuthorizationState {
    const fn identifier(&self) -> AuthorizedIdentifier<'_> {
        self.identifier.authorized(self.wildcard)
    }
}

/// A challenge (RFC 8555 section 7.1.5).
#[derive(Debug, Deserialize)]
struct Challenge {
    r#type: ChallengeType,
    url: String,
    /// Empty for challenge types without a token.
    #[serde(default)]
    token: String,
    error: Option<Problem>,
}

#[derive(Debug, Serialize)]
struct FinalizeRequest {
    csr: String,
}

impl FinalizeRequest {
    fn new(csr_der: &[u8]) -> Self {
        Self {
            csr: BASE64_URL_SAFE_NO_PAD.encode(csr_der),
        }
    }
}

/// What to ask the server for when downloading a certificate
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateFormat {
    /// Only the certificate chain (RFC 8555, section 7.4.2)
    Chain,
    /// The chain after its `CERTIFICATE PROPERTIES` (draft-ietf-tls-trust-anchor-ids-08,
    /// section 7.4). Servers without support for it send only the chain.
    ChainWithProperties,
}

impl CertificateFormat {
    pub(super) const fn accept(self) -> Option<&'static str> {
        match self {
            Self::Chain => None,
            Self::ChainWithProperties => Some(
                "application/pem-certificate-chain-with-properties, \
                 application/pem-certificate-chain;q=0.5",
            ),
        }
    }
}

/// The certificate of an order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedCertificate {
    /// The PEM encoded certificate chain
    pub chain: String,
    /// The URL of a certificate from the same issuance that not all clients accept, such as a
    /// landmark-relative Merkle Tree Certificate. Fetch it with
    /// [`Account::optional_alternate()`][crate::Account::optional_alternate()].
    pub optional_alternate: Option<String>,
}

/// The state of an optional alternate certificate
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OptionalAlternate {
    /// The PEM encoded certificate chain
    Available(String),
    /// The CA has not issued the certificate yet
    Pending {
        /// When to ask again, if the server said so
        retry_after: Option<SystemTime>,
    },
}

/// The authorizations of an [`Order`], in turn.
pub struct Authorizations<'a> {
    inner: AuthStream<'a>,
}

impl Authorizations<'_> {
    /// The next authorization.
    pub async fn next(&mut self) -> Option<Result<AuthorizationHandle<'_>, Error>> {
        Some(self.inner.next().await?.map(|state| AuthorizationHandle {
            state,
            nonce: self.inner.nonce,
            account: self.inner.account,
        }))
    }
}

/// The identifiers of an [`Order`], in turn.
pub struct Identifiers<'a> {
    inner: AuthStream<'a>,
}

impl<'a> Identifiers<'a> {
    /// The identifier of the next authorization.
    pub async fn next(&mut self) -> Option<Result<AuthorizedIdentifier<'a>, Error>> {
        Some(self.inner.next().await?.map(|state| state.identifier()))
    }
}

struct AuthStream<'a> {
    remaining: slice::IterMut<'a, Authorization>,
    nonce: &'a mut Option<String>,
    account: &'a AccountInner,
}

impl<'a> AuthStream<'a> {
    async fn next(&mut self) -> Option<Result<&'a mut AuthorizationState, Error>> {
        let authorization = self.remaining.next()?;
        Some(match &mut authorization.state {
            Some(state) => Ok(state),
            slot @ None => self
                .account
                .get(self.nonce, &authorization.url)
                .await
                .map(|state| slot.insert(state)),
        })
    }
}

/// An authorization of an order (RFC 8555 section 7.1.4).
pub struct AuthorizationHandle<'a> {
    state: &'a mut AuthorizationState,
    nonce: &'a mut Option<String>,
    account: &'a AccountInner,
}

impl<'a> AuthorizationHandle<'a> {
    #[must_use]
    pub const fn status(&self) -> AuthorizationStatus {
        self.state.status
    }

    /// The challenge of the given type, if the server offers one.
    pub fn challenge(&'a mut self, r#type: &ChallengeType) -> Option<ChallengeHandle<'a>> {
        let challenge = self
            .state
            .challenges
            .iter()
            .find(|challenge| challenge.r#type == *r#type)?;
        Some(ChallengeHandle {
            identifier: self.state.identifier(),
            challenge,
            nonce: self.nonce,
            account: self.account,
        })
    }
}

/// A challenge of an authorization. Provision the response for its
/// [`key_authorization()`](Self::key_authorization), then call
/// [`set_ready()`](Self::set_ready).
pub struct ChallengeHandle<'a> {
    identifier: AuthorizedIdentifier<'a>,
    challenge: &'a Challenge,
    nonce: &'a mut Option<String>,
    account: &'a AccountInner,
}

impl ChallengeHandle<'_> {
    /// Tells the server to validate the challenge.
    ///
    /// # Errors
    ///
    /// Returns an error when the request fails or the server reports an error of the challenge.
    pub async fn set_ready(&mut self) -> Result<(), Error> {
        let response = self
            .account
            .post(Some(&Empty {}), self.nonce.take(), &self.challenge.url)
            .await?;

        *self.nonce = nonce_from_response(&response);
        Problem::check::<Challenge>(response)?
            .error
            .map_or_else(|| Ok(()), |problem| Err(Error::Api(problem)))
    }

    /// The token of the challenge.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.challenge.token
    }

    /// The token with the thumbprint of the account key (RFC 8555 section 8.1).
    #[must_use]
    pub fn key_authorization(&self) -> KeyAuthorization {
        KeyAuthorization(format!(
            "{}.{}",
            self.challenge.token,
            self.account.key_thumbprint()
        ))
    }

    #[must_use]
    pub const fn identifier(&self) -> &AuthorizedIdentifier<'_> {
        &self.identifier
    }
}

/// The key authorization of a challenge (RFC 8555 section 8.1).
pub struct KeyAuthorization(String);

impl KeyAuthorization {
    /// The response of an HTTP-01 challenge.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The SHA-256 digest, for TLS-ALPN-01 (RFC 8737 section 3).
    #[must_use]
    pub fn digest(&self) -> impl AsRef<[u8]> + use<> {
        digest(&SHA256, self.0.as_bytes())
    }

    /// The base64url encoded digest, the response of a DNS-01 challenge.
    #[must_use]
    pub fn dns_value(&self) -> String {
        BASE64_URL_SAFE_NO_PAD.encode(self.digest())
    }
}

impl fmt::Debug for KeyAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("KeyAuthorization").finish_non_exhaustive()
    }
}

/// When to ask for the state of an order again.
struct PollSchedule {
    delay: Duration,
    deadline: Instant,
}

impl PollSchedule {
    fn new() -> Self {
        Self {
            delay: Duration::from_millis(250),
            deadline: Instant::now() + Duration::from_secs(30),
        }
    }

    /// Waits for the next request, or breaks when there is no time for one. `retry_after` is what
    /// the server said.
    async fn wait(&mut self, retry_after: Option<SystemTime>) -> ControlFlow<()> {
        let now = Instant::now();
        let remaining = self.deadline.saturating_duration_since(now);
        if let Some(delay) =
            retry_after.and_then(|time| time.duration_since(SystemTime::now()).ok())
        {
            if delay > remaining {
                return ControlFlow::Break(());
            }
            sleep(delay).await;
            return ControlFlow::Continue(());
        }

        if remaining.is_zero() {
            return ControlFlow::Break(());
        }
        // The last request is at the deadline.
        sleep(self.delay.min(remaining)).await;
        self.delay = self.delay.saturating_mul(2);
        ControlFlow::Continue(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // https://datatracker.ietf.org/doc/html/rfc8555#section-7.4
    #[test]
    fn order() {
        const ORDER: &str = r#"{
          "status": "pending",
          "expires": "2016-01-05T14:09:07.99Z",

          "notBefore": "2016-01-01T00:00:00Z",
          "notAfter": "2016-01-08T00:00:00Z",

          "identifiers": [
            { "type": "dns", "value": "www.example.org" },
            { "type": "dns", "value": "example.org" }
          ],

          "authorizations": [
            "https://example.com/acme/authz/PAniVnsZcis",
            "https://example.com/acme/authz/r4HqLzrSrpI"
          ],

          "finalize": "https://example.com/acme/order/TOlocE8rfgo/finalize"
        }"#;

        let order = serde_json::from_str::<OrderState>(ORDER).unwrap();
        assert_eq!(order.status, OrderStatus::Pending);
        assert_eq!(order.authorizations.len(), 2);
        assert_eq!(
            order.finalize,
            "https://example.com/acme/order/TOlocE8rfgo/finalize"
        );
    }

    // https://datatracker.ietf.org/doc/html/rfc8555#section-7.5.1
    #[test]
    fn authorization() {
        const AUTHORIZATION: &str = r#"{
          "status": "valid",
          "expires": "2018-09-09T14:09:01.13Z",

          "identifier": {
            "type": "dns",
            "value": "www.example.org"
          },

          "challenges": [
            {
              "type": "http-01",
              "url": "https://example.com/acme/chall/prV_B7yEyA4",
              "status": "valid",
              "validated": "2014-12-01T12:05:13.72Z",
              "token": "IlirfxKKXAsHtmzK29Pj8A"
            }
          ]
        }"#;

        let authorization = serde_json::from_str::<AuthorizationState>(AUTHORIZATION).unwrap();
        assert_eq!(authorization.status, AuthorizationStatus::Valid);
        assert_eq!(
            authorization.identifier,
            Identifier::Dns("www.example.org".into())
        );
        assert_eq!(authorization.challenges.len(), 1);
    }

    // https://datatracker.ietf.org/doc/html/rfc8555#section-8.4
    #[test]
    fn challenge() {
        const CHALLENGE: &str = r#"{
          "type": "dns-01",
          "url": "https://example.com/acme/chall/Rg5dV14Gh1Q",
          "status": "pending",
          "token": "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA"
        }"#;

        let challenge = serde_json::from_str::<Challenge>(CHALLENGE).unwrap();
        assert_eq!(challenge.r#type, ChallengeType::Dns01);
        assert_eq!(challenge.url, "https://example.com/acme/chall/Rg5dV14Gh1Q");
        assert_eq!(
            challenge.token,
            "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA"
        );
    }

    // https://www.rfc-editor.org/rfc/rfc9773.html#section-4.1
    #[test]
    fn certificate_identifier() {
        const ORDER: &str = r#"{
          "status": "pending",
          "expires": "2016-01-05T14:09:07.99Z",

          "notBefore": "2016-01-01T00:00:00Z",
          "notAfter": "2016-01-08T00:00:00Z",

          "identifiers": [
            { "type": "dns", "value": "www.example.org" },
            { "type": "dns", "value": "example.org" }
          ],

          "authorizations": [
            "https://example.com/acme/authz/PAniVnsZcis",
            "https://example.com/acme/authz/r4HqLzrSrpI"
          ],

          "finalize": "https://example.com/acme/order/TOlocE8rfgo/finalize",

          "replaces": "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
        }"#;

        let order = serde_json::from_str::<OrderState>(ORDER).unwrap();
        let cert_id = order.replaces.unwrap();
        let serialized = serde_json::to_string(&cert_id).unwrap();
        assert_eq!(serialized, r#""aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE""#);
    }

    // Requirement: an order is polled for 30 seconds, after delays that double.
    #[tokio::test(start_paused = true)]
    async fn polls_until_the_timeout() {
        let start = Instant::now();
        let mut schedule = PollSchedule::new();
        let mut requests = Vec::new();
        while schedule.wait(None).await.is_continue() {
            requests.push(start.elapsed().as_millis());
        }
        assert_eq!(requests, [250, 750, 1750, 3750, 7750, 15750, 30000]);
    }

    // Requirement: a server that asks for more time than is left ends the polling at once.
    #[tokio::test(start_paused = true)]
    async fn a_late_retry_after_ends_the_polling() {
        let start = Instant::now();
        let later = SystemTime::now() + Duration::from_mins(1);
        assert!(PollSchedule::new().wait(Some(later)).await.is_break());
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}
