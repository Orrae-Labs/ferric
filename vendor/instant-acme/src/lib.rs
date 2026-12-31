//! Async pure-Rust ACME (RFC 8555) client.

#![forbid(unsafe_code)]

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_TYPE, RETRY_AFTER, USER_AGENT};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use httpdate::HttpDate;
use hyper_util::client::legacy::connect::Connect;
use hyper_util::client::legacy::Client as HyperClient;
use serde::Serialize;

mod account;
use account::Key;
pub use account::{Account, AccountBuilder, ExternalAccountKey};
mod link;
mod order;
pub use order::{
    AuthorizationHandle, Authorizations, CertificateFormat, ChallengeHandle, Identifiers,
    IssuedCertificate, KeyAuthorization, OptionalAlternate, Order, RetryPolicy,
};
mod types;
pub use types::{
    AccountCredentials, Authorization, AuthorizationState, AuthorizationStatus,
    AuthorizedIdentifier, CertificateIdentifier, Challenge, ChallengeType, Error, Identifier,
    NewAccount, NewOrder, OrderState, OrderStatus, Problem, RenewalInfo, Subproblem,
    SuggestedWindow,
};
use types::{Directory, JoseJson, Signer};

struct Client {
    http: Box<dyn HttpClient>,
    directory: Directory,
    directory_url: String,
}

impl Client {
    async fn new(directory_url: String, http: Box<dyn HttpClient>) -> Result<Self, Error> {
        let request = Request::builder()
            .uri(&directory_url)
            .header(USER_AGENT, CRATE_USER_AGENT)
            .body(Full::default())?;
        let rsp = http.request(request).await?;
        Ok(Self {
            http,
            directory: serde_json::from_slice(rsp.body())?,
            directory_url,
        })
    }

    async fn post(
        &self,
        payload: Option<&impl Serialize>,
        mut nonce: Option<String>,
        signer: &impl Signer,
        url: &str,
        accept: Option<&'static str>,
    ) -> Result<Response<Bytes>, Error> {
        let mut retries = 3;
        loop {
            let response = self
                .post_attempt(payload, nonce.clone(), signer, url, accept)
                .await?;
            if response.status() != StatusCode::BAD_REQUEST {
                return Ok(response);
            }
            let problem = serde_json::from_slice::<Problem>(response.body())?;
            if let Some("urn:ietf:params:acme:error:badNonce") = problem.r#type.as_deref() {
                retries -= 1;
                if retries != 0 {
                    // Retrieve the new nonce. If it isn't there (it
                    // should be, the spec requires it) then we will
                    // manually refresh a new one in `post_attempt`
                    // due to `nonce` being `None` but getting it from
                    // the response saves us making that request.
                    nonce = nonce_from_response(&response);
                    continue;
                }
            }

            return Ok(response);
        }
    }

    async fn post_attempt(
        &self,
        payload: Option<&impl Serialize>,
        nonce: Option<String>,
        signer: &impl Signer,
        url: &str,
        accept: Option<&'static str>,
    ) -> Result<Response<Bytes>, Error> {
        let nonce = self.nonce(nonce).await?;
        let body = JoseJson::new(payload, signer.header(Some(&nonce), url), signer)?;
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(url)
            .header(USER_AGENT, CRATE_USER_AGENT)
            .header(CONTENT_TYPE, JOSE_JSON);
        if let Some(accept) = accept {
            request = request.header(ACCEPT, accept);
        }
        let request = request.body(Full::from(serde_json::to_vec(&body)?))?;

        self.http.request(request).await
    }

    async fn nonce(&self, nonce: Option<String>) -> Result<String, Error> {
        if let Some(nonce) = nonce {
            return Ok(nonce);
        }

        let request = Request::builder()
            .method(Method::HEAD)
            .uri(&self.directory.new_nonce)
            .header(USER_AGENT, CRATE_USER_AGENT)
            .body(Full::default())?;

        let rsp = self.http.request(request).await?;
        // https://datatracker.ietf.org/doc/html/rfc8555#section-7.2
        // "The server's response MUST include a Replay-Nonce header field containing a fresh
        // nonce and SHOULD have status code 200 (OK)."
        if rsp.status() != StatusCode::OK {
            return Err("error response from newNonce resource".into());
        }

        match nonce_from_response(&rsp) {
            Some(nonce) => Ok(nonce),
            None => Err("no nonce found in newNonce response".into()),
        }
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("client", &"..")
            .field("directory", &self.directory)
            .finish()
    }
}

fn nonce_from_response(rsp: &Response<Bytes>) -> Option<String> {
    rsp.headers()
        .get(REPLAY_NONCE)
        .and_then(|hv| String::from_utf8(hv.as_ref().to_vec()).ok())
}

/// Parse the `Retry-After` header from the response
///
/// <https://httpwg.org/specs/rfc9110.html#field.retry-after>
///
/// # Syntax
///
/// Retry-After = HTTP-date / delay-seconds
/// delay-seconds  = 1*DIGIT
fn retry_after(rsp: &Response<Bytes>) -> Option<SystemTime> {
    let value = rsp.headers().get(RETRY_AFTER)?.to_str().ok()?.trim();
    if value.is_empty() {
        return None;
    }

    Some(match u64::from_str(value) {
        // `delay-seconds` is a number of seconds to wait
        Ok(secs) => SystemTime::now() + Duration::from_secs(secs.min(MAX_RETRY_AFTER_SECS)),
        // `HTTP-date` looks like `Fri, 31 Dec 1999 23:59:59 GMT`
        Err(_) => SystemTime::from(HttpDate::from_str(value).ok()?),
    })
}

/// Sends a request and collects the response
trait HttpClient: Send + Sync + 'static {
    fn request(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<Response<Bytes>, Error>> + Send>>;
}

impl<C: Connect + Clone + Send + Sync + 'static> HttpClient for HyperClient<C, Full<Bytes>> {
    fn request(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<Response<Bytes>, Error>> + Send>> {
        let response = self.request(request);
        Box::pin(async move {
            let (parts, body) = response
                .await
                .map_err(|error| Error::Other(Box::new(error)))?
                .into_parts();
            let body = body
                .collect()
                .await
                .map_err(|error| Error::Other(Box::new(error)))?;
            Ok(Response::from_parts(parts, body.to_bytes()))
        })
    }
}

mod crypto {
    pub(crate) use aws_lc_rs::digest::{digest, Digest, SHA256};
    pub(crate) use aws_lc_rs::hmac;
    pub(crate) use aws_lc_rs::rand::SystemRandom;
    pub(crate) use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    pub(crate) use aws_lc_rs::signature::{KeyPair, Signature};

    use super::Error;

    pub(crate) fn p256_key_pair_from_pkcs8(pkcs8: &[u8]) -> Result<EcdsaKeyPair, Error> {
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8)
            .map_err(|_| Error::KeyRejected)
    }
}

const CRATE_USER_AGENT: &str = concat!("instant-acme/", env!("CARGO_PKG_VERSION"));
const JOSE_JSON: &str = "application/jose+json";
const REPLAY_NONCE: &str = "Replay-Nonce";

/// Longest delay of a `Retry-After` header in seconds. An order ends long before it, and the
/// renewal information is fetched once a day at least. A longer delay could also be out of the
/// range of the clock.
const MAX_RETRY_AFTER_SECS: u64 = 24 * 60 * 60;

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement (RFC 9110 section 10.2.3): Retry-After is a date or any number of seconds. A
    // number that no clock can hold is a long delay, of at most a day.
    #[test]
    fn a_huge_retry_after_is_limited() {
        for (value, seconds) in [
            ("18446744073709551615", 86400),
            (" 86401 ", 86400),
            ("86400", 86400),
            ("0", 0),
        ] {
            let response = Response::builder()
                .header(RETRY_AFTER, value)
                .body(Bytes::new())
                .unwrap();
            let before = SystemTime::now();
            let time = retry_after(&response).unwrap();
            let after = SystemTime::now();
            let delay = Duration::from_secs(seconds);
            assert!(before + delay <= time && time <= after + delay, "{value}");
        }
    }
}
