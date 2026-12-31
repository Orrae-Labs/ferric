use std::sync::Arc;
use std::time::{Duration, SystemTime};

use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Signature};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine};
use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_TYPE, LOCATION, USER_AGENT};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::Connect;
use rustls_pki_types::PrivatePkcs8KeyDer;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::types::{CertificateIdentifier, NewAccount, NewOrder, Problem, RenewalInfo};
use crate::{CRATE_USER_AGENT, Error, HttpClient, nonce_from_response, retry_after};

mod jose;
use jose::{Empty, JoseJson, Jwk, KeyOrKeyId, Signer, SigningAlgorithm};
mod order;
pub use order::{
    AuthorizationHandle, Authorizations, CertificateFormat, ChallengeHandle, Identifiers,
    IssuedCertificate, KeyAuthorization, OptionalAlternate, Order, OrderState, RetryPolicy,
};

const JOSE_JSON: &str = "application/jose+json";

/// An ACME account (RFC 8555 section 7.1.2), cheap to clone.
#[derive(Clone)]
pub struct Account {
    inner: Arc<AccountInner>,
}

impl Account {
    /// A builder for an account that sends its requests with `client`.
    #[must_use]
    pub fn builder<C: Connect + Clone + Send + Sync + 'static>(
        client: HyperClient<C, Full<Bytes>>,
    ) -> AccountBuilder {
        AccountBuilder {
            http: Box::new(client),
        }
    }

    /// Places an order.
    ///
    /// # Errors
    ///
    /// Returns an error when the request fails or the server refuses the order, when the order
    /// replaces a certificate and the server has no renewal information or does not name that
    /// certificate in its response, and when the response has no order URL.
    pub async fn new_order(&self, order: &NewOrder<'_>) -> Result<Order, Error> {
        if order.replaces.is_some() && self.inner.client.directory.renewal_info.is_none() {
            return Err(Error::Unsupported("ACME renewal information (ARI)"));
        }

        let response = self
            .inner
            .post(Some(order), None, &self.inner.client.directory.new_order)
            .await?;

        let nonce = nonce_from_response(&response);
        let url = location(&response);
        // A problem in the response says more than a missing header or field does.
        let state = Problem::check::<OrderState>(response)?;

        // RFC 9773 section 5: a server that accepts `replaces` has it in its response.
        if order.replaces.is_some() && order.replaces != state.replaces {
            return Err(Error::Other(
                format!(
                    "replaces field mismatch: expected {expected:?}, found {found:?}",
                    expected = order.replaces,
                    found = state.replaces,
                )
                .into(),
            ));
        }

        Ok(Order::new(
            Arc::clone(&self.inner),
            url.ok_or("no order URL found")?,
            nonce,
            state,
        ))
    }

    /// Fetches the certificate at an [`optional_alternate`][crate::IssuedCertificate] URL. The CA
    /// can take longer to issue it than the certificate of the order.
    ///
    /// # Errors
    ///
    /// Returns an error when the request fails, the server refuses it, or the certificate is not
    /// UTF-8.
    pub async fn optional_alternate(&self, url: &str) -> Result<OptionalAlternate, Error> {
        let accept = CertificateFormat::ChainWithProperties.accept();
        let response = self
            .inner
            .post_accepting(None::<&Empty>, None, url, accept)
            .await?;
        if response.status() == StatusCode::ACCEPTED {
            return Ok(OptionalAlternate::Pending {
                retry_after: retry_after(&response),
            });
        }
        let body = Problem::from_response(response)?;
        String::from_utf8(body.to_vec())
            .map(OptionalAlternate::Available)
            .map_err(|_| "unable to decode certificate as UTF-8".into())
    }

    /// Fetches the renewal information of a certificate (RFC 9773 section 4), with the delay
    /// after which the server wants to be asked again.
    ///
    /// # Errors
    ///
    /// Returns an error when the server has no renewal information, the request fails, the server
    /// refuses it, or the response has no `Retry-After`.
    pub async fn renewal_info(
        &self,
        certificate_id: &CertificateIdentifier,
    ) -> Result<(RenewalInfo, Duration), Error> {
        let Some(renewal_info_url) = self.inner.client.directory.renewal_info.as_deref() else {
            return Err(Error::Unsupported("ACME renewal information (ARI)"));
        };

        // A plain GET: this resource needs no nonce and no signature.
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("{renewal_info_url}/{certificate_id}"))
            .header(USER_AGENT, CRATE_USER_AGENT)
            .body(Full::default())?;

        let response = self.inner.client.http.request(request).await?;
        let Some(retry_after) = retry_after(&response) else {
            return Err(Error::Str("missing Retry-After header"));
        };

        let delay = retry_after
            .duration_since(SystemTime::now())
            .unwrap_or(Duration::ZERO);

        Ok((Problem::check::<RenewalInfo>(response)?, delay))
    }

    /// The account URL.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.inner.id
    }
}

fn location(response: &Response<Bytes>) -> Option<String> {
    response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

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
        let response = http.request(request).await?;
        Ok(Self {
            directory: serde_json::from_slice(response.body())?,
            http,
            directory_url,
        })
    }

    /// Sends a signed request, again with a new nonce when the server refuses the nonce.
    async fn post(
        &self,
        payload: Option<&(impl Serialize + Sync)>,
        mut nonce: Option<String>,
        signer: &impl Signer,
        url: &str,
        accept: Option<&'static str>,
    ) -> Result<Response<Bytes>, Error> {
        let mut attempts_left = 3_u8;
        loop {
            let response = self
                .post_attempt(payload, nonce.take(), signer, url, accept)
                .await?;
            attempts_left = attempts_left.saturating_sub(1);
            if attempts_left == 0 || !is_bad_nonce(&response)? {
                return Ok(response);
            }
            // The response should have the next nonce, which saves a request for one.
            nonce = nonce_from_response(&response);
        }
    }

    async fn post_attempt(
        &self,
        payload: Option<&(impl Serialize + Sync)>,
        nonce: Option<String>,
        signer: &impl Signer,
        url: &str,
        accept: Option<&'static str>,
    ) -> Result<Response<Bytes>, Error> {
        let nonce = match nonce {
            Some(nonce) => nonce,
            None => self.new_nonce().await?,
        };
        let body = JoseJson::new(payload, signer, Some(&nonce), url)?;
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

    async fn new_nonce(&self) -> Result<String, Error> {
        let request = Request::builder()
            .method(Method::HEAD)
            .uri(&self.directory.new_nonce)
            .header(USER_AGENT, CRATE_USER_AGENT)
            .body(Full::default())?;

        let response = self.http.request(request).await?;
        // RFC 8555 section 7.2: the response has a fresh nonce and should have status 200.
        if response.status() != StatusCode::OK {
            return Err("error response from newNonce resource".into());
        }

        nonce_from_response(&response).ok_or_else(|| "no nonce found in newNonce response".into())
    }
}

fn is_bad_nonce(response: &Response<Bytes>) -> Result<bool, Error> {
    if response.status() != StatusCode::BAD_REQUEST {
        return Ok(false);
    }
    let problem = serde_json::from_slice::<Problem>(response.body())?;
    Ok(problem.r#type.as_deref() == Some("urn:ietf:params:acme:error:badNonce"))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
    /// Renewal information (RFC 9773).
    renewal_info: Option<String>,
}

struct AccountInner {
    client: Client,
    key: Key,
    id: String,
}

impl AccountInner {
    fn key_thumbprint(&self) -> &str {
        &self.key.thumbprint
    }

    async fn get<T: DeserializeOwned>(
        &self,
        nonce: &mut Option<String>,
        url: &str,
    ) -> Result<T, Error> {
        let response = self.post(None::<&Empty>, nonce.take(), url).await?;
        *nonce = nonce_from_response(&response);
        Problem::check(response)
    }

    async fn post(
        &self,
        payload: Option<&(impl Serialize + Sync)>,
        nonce: Option<String>,
        url: &str,
    ) -> Result<Response<Bytes>, Error> {
        self.post_accepting(payload, nonce, url, None).await
    }

    async fn post_accepting(
        &self,
        payload: Option<&(impl Serialize + Sync)>,
        nonce: Option<String>,
        url: &str,
        accept: Option<&'static str>,
    ) -> Result<Response<Bytes>, Error> {
        self.client.post(payload, nonce, self, url, accept).await
    }
}

impl Signer for AccountInner {
    type Signature = Signature;

    fn algorithm(&self) -> SigningAlgorithm {
        self.key.algorithm()
    }

    fn key_or_id(&self) -> KeyOrKeyId<'_> {
        KeyOrKeyId::KeyId(&self.id)
    }

    fn sign(&self, payload: &[u8]) -> Result<Self::Signature, Error> {
        self.key.sign(payload)
    }
}

/// The stored form of an account: its URL, its private key and the URL of its directory.
#[must_use]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccountCredentials {
    id: String,
    /// Stored in DER, serialized as base64
    #[serde(with = "pkcs8_serde")]
    key_pkcs8: PrivatePkcs8KeyDer<'static>,
    directory: String,
}

mod pkcs8_serde {
    use std::fmt;

    use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine};
    use rustls_pki_types::PrivatePkcs8KeyDer;
    use serde::{Deserializer, Serializer, de};

    pub(super) fn serialize<S: Serializer>(
        key_pkcs8: &PrivatePkcs8KeyDer<'_>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let encoded = BASE64_URL_SAFE_NO_PAD.encode(key_pkcs8.secret_pkcs8_der());
        serializer.serialize_str(&encoded)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<PrivatePkcs8KeyDer<'static>, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = PrivatePkcs8KeyDer<'static>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a base64-encoded PKCS#8 private key")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                match BASE64_URL_SAFE_NO_PAD.decode(v) {
                    Ok(bytes) => Ok(PrivatePkcs8KeyDer::from(bytes)),
                    Err(err) => Err(de::Error::custom(err)),
                }
            }
        }

        deserializer.deserialize_str(Visitor)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NewAccountPayload<'a> {
    #[serde(flatten)]
    new_account: &'a NewAccount<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    external_account_binding: Option<JoseJson>,
}

/// Builds an [`Account`], see [`Account::builder()`].
pub struct AccountBuilder {
    http: Box<dyn HttpClient>,
}

impl AccountBuilder {
    /// Restores an account from its stored credentials.
    ///
    /// # Errors
    ///
    /// Returns an error when the key of the credentials is unusable or the directory cannot be
    /// fetched.
    pub async fn restore(self, credentials: &AccountCredentials) -> Result<Account, Error> {
        let key = Key::from_pkcs8_der(&credentials.key_pkcs8)?;
        let client = Client::new(credentials.directory.clone(), self.http).await?;
        Ok(Account {
            inner: Arc::new(AccountInner {
                client,
                key,
                id: credentials.id.clone(),
            }),
        })
    }

    /// Registers an account with a new key. Store the returned credentials to
    /// [restore](Self::restore) the account later.
    ///
    /// # Errors
    ///
    /// Returns an error when the key cannot be generated, the request fails, the server refuses
    /// the account, or the response has no account URL.
    pub async fn create(
        self,
        account: &NewAccount<'_>,
        directory_url: String,
        external_account: Option<&ExternalAccountKey>,
    ) -> Result<(Account, AccountCredentials), Error> {
        let (key, key_pkcs8) = Key::generate()?;
        let client = Client::new(directory_url, self.http).await?;

        let payload = NewAccountPayload {
            new_account: account,
            external_account_binding: external_account
                .map(|external| {
                    JoseJson::new(
                        Some(&key.jwk),
                        external,
                        None,
                        &client.directory.new_account,
                    )
                })
                .transpose()?,
        };

        let response = client
            .post(
                Some(&payload),
                None,
                &key,
                &client.directory.new_account,
                None,
            )
            .await?;

        let url = location(&response);
        Problem::from_response(response)?;
        let id = url.ok_or("failed to get account URL")?;
        let credentials = AccountCredentials {
            id: id.clone(),
            key_pkcs8,
            directory: client.directory_url.clone(),
        };
        let inner = Arc::new(AccountInner { client, key, id });

        Ok((Account { inner }, credentials))
    }
}

/// The private key of an account.
struct Key {
    pair: EcdsaKeyPair,
    jwk: Jwk,
    thumbprint: String,
}

impl Key {
    fn generate() -> Result<(Self, PrivatePkcs8KeyDer<'static>), Error> {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .map_err(|_| Error::Crypto)?;
        let pkcs8 = PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec());
        Ok((Self::from_pkcs8_der(&pkcs8)?, pkcs8))
    }

    fn from_pkcs8_der(pkcs8: &PrivatePkcs8KeyDer<'_>) -> Result<Self, Error> {
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.secret_pkcs8_der())
                .map_err(|_| Error::KeyRejected)?;
        let jwk = Jwk::new(&pair)?;
        let thumbprint = BASE64_URL_SAFE_NO_PAD.encode(jwk.thumbprint_sha256()?);
        Ok(Self {
            pair,
            jwk,
            thumbprint,
        })
    }
}

impl Signer for Key {
    type Signature = Signature;

    fn algorithm(&self) -> SigningAlgorithm {
        SigningAlgorithm::Es256
    }

    fn key_or_id(&self) -> KeyOrKeyId<'_> {
        KeyOrKeyId::Key(&self.jwk)
    }

    fn sign(&self, payload: &[u8]) -> Result<Self::Signature, Error> {
        self.pair
            .sign(&SystemRandom::new(), payload)
            .map_err(|_| Error::Crypto)
    }
}

/// The HMAC key of an external account binding (RFC 8555 section 7.3.4).
pub struct ExternalAccountKey {
    id: String,
    key: hmac::Key,
}

impl ExternalAccountKey {
    /// `key_value` is the key itself, so decode it first if the CA gave it as base64.
    #[must_use]
    pub fn new(id: String, key_value: &[u8]) -> Self {
        Self {
            id,
            key: hmac::Key::new(hmac::HMAC_SHA256, key_value),
        }
    }
}

impl Signer for ExternalAccountKey {
    type Signature = hmac::Tag;

    fn algorithm(&self) -> SigningAlgorithm {
        SigningAlgorithm::Hs256
    }

    fn key_or_id(&self) -> KeyOrKeyId<'_> {
        KeyOrKeyId::KeyId(&self.id)
    }

    fn sign(&self, payload: &[u8]) -> Result<Self::Signature, Error> {
        Ok(hmac::sign(&self.key, payload))
    }
}
