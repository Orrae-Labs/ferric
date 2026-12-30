use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use hyper::Request;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use instant_acme::{
    Account, BodyWrapper, BytesResponse, ExternalAccountKey, HttpClient, NewAccount,
};
use rustls::ClientConfig;

use crate::config::AcmeConfig;
use crate::emit_log;

#[derive(serde::Deserialize)]
struct CachedAccountId {
    id: String,
}

/// Cached credentials for `account_cache_key`, unless they're for the account `stale_id`.
pub(super) async fn cached_credentials_unless(
    config: &AcmeConfig,
    account_cache_key: &str,
    stale_id: &str,
    event_sink: &Arc<ferric_observability::CompositeEventSink>,
) -> std::io::Result<Option<instant_acme::AccountCredentials>> {
    let cache = &config.account_cache;
    match cache
        .get_json::<CachedAccountId>(account_cache_key, "account", event_sink)
        .await?
    {
        Some(cached) if cached.id != stale_id => {
            cache
                .get_json(account_cache_key, "account", event_sink)
                .await
        }
        Some(_) | None => Ok(None),
    }
}

/// The ACME directory and the details a new account is registered with.
pub(super) struct AccountRequest<'a> {
    /// ACME directory URL.
    pub(super) directory: &'a str,
    /// Contact URIs (e.g. `mailto:`).
    pub(super) contact: &'a [String],
    /// External account binding key, if the CA requires one.
    pub(super) eab_key: Option<&'a Arc<ExternalAccountKey>>,
    /// ACME profile name, reported in the log.
    pub(super) profile: Option<&'a str>,
}

/// Creates a new ACME account and caches it.
pub(super) async fn create_new_account(
    config: &AcmeConfig,
    request: AccountRequest<'_>,
    builder: instant_acme::AccountBuilder,
    account_cache_key: &str,
    event_sink: &Arc<ferric_observability::CompositeEventSink>,
) -> Result<Account, Box<dyn std::error::Error + Send + Sync>> {
    let AccountRequest {
        directory,
        contact,
        eab_key,
        profile,
    } = request;
    let contact_refs: Vec<&str> = contact.iter().map(std::string::String::as_str).collect();
    let (account, credentials) = builder
        .create(
            &NewAccount {
                contact: &contact_refs,
                // RFC 8555 section 7.3 asks clients for user interaction here. The
                // documentation says that configuring the ACME provider is this
                // agreement, so there is no separate directive for it.
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory.to_string(),
            eab_key.map(std::convert::AsRef::as_ref),
        )
        .await?;

    if let Err(err) = config
        .account_cache
        .set(account_cache_key, serde_json::to_vec(&credentials)?)
        .await
    {
        emit_log(
            event_sink,
            ferric_observability::LogLevel::Warn,
            "ACME account cache save failed",
            &format!("Failed to save ACME account cache: {err}"),
            "ferric-tls-acme",
            vec![(
                "error.message",
                ferric_observability::LogAttributeValue::String(err.to_string()),
            )],
        );
    }

    let contact = contact
        .first()
        .map_or("none", std::string::String::as_str)
        .to_string();
    emit_log(
        event_sink,
        ferric_observability::LogLevel::Info,
        "ACME account created",
        &format!("ACME account created for directory {directory}, contact: {contact}"),
        "ferric-tls-acme",
        vec![
            (
                "ferric.acme.directory",
                ferric_observability::LogAttributeValue::String(directory.to_string()),
            ),
            (
                "ferric.acme.contact",
                ferric_observability::LogAttributeValue::String(contact),
            ),
            (
                "ferric.acme.profile",
                ferric_observability::LogAttributeValue::String(
                    profile.map_or(String::new(), std::string::ToString::to_string),
                ),
            ),
        ],
    );

    Ok(account)
}

/// HTTPS client wrapper for instant-acme's `HttpClient` trait.
pub(super) struct HttpsClientForAcme(
    HyperClient<hyper_rustls::HttpsConnector<HttpConnector>, BodyWrapper<Bytes>>,
);

impl HttpsClientForAcme {
    pub(crate) fn new(tls_config: ClientConfig) -> Self {
        Self(
            HyperClient::builder(TokioExecutor::new()).build(
                hyper_rustls::HttpsConnectorBuilder::new()
                    .with_tls_config(tls_config)
                    .https_or_http()
                    .enable_http1()
                    .enable_http2()
                    .build(),
            ),
        )
    }
}

impl HttpClient for HttpsClientForAcme {
    fn request(
        &self,
        req: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        HttpClient::request(&self.0, req)
    }
}
