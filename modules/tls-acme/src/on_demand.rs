//! On-demand ACME configuration and background task management.
//!
//! Handles lazy certificate issuance when a TLS handshake occurs for a
//! hostname that doesn't yet have a certificate.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ferric_tls::endpoint::AskEndpoint;
use tokio::sync::RwLock;

use crate::cache::{AcmeCache, get_hostname_cache_key};
use crate::challenge::ConfiguredChallenge;
use crate::config::{
    AcmeConfig, AcmeOnDemandConfigData, AcmeSharedHandles, build_rustls_client_config,
};
use crate::resolver::AcmeResolver;

/// Reads cached domains for an on-demand config.
///
/// # Errors
///
/// Returns an error when the hostname file exists but cannot be read or parsed.
pub async fn get_cached_domains(
    port: u16,
    sni_hostname: Option<&str>,
    cache_path: Option<&Path>,
) -> std::io::Result<Vec<String>> {
    let Some(cache_path) = cache_path else {
        return Ok(Vec::new());
    };
    let key = get_hostname_cache_key(port, sni_hostname);
    let Some(data) = AcmeCache::File(cache_path.to_path_buf()).get(&key).await? else {
        return Ok(Vec::new());
    };
    serde_json::from_slice(&data).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "the list of on-demand hostnames in \"{}\" is corrupt, repair or remove the \
                 file: {error}",
                cache_path.join(&key).display()
            ),
        )
    })
}

/// Adds a domain to the on-demand cache.
///
/// Uses the paired `lock_hostname_*` lockfile when file caching is used so
/// concurrent nodes appending different domains to the same `hostname_*` file
/// don't lose each other's updates. Re-reads under the lock and dedupes, so
/// retries and duplicate requests can't grow the file unboundedly.
///
/// # Errors
///
/// Returns an error when the lock cannot be taken, or when the domain list
/// cannot be read, parsed or written. The file then stays as it was, because a
/// new list would lose the domains in it.
pub async fn add_domain_to_cache(
    port: u16,
    sni_hostname: Option<&str>,
    cache_path: Option<&Path>,
    domain: &str,
    event_sink: &Arc<ferric_observability::CompositeEventSink>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let Some(cache_path) = cache_path else {
        return Ok(());
    };
    let lock_key = crate::cache::get_hostname_lock_key(port, sni_hostname);

    // Serialize read-modify-write across nodes sharing the cache.
    let guard = match crate::provision::dist_lock::acquire_with_timeout(
        cache_path,
        &lock_key,
        domain,
        "",
        std::time::Duration::from_secs(3),
        event_sink,
    )
    .await?
    {
        crate::provision::dist_lock::LockAcquisition::Acquired { guard, .. } => guard,
        crate::provision::dist_lock::LockAcquisition::TimedOut { .. } => {
            return Err("another server holds the lock of the list of on-demand hostnames".into());
        }
    };

    let result = append_domain(port, sni_hostname, cache_path, domain).await;
    guard.release().await;
    result
}

/// Appends `domain` to the hostname file, unless it is in there.
async fn append_domain(
    port: u16,
    sni_hostname: Option<&str>,
    cache_path: &Path,
    domain: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut domains = get_cached_domains(port, sni_hostname, Some(cache_path)).await?;
    if !domains.iter().any(|known| known == domain) {
        domains.push(domain.to_string());
        AcmeCache::File(cache_path.to_path_buf())
            .set(
                &get_hostname_cache_key(port, sni_hostname),
                serde_json::to_vec(&domains)?,
            )
            .await?;
    }
    Ok(())
}

/// The certificate cache directory of one on-demand hostname, a hashed
/// subdirectory of the shared `cache` directory.
fn per_host_certificate_cache_dir(base: &Path, port: u16, sni_hostname: &str) -> PathBuf {
    let append_hash = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        xxhash_rust::xxh3::xxh3_128(format!("{port}-{sni_hostname}").as_bytes()).to_be_bytes(),
    );
    base.join(append_hash)
}

/// Converts an `AcmeOnDemandConfigData` into an `AcmeConfig` for a specific hostname.
pub async fn convert_on_demand_config(
    data: &AcmeOnDemandConfigData,
    sni_hostname: String,
    shared: &AcmeSharedHandles,
) -> AcmeConfig {
    let AcmeSharedHandles {
        memory_account_cache: memory_acme_account_cache_data,
        tls_alpn_01_resolvers: tls_alpn_01_resolver_lock,
        http_01_resolvers: http_01_resolver_lock,
    } = shared;
    let (account_cache, certificate_cache) = data.cache_path.as_deref().map_or_else(
        || {
            (
                AcmeCache::Memory(memory_acme_account_cache_data.clone()),
                AcmeCache::Memory(Arc::new(RwLock::new(HashMap::new()))),
            )
        },
        |base| {
            (
                AcmeCache::File(base.to_path_buf()),
                AcmeCache::File(per_host_certificate_cache_dir(
                    base,
                    data.block.port,
                    &sni_hostname,
                )),
            )
        },
    );

    let certified_key_lock = Arc::new(RwLock::new(None));
    let tls_alpn_01_data_lock = Arc::new(RwLock::new(None));
    let http_01_data_lock = Arc::new(RwLock::new(None));

    // Register the resolver
    data.sni_resolver_lock.write().await.insert(
        sni_hostname.clone(),
        Arc::new(AcmeResolver::new(
            crate::resolver::AcmeResolverInner::Eager(certified_key_lock.clone()),
            None,
        )),
    );

    // Add challenge data locks to shared resolver lists
    match data.challenge_type {
        ConfiguredChallenge::TlsAlpn01 => {
            tls_alpn_01_resolver_lock
                .write()
                .await
                .push(tls_alpn_01_data_lock.clone());
        }
        ConfiguredChallenge::Http01 => {
            http_01_resolver_lock
                .write()
                .await
                .push(http_01_data_lock.clone());
        }
        ConfiguredChallenge::Dns01 => {}
    }

    AcmeConfig {
        rustls_client_config: data.rustls_client_config.clone(),
        domains: vec![sni_hostname],
        port: data.block.port,
        challenge_type: data.challenge_type,
        contact: data.contact.clone(),
        directory: data.directory.clone(),
        eab_key: data.eab_key.clone(),
        profile: data.profile.clone(),
        provider_list: data.provider_list.clone(),
        account_cache,
        certificate_cache,
        certified_key_lock,
        tls_alpn_01_data_lock,
        http_01_data_lock,
        dns_client: data.dns_client.clone(),
        account: None,
        save_paths: None,
        post_obtain_command: None,
        error_message: data.error_message.clone(),
        cert_key: data.cert_key,
        ocsp_handle: data.ocsp_handle.clone(),
        renewal: crate::provision::renewal::RenewalState::default(),
    }
}

/// The host block that an on-demand configuration belongs to. Each configuration
/// has its own, also when the name, address and port are the same, as with
/// a Unix socket and port 443.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OnDemandBlock {
    /// The hostname of the block, which can be a wildcard such as `*.example.com`.
    pub pattern: String,
    /// The local IP address that the block is limited to.
    pub ip: Option<IpAddr>,
    pub port: u16,
    /// Tells apart configurations that agree in everything else, so that a
    /// certificate goes to the resolver that asked for it.
    id: u64,
}

impl OnDemandBlock {
    /// Creates a block that is equal only to its clones.
    #[must_use]
    pub fn new(pattern: String, ip: Option<IpAddr>, port: u16) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);

        Self {
            pattern,
            ip,
            port,
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Names the block in the hostname cache, together with the port.
    #[must_use]
    pub fn cache_name(&self) -> Cow<'_, str> {
        self.ip.map_or_else(
            || Cow::Borrowed(self.pattern.as_str()),
            |ip| Cow::Owned(format!("{}@{ip}", self.pattern)),
        )
    }
}

/// A TLS handshake for `sni_hostname` that reached `block` and found no
/// certificate.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OnDemandRequest {
    pub sni_hostname: String,
    pub block: OnDemandBlock,
}

/// Simple hostname pattern matching.
/// Supports exact match and wildcard patterns (e.g. `*.example.com`).
#[must_use]
pub fn match_hostname(pattern: &str, hostname: &str) -> bool {
    if pattern == hostname {
        return true;
    }

    if let Some(suffix) = pattern.strip_prefix("*.")
        && let Some((_, rest)) = hostname.split_once('.')
    {
        return rest == suffix;
    }

    false
}

type HttpsClient = hyper_util::client::legacy::Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    http_body_util::Empty<hyper::body::Bytes>,
>;

/// The approval endpoint asked before an on-demand certificate is issued, with
/// the client for all requests to it.
pub struct AskClient {
    endpoint: AskEndpoint,
    client: HttpsClient,
}

impl AskClient {
    /// `no_verification` skips TLS certificate verification of the endpoint.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`build_rustls_client_config`].
    pub fn new(
        endpoint: AskEndpoint,
        no_verification: bool,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(build_rustls_client_config(no_verification)?)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build();
        let executor = hyper_util::rt::TokioExecutor::new();
        Ok(Self {
            endpoint,
            client: hyper_util::client::legacy::Client::builder(executor).build(connector),
        })
    }

    /// Asks whether a certificate may be issued for `domain`.
    ///
    /// # Errors
    ///
    /// Returns an error when the request fails or takes too long.
    pub async fn is_allowed(
        &self,
        domain: &str,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        let request = self.client.request(self.endpoint.request(domain)?);
        let response = tokio::time::timeout(ferric_tls::on_demand::ASK_TIMEOUT, request).await??;
        Ok(response.status().is_success())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[expect(
        clippy::redundant_pub_crate,
        reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
    )]
    pub(crate) fn ask_client(url: &str) -> AskClient {
        let config = ferric_core::config::ServerConfigurationBlock {
            directives: Arc::new(
                std::iter::once((
                    "on_demand_ask".to_string(),
                    vec![ferric_core::config::ServerConfigurationDirectiveEntry {
                        args: vec![ferric_core::config::ServerConfigurationValue::String(
                            url.to_string(),
                            None,
                        )],
                        ..Default::default()
                    }],
                ))
                .collect(),
            ),
            ..Default::default()
        };
        AskClient::new(AskEndpoint::from_config(&config).unwrap().unwrap(), false).unwrap()
    }

    #[test]
    fn test_match_hostname_exact() {
        assert!(match_hostname("example.com", "example.com"));
        assert!(!match_hostname("example.com", "www.example.com"));
    }

    // Requirement: a corrupt list of hostnames is not replaced, and neither is
    // one that another server is changing.
    #[tokio::test]
    async fn the_hostname_list_is_never_lost() {
        let dir = tempfile::tempdir().unwrap();
        let event_sink = Arc::new(ferric_observability::CompositeEventSink::new(vec![]));
        let add = |domain| add_domain_to_cache(443, None, Some(dir.path()), domain, &event_sink);
        let read = || get_cached_domains(443, None, Some(dir.path()));
        add("a.example.com").await.unwrap();
        add("b.example.com").await.unwrap();
        add("b.example.com").await.unwrap();
        assert_eq!(read().await.unwrap(), ["a.example.com", "b.example.com"]);

        let path = dir.path().join(get_hostname_cache_key(443, None));
        std::fs::write(&path, "[\"a.example.com").unwrap();
        assert!(add("c.example.com").await.is_err());
        let error = read().await.unwrap_err();
        assert!(error.to_string().contains(path.to_str().unwrap()));
        assert_eq!(std::fs::read(&path).unwrap(), b"[\"a.example.com");

        std::fs::write(&path, "[]").unwrap();
        let lock = dir
            .path()
            .join(crate::cache::get_hostname_lock_key(443, None));
        std::fs::write(&lock, "").unwrap();
        assert!(add("c.example.com").await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"[]");
        std::fs::remove_file(&lock).unwrap();
        add("c.example.com").await.unwrap();
        assert_eq!(read().await.unwrap(), ["c.example.com"]);
    }

    #[test]
    fn test_match_hostname_wildcard() {
        assert!(match_hostname("*.example.com", "www.example.com"));
        assert!(match_hostname("*.example.com", "api.example.com"));
        assert!(!match_hostname("*.example.com", "example.com"));
        assert!(!match_hostname("*.example.com", "www.sub.example.com"));
    }
}
