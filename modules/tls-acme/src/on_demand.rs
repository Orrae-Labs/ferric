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

use tokio::sync::RwLock;

use crate::cache::{AcmeCache, get_hostname_cache_key};
use crate::challenge::ConfiguredChallenge;
use crate::config::{
    AcmeConfig, AcmeOnDemandConfigData, AcmeSharedHandles, AskEndpoint, build_rustls_client_config,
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
    let hostname_cache_key = get_hostname_cache_key(port, sni_hostname);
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

    let mut cached_domains = get_cached_domains(port, sni_hostname, Some(cache_path)).await?;
    if !cached_domains.iter().any(|d| d == domain) {
        cached_domains.push(domain.to_string());
        let data = serde_json::to_vec(&cached_domains)?;
        AcmeCache::File(cache_path.to_path_buf())
            .set(&hostname_cache_key, data)
            .await?;
    }

    guard.release().await;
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

/// Asks the on-demand approval endpoint whether a certificate may be issued
/// for `domain`. Returns `Ok(true)` when no endpoint is configured.
///
/// # Errors
///
/// Returns an error when the endpoint URL is invalid, the HTTPS client
/// configuration cannot be built, or the request fails or takes too long.
pub async fn check_ask_endpoint(
    domain: &str,
    ask: Option<&AskEndpoint>,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let Some(ask) = ask else {
        // No on-demand ask endpoint configured, allow issuance
        return Ok(true);
    };
    let on_demand_tls_ask_endpoint = ask.url.parse::<hyper::Uri>()?;
    let mut url_parts = on_demand_tls_ask_endpoint.into_parts();
    let path_and_query_str = url_parts.path_and_query.map_or_else(
        || format!("/?domain={}", urlencoding::encode(domain)),
        |path_and_query| {
            let query = path_and_query.query();
            let query = query.map_or_else(
                || format!("domain={}", urlencoding::encode(domain)),
                |query| format!("{}&domain={}", query, urlencoding::encode(domain)),
            );
            format!("{}?{}", path_and_query.path(), query)
        },
    );

    url_parts.path_and_query = Some(match path_and_query_str.parse() {
        Ok(parsed) => parsed,
        Err(err) => Err(anyhow::anyhow!(
            "Error while formatting the URL for on-demand TLS request: {err}"
        ))?,
    });

    let endpoint_url = match hyper::Uri::from_parts(url_parts) {
        Ok(parsed) => parsed,
        Err(err) => Err(anyhow::anyhow!(
            "Error while formatting the URL for on-demand TLS request: {err}"
        ))?,
    };

    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build::<_, http_body_util::Empty<hyper::body::Bytes>>(
        hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(build_rustls_client_config(ask.no_verification)?)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build(),
    );
    let mut request_builder = hyper::Request::builder()
        .method(hyper::Method::GET)
        .uri(endpoint_url);
    if let Some(auth) = ask.auth.as_deref() {
        request_builder = request_builder.header("Authorization", auth);
    }
    let request = request_builder.body(http_body_util::Empty::<hyper::body::Bytes>::new())?;
    let response =
        tokio::time::timeout(ferric_tls::on_demand::ASK_TIMEOUT, client.request(request)).await??;

    Ok(response.status().is_success())
}

#[cfg(test)]
mod tests {
    use super::*;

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
