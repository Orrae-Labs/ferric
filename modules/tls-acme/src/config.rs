//! ACME configuration types and parsing from `ServerConfigurationBlock`.
//!
//! Two modes are supported:
//! - **Eager** (`AcmeConfig`): Certificates are obtained at startup for known domains.
//! - **On-demand** (`AcmeOnDemandConfig`): Certificates are obtained lazily on first TLS handshake.
//!
//! A `fallback` block may be specified to provide alternative ACME directories
//! for retrying when the primary provider fails.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine;
use ferric_core::config::ServerConfigurationBlock;
use ferric_dns::DnsClient;
use instant_acme::ExternalAccountKey;
use rustls::ClientConfig;
use tokio::sync::RwLock;

use crate::cache::{AcmeCache, MemoryCache};
use crate::challenge::{ConfiguredChallenge, Http01DataLock, TlsAlpn01DataLock};
use crate::on_demand::OnDemandBlock;
use crate::provision::renewal::RenewalState;
use crate::resolver::{OcspHandle, get_ocsp_handle_if_enabled};

const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// Shared type for SNI resolver locks used in on-demand mode.
pub type SniResolverLock =
    Arc<RwLock<std::collections::HashMap<String, Arc<dyn rustls::server::ResolvesServerCert>>>>;

/// Shared state that parsed ACME configurations register their resolvers and
/// challenge data into.
#[derive(Clone)]
pub struct AcmeSharedHandles {
    /// In-memory ACME account cache, used when no file cache is configured.
    pub memory_account_cache: MemoryCache,
    /// Shared TLS-ALPN-01 challenge data locks.
    pub tls_alpn_01_resolvers: Arc<RwLock<Vec<TlsAlpn01DataLock>>>,
    /// Shared HTTP-01 challenge data locks.
    pub http_01_resolvers: Arc<RwLock<Vec<Http01DataLock>>>,
}

/// A single ACME provider configuration (directory + optional parameters).
#[derive(Clone)]
pub struct AcmeProviderConfig {
    /// ACME directory URL.
    pub directory: String,
    /// Contact information for the ACME account.
    pub contact: Vec<String>,
    /// Optional EAB key.
    pub eab_key: Option<Arc<ExternalAccountKey>>,
    /// Optional ACME profile name.
    pub profile: Option<String>,
}

impl AcmeProviderConfig {
    /// Builds a provider config from a configuration block.
    #[must_use]
    pub fn from_block(block: &ServerConfigurationBlock) -> Self {
        let directory = resolve_directory(block);
        let contact = last_value(block, "contact").map_or_default(|c| vec![format!("mailto:{c}")]);
        let eab_key = parse_eab(block);
        let profile = last_value(block, "profile");

        Self {
            directory,
            contact,
            eab_key,
            profile,
        }
    }
}

/// List of ACME providers with fallback support.
#[derive(Clone)]
pub struct AcmeProviderList {
    /// The primary provider.
    pub primary: AcmeProviderConfig,
    /// Fallback providers.
    pub fallbacks: Vec<AcmeProviderConfig>,
}

impl AcmeProviderList {
    #[cfg(test)]
    pub(crate) fn empty() -> Self {
        Self {
            primary: AcmeProviderConfig {
                directory: "https://directory.placeholder.invalid".into(),
                contact: vec![],
                eab_key: None,
                profile: None,
            },
            fallbacks: Vec::new(),
        }
    }

    /// Builds a provider list from a configuration block.
    ///
    /// The primary provider is extracted from the enclosing `tls { }` block,
    /// and fallbacks are extracted from `fallback { ... }` blocks.
    #[must_use]
    pub fn from_block(config: &ServerConfigurationBlock) -> Self {
        let primary = AcmeProviderConfig::from_block(config);
        let fallbacks = config
            .directives
            .get("fallback")
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.children.as_ref())
            .map(AcmeProviderConfig::from_block)
            .collect();

        Self { primary, fallbacks }
    }
}

/// Eager ACME configuration for obtaining certificates at startup.
pub struct AcmeConfig {
    /// The Rustls client configuration for ACME communication.
    pub rustls_client_config: ClientConfig,
    /// The domains for which to request certificates.
    pub domains: Vec<String>,
    /// The port of the TLS listener the certificate is for.
    pub port: u16,
    pub challenge_type: ConfiguredChallenge,
    /// Contact information for the ACME account.
    pub contact: Vec<String>,
    /// ACME directory URL (set from the selected provider during provisioning).
    pub directory: String,
    /// Optional EAB key (set from the selected provider during provisioning).
    pub eab_key: Option<Arc<ExternalAccountKey>>,
    /// Optional ACME profile name (set from the selected provider during provisioning).
    pub profile: Option<String>,
    /// The list of ACME providers (primary + fallbacks).
    pub provider_list: Arc<RwLock<AcmeProviderList>>,
    /// Cache for ACME account data.
    pub account_cache: AcmeCache,
    /// Cache for ACME certificate data.
    pub certificate_cache: AcmeCache,
    /// Lock for the certified key (updated after certificate issuance).
    pub certified_key_lock: Arc<RwLock<Option<Arc<rustls::sign::CertifiedKey>>>>,
    /// Lock for TLS-ALPN-01 challenge data.
    pub tls_alpn_01_data_lock: TlsAlpn01DataLock,
    /// Lock for HTTP-01 challenge data.
    pub http_01_data_lock: Http01DataLock,
    /// DNS provider for DNS-01 challenges (if configured).
    pub dns_client: Option<Arc<dyn DnsClient>>,
    /// The ACME account (once loaded/created).
    pub account: Option<instant_acme::Account>,
    /// Paths to save the certificate and private key files.
    pub save_paths: Option<(PathBuf, PathBuf)>,
    /// Command to run after certificate issuance.
    pub post_obtain_command: Option<String>,
    pub error_message: Arc<parking_lot::RwLock<Option<String>>>,
    pub cert_key: CertKeySpec,
    /// Set when OCSP stapling is enabled.
    pub ocsp_handle: OcspHandle,
    pub renewal: RenewalState,
}

/// On-demand ACME configuration for lazy certificate issuance.
pub struct AcmeOnDemandConfig {
    /// The Rustls client configuration for ACME communication.
    pub rustls_client_config: ClientConfig,
    pub challenge_type: ConfiguredChallenge,
    /// Contact information for the ACME account.
    pub contact: Vec<String>,
    /// The list of ACME providers (primary + fallbacks).
    pub provider_list: Arc<RwLock<AcmeProviderList>>,
    /// Path to the cache directory for on-domain caching.
    pub cache_path: Option<PathBuf>,
    /// SNI resolvers of this block, populated by on-demand issuance.
    pub sni_resolver_lock: SniResolverLock,
    /// Lock for TLS-ALPN-01 resolvers (shared).
    pub tls_alpn_01_resolver_lock: Arc<RwLock<Vec<TlsAlpn01DataLock>>>,
    /// Lock for HTTP-01 resolvers (shared).
    pub http_01_resolver_lock: Arc<RwLock<Vec<Http01DataLock>>>,
    /// DNS provider for DNS-01 challenges.
    pub dns_client: Option<Arc<dyn DnsClient>>,
    /// The host block this config belongs to.
    pub block: OnDemandBlock,
    /// Optional endpoint to ask before issuing a certificate.
    pub on_demand_ask: Option<AskEndpoint>,
    pub error_message: Arc<parking_lot::RwLock<Option<String>>>,
    /// The profile for this provider.
    pub profile: Option<String>,
    pub cert_key: CertKeySpec,
    /// Set when OCSP stapling is enabled.
    pub ocsp_handle: OcspHandle,
}

/// A cloneable subset of on-demand config data used by the background task.
///
/// This struct contains only the data fields needed for on-demand config
/// conversion, excluding shared Arc locks and trait objects.
#[derive(Clone)]
pub struct AcmeOnDemandConfigData {
    /// The Rustls client configuration for ACME communication.
    pub rustls_client_config: ClientConfig,
    pub challenge_type: ConfiguredChallenge,
    /// Contact information for the ACME account.
    pub contact: Vec<String>,
    /// The list of ACME providers (primary + fallbacks).
    pub provider_list: Arc<RwLock<AcmeProviderList>>,
    /// Path to the cache directory for on-domain caching.
    pub cache_path: Option<PathBuf>,
    /// DNS provider for DNS-01 challenges.
    pub dns_client: Option<Arc<dyn DnsClient>>,
    /// The host block this config belongs to.
    pub block: OnDemandBlock,
    /// Certificates issued for this block, which serve only this block.
    pub sni_resolver_lock: SniResolverLock,
    /// The profile for this provider.
    pub profile: Option<String>,
    /// ACME directory URL (from the primary provider's data).
    pub directory: String,
    /// Optional EAB key (from the primary provider's data).
    pub eab_key: Option<Arc<ExternalAccountKey>>,
    /// Optional endpoint to ask before issuing a certificate.
    pub on_demand_ask: Option<AskEndpoint>,
    pub error_message: Arc<parking_lot::RwLock<Option<String>>>,
    pub cert_key: CertKeySpec,
    /// Set when OCSP stapling is enabled.
    pub ocsp_handle: OcspHandle,
}

/// The approval endpoint asked before an on-demand certificate is issued.
#[derive(Clone)]
pub struct AskEndpoint {
    pub url: String,
    /// Value of the `Authorization` header sent to the endpoint.
    pub auth: Option<String>,
    /// Skips TLS certificate verification of the endpoint.
    pub no_verification: bool,
}

// FIXME: `NonRsa` and `Rsa` take any rcgen algorithm, so `NonRsa` can hold
// an RSA algorithm and `Rsa` an ECDSA one with a key size. Only
// `parse_cert_key_spec` keeps them apart; closed RSA and non-RSA algorithm
// enums would make the type refuse them.
/// Key type and signature algorithm of issued certificates, from the
/// `key_algo` and `key_size` directives.
///
/// The variants without an explicit algorithm leave the algorithm out of the
/// certificate cache key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertKeySpec {
    /// Neither directive: ECDSA P-256 with SHA-256, the rcgen default.
    Default,
    /// `key_size` without `key_algo`: RSA with SHA-256.
    DefaultRsa(rcgen::RsaKeySize),
    /// A non-RSA `key_algo`, which takes no `key_size`.
    NonRsa(&'static rcgen::SignatureAlgorithm),
    /// An RSA `key_algo`, with the `key_size` if one is set.
    Rsa {
        algo: &'static rcgen::SignatureAlgorithm,
        key_size: Option<rcgen::RsaKeySize>,
    },
}

/// Why the `key_algo` and `key_size` directives do not form a [`CertKeySpec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertKeySpecError {
    UnsupportedAlgorithm,
    UnsupportedRsaKeySize,
    RsaKeySizeWithNonRsaAlgorithm,
}

impl CertKeySpecError {
    /// The directive the error is reported on.
    #[must_use]
    pub const fn directive(self) -> &'static str {
        match self {
            Self::UnsupportedAlgorithm => "key_algo",
            Self::UnsupportedRsaKeySize | Self::RsaKeySizeWithNonRsaAlgorithm => "key_size",
        }
    }
}

impl std::fmt::Display for CertKeySpecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::UnsupportedAlgorithm => "unsupported private key signature algorithm",
            Self::UnsupportedRsaKeySize => "unsupported RSA key size",
            Self::RsaKeySizeWithNonRsaAlgorithm => "RSA key sizes cannot be used with non-RSA keys",
        })
    }
}

impl std::error::Error for CertKeySpecError {}

impl AcmeOnDemandConfig {
    /// Extracts the cloneable data portion for use by the background task.
    #[must_use]
    pub fn clone_for_state(&self) -> AcmeOnDemandConfigData {
        let provider_list = self.provider_list.blocking_read();
        let profile = provider_list.primary.profile.clone();
        let directory = provider_list.primary.directory.clone();
        let eab_key = provider_list.primary.eab_key.clone();
        drop(provider_list);
        AcmeOnDemandConfigData {
            rustls_client_config: self.rustls_client_config.clone(),
            challenge_type: self.challenge_type,
            contact: self.contact.clone(),
            provider_list: self.provider_list.clone(),
            cache_path: self.cache_path.clone(),
            dns_client: self.dns_client.clone(),
            block: self.block.clone(),
            sni_resolver_lock: self.sni_resolver_lock.clone(),
            on_demand_ask: self.on_demand_ask.clone(),
            error_message: self.error_message.clone(),
            profile,
            directory,
            eab_key,
            cert_key: self.cert_key,
            ocsp_handle: self.ocsp_handle.clone(),
        }
    }

    /// Converts from a portable data config back to a full config with shared state.
    pub fn from_data_with_state(
        data: AcmeOnDemandConfigData,
        tls_alpn_01_resolver_lock: Arc<RwLock<Vec<TlsAlpn01DataLock>>>,
        http_01_resolver_lock: Arc<RwLock<Vec<Http01DataLock>>>,
    ) -> Self {
        Self {
            rustls_client_config: data.rustls_client_config,
            challenge_type: data.challenge_type,
            contact: data.contact,
            provider_list: data.provider_list,
            cache_path: data.cache_path,
            sni_resolver_lock: data.sni_resolver_lock,
            tls_alpn_01_resolver_lock,
            http_01_resolver_lock,
            dns_client: data.dns_client,
            block: data.block,
            on_demand_ask: data.on_demand_ask,
            error_message: data.error_message,
            profile: data.profile,
            cert_key: data.cert_key,
            ocsp_handle: data.ocsp_handle,
        }
    }
}

fn last_value(config: &ServerConfigurationBlock, name: &str) -> Option<String> {
    config
        .get_value(name)
        .and_then(|v| v.as_string_with_interpolations(&std::collections::HashMap::new()))
}

/// Resolves the ACME directory URL from config.
///
/// Supports both single-value and multi-value syntax:
/// - `directory "https://..."`
/// - `directory "https://..." "https://..."`
///
/// Defaults to Let's Encrypt Production.
#[must_use]
pub fn resolve_directory(config: &ServerConfigurationBlock) -> String {
    config
        .directives
        .get("directory")
        .and_then(|entries| entries.last())
        .and_then(|entry| entry.args.first())
        .and_then(|v| v.as_string_with_interpolations(&std::collections::HashMap::new()))
        .unwrap_or_else(|| LETS_ENCRYPT_PRODUCTION.to_string())
}

/// Parses the EAB key from configuration.
///
/// Expects: `eab "key-id" "hmac-base64"`
#[must_use]
pub fn parse_eab(config: &ServerConfigurationBlock) -> Option<Arc<ExternalAccountKey>> {
    let entries = config.directives.get("eab")?;
    let entry = entries.last()?;
    let [key_id, hmac_str, ..] = entry.args.as_slice() else {
        return None;
    };

    let key_id = key_id.as_string_with_interpolations(&std::collections::HashMap::new())?;
    let hmac_str = hmac_str.as_string_with_interpolations(&std::collections::HashMap::new())?;

    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(hmac_str.trim_end_matches('='))
        .ok()?;

    Some(Arc::new(ExternalAccountKey::new(key_id, &decoded)))
}

/// Resolves the ACME cache path from config.
///
/// If not specified, defaults to the platform data directory.
#[must_use]
pub fn resolve_cache_path(config: &ServerConfigurationBlock) -> Option<PathBuf> {
    if let Some(path_str) = last_value(config, "cache") {
        return Some(PathBuf::from(&path_str));
    }

    // /var/cache/ferric-acme heuristic for the Docker image
    #[cfg(not(unix))]
    let mut fallback_path = None;
    #[cfg(unix)]
    let mut fallback_path = {
        use nix::fcntl::{AT_FDCWD, AtFlags};
        use nix::unistd::{AccessFlags, faccessat};

        if std::fs::metadata("/var/cache/ferric-acme").is_ok_and(|m| m.is_dir())
            && faccessat(
                AT_FDCWD,
                "/var/cache/ferric-acme",
                AccessFlags::R_OK | AccessFlags::W_OK,
                AtFlags::empty(),
            )
            .is_ok()
        {
            Some(PathBuf::from("/var/cache/ferric-acme"))
        } else {
            None
        }
    };

    // Default to platform data directory (if writable)
    if fallback_path.is_none() {
        fallback_path = dirs::data_local_dir().map(|mut p| {
            p.push("ferric-acme");
            p
        });
    }

    fallback_path
}

/// Builds a Rustls client configuration for ACME.
///
/// If `no_verification` is true, all certificate validation is skipped
/// (for testing or internal ACME directories).
///
/// # Errors
///
/// Returns an error when the crypto provider supports none of the default
/// TLS protocol versions, or (with verification on) when no root
/// certificates can be loaded.
pub fn build_rustls_client_config(
    no_verification: bool,
) -> Result<ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    if no_verification {
        #[derive(Debug)]
        struct NoVerifier;

        impl rustls::client::danger::ServerCertVerifier for NoVerifier {
            fn verify_server_cert(
                &self,
                _end_entity: &rustls_pki_types::CertificateDer<'_>,
                _intermediates: &[rustls_pki_types::CertificateDer<'_>],
                _server_name: &rustls_pki_types::ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls_pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &rustls_pki_types::CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }

            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &rustls_pki_types::CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }

            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                use rustls::SignatureScheme as Scheme;
                vec![
                    Scheme::ECDSA_NISTP384_SHA384,
                    Scheme::ECDSA_NISTP256_SHA256,
                    Scheme::ED25519,
                    Scheme::RSA_PSS_SHA512,
                    Scheme::RSA_PSS_SHA384,
                    Scheme::RSA_PSS_SHA256,
                    Scheme::RSA_PKCS1_SHA512,
                    Scheme::RSA_PKCS1_SHA384,
                    Scheme::RSA_PKCS1_SHA256,
                ]
            }
        }

        Ok(ferric_tls::builder::client_config_builder()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth())
    } else {
        let root_store = ferric_tls::config::default_server_roots()?;

        Ok(ferric_tls::builder::client_config_builder()?
            .with_root_certificates(root_store)
            .with_no_client_auth())
    }
}

/// The signature algorithm a `key_algo` value names.
enum KeyAlgo {
    Rsa(&'static rcgen::SignatureAlgorithm),
    NonRsa(&'static rcgen::SignatureAlgorithm),
}

/// Parses the `key_algo` and `key_size` directives.
///
/// # Errors
///
/// Returns an error for an unknown `key_algo`, a `key_size` other than 2048,
/// 3072 or 4096, or a `key_size` with a non-RSA `key_algo`, checked in that
/// order.
pub(crate) fn parse_cert_key_spec(
    config: &ServerConfigurationBlock,
) -> Result<CertKeySpec, CertKeySpecError> {
    let algo = match last_value(config, "key_algo")
        .map(|v| v.to_uppercase())
        .as_deref()
    {
        None => None,
        Some("PKCS_ECDSA_P256_SHA256" | "ECDSA") => {
            Some(KeyAlgo::NonRsa(&rcgen::PKCS_ECDSA_P256_SHA256))
        }
        Some("PKCS_ECDSA_P384_SHA384") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ECDSA_P384_SHA384)),
        Some("PKCS_ECDSA_P521_SHA256") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ECDSA_P521_SHA256)),
        Some("PKCS_ECDSA_P521_SHA384") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ECDSA_P521_SHA384)),
        Some("PKCS_ECDSA_P521_SHA512") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ECDSA_P521_SHA512)),

        Some("PKCS_ED25519") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ED25519)),

        Some("PKCS_ML_DSA_44") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ML_DSA_44)),
        Some("PKCS_ML_DSA_65") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ML_DSA_65)),
        Some("PKCS_ML_DSA_87") => Some(KeyAlgo::NonRsa(&rcgen::PKCS_ML_DSA_87)),

        Some("PKCS_RSA_SHA256" | "RSA") => Some(KeyAlgo::Rsa(&rcgen::PKCS_RSA_SHA256)),
        Some("PKCS_RSA_SHA384") => Some(KeyAlgo::Rsa(&rcgen::PKCS_RSA_SHA384)),
        Some("PKCS_RSA_SHA512") => Some(KeyAlgo::Rsa(&rcgen::PKCS_RSA_SHA512)),

        Some(_) => return Err(CertKeySpecError::UnsupportedAlgorithm),
    };

    let key_size = config
        .get_value("key_size")
        .and_then(ferric_core::config::ServerConfigurationValue::as_number)
        .map(|sz| match sz {
            2048 => Ok(rcgen::RsaKeySize::_2048),
            3072 => Ok(rcgen::RsaKeySize::_3072),
            4096 => Ok(rcgen::RsaKeySize::_4096),
            _ => Err(CertKeySpecError::UnsupportedRsaKeySize),
        })
        .transpose()?;

    match (algo, key_size) {
        (None, None) => Ok(CertKeySpec::Default),
        (None, Some(key_size)) => Ok(CertKeySpec::DefaultRsa(key_size)),
        (Some(KeyAlgo::NonRsa(algo)), None) => Ok(CertKeySpec::NonRsa(algo)),
        (Some(KeyAlgo::NonRsa(_)), Some(_)) => Err(CertKeySpecError::RsaKeySizeWithNonRsaAlgorithm),
        (Some(KeyAlgo::Rsa(algo)), key_size) => Ok(CertKeySpec::Rsa { algo, key_size }),
    }
}

/// The values of all `save` directives in `config`: the path of the certificate, and the one of
/// the key if it is set. They can be in one directive or in two.
pub(crate) fn save_values(
    config: &ServerConfigurationBlock,
) -> impl Iterator<Item = &ferric_core::config::ServerConfigurationValue> {
    let entries = config.directives.get("save").into_iter().flatten();
    entries.flat_map(|entry| &entry.args)
}

/// Parses the `save` directive into certificate and key paths. Without a path for the key, it
/// goes next to the certificate with a `.key` extension.
fn parse_save_paths(config: &ServerConfigurationBlock) -> Option<(PathBuf, PathBuf)> {
    let variables = std::collections::HashMap::new();
    let mut paths = save_values(config).map(|path| {
        path.as_string_with_interpolations(&variables)
            .map(PathBuf::from)
    });
    let certificate = paths.next()??;
    let key = match paths.next() {
        Some(key) => key?,
        None => certificate.with_extension("key"),
    };
    Some((certificate, key))
}

/// Parse TLS configuration block for ACME settings.
///
/// This is the entry point for parsing the `tls { provider acme; ... }` block.
///
/// # Errors
///
/// Returns an error when the ACME HTTPS client configuration cannot be built
/// (see [`build_rustls_client_config`]) or when the certificate algorithm or
/// key size settings are invalid.
pub fn parse_acme_config(
    config: &ServerConfigurationBlock,
    domain: &str,
    ip: Option<IpAddr>,
    port: u16,
    shared: AcmeSharedHandles,
    dns_client: Option<Arc<dyn DnsClient>>,
) -> Result<AcmeConfigOrOnDemand, Box<dyn std::error::Error + Send + Sync>> {
    let AcmeSharedHandles {
        memory_account_cache,
        tls_alpn_01_resolvers,
        http_01_resolvers,
    } = shared;
    let challenge_type = last_value(config, "challenge")
        .and_then(|s| crate::challenge::parse_challenge_type(&s))
        .unwrap_or(ConfiguredChallenge::Http01);

    let contact = last_value(config, "contact").map_or_default(|c| vec![format!("mailto:{c}")]);

    let provider_list = AcmeProviderList::from_block(config);

    let on_demand = config.get_flag("on_demand");
    let no_verification = config.get_flag("no_verification");

    let save_paths = parse_save_paths(config);

    let post_obtain_command = last_value(config, "post_obtain_command");

    let client_config = build_rustls_client_config(no_verification)?;
    let cert_key = parse_cert_key_spec(config)?;
    let ocsp_handle =
        get_ocsp_handle_if_enabled(&ferric_tls::config::OcspConfig::from_config(config));

    if on_demand {
        let cache_path = resolve_cache_path(config);

        let ask_url = ferric_tls::on_demand::ask_url(config)
            .map_err(|error| format!("Invalid `on_demand_ask`: {error}"))?;
        let on_demand_ask = ask_url.map(|url| AskEndpoint {
            url,
            auth: last_value(config, "on_demand_ask_auth"),
            no_verification: config.get_flag("on_demand_ask_no_verification"),
        });

        Ok(AcmeConfigOrOnDemand::OnDemand(AcmeOnDemandConfig {
            rustls_client_config: client_config,
            challenge_type,
            contact,
            provider_list: Arc::new(RwLock::new(provider_list)),
            cache_path,
            sni_resolver_lock: Arc::default(),
            tls_alpn_01_resolver_lock: tls_alpn_01_resolvers,
            http_01_resolver_lock: http_01_resolvers,
            dns_client,
            block: OnDemandBlock::new(domain.to_string(), ip, port),
            on_demand_ask,
            error_message: Arc::new(parking_lot::RwLock::new(None)),
            profile: None,
            cert_key,
            ocsp_handle,
        }))
    } else {
        let certified_key_lock = Arc::new(RwLock::new(None));
        let tls_alpn_01_data_lock = Arc::new(RwLock::new(None));
        let http_01_data_lock = Arc::new(RwLock::new(None));

        // Add challenge data locks to shared resolver lists
        match challenge_type {
            ConfiguredChallenge::TlsAlpn01 => {
                tls_alpn_01_resolvers
                    .blocking_write()
                    .push(tls_alpn_01_data_lock.clone());
            }
            ConfiguredChallenge::Http01 => {
                http_01_resolvers
                    .blocking_write()
                    .push(http_01_data_lock.clone());
            }
            ConfiguredChallenge::Dns01 => {}
        }

        let cache_path = resolve_cache_path(config);

        let account_cache = cache_path
            .as_ref()
            .map_or(AcmeCache::Memory(memory_account_cache), |path| {
                AcmeCache::File(path.clone())
            });

        let certificate_cache = cache_path.as_ref().map_or_else(
            || AcmeCache::Memory(Arc::new(RwLock::new(std::collections::HashMap::new()))),
            |path| AcmeCache::File(path.clone()),
        );

        Ok(AcmeConfigOrOnDemand::Eager(AcmeConfig {
            rustls_client_config: client_config,
            domains: vec![domain.to_string()],
            port,
            challenge_type,
            contact,
            directory: provider_list.primary.directory.clone(),
            eab_key: provider_list.primary.eab_key.clone(),
            profile: provider_list.primary.profile.clone(),
            provider_list: Arc::new(RwLock::new(provider_list)),
            account_cache,
            certificate_cache,
            certified_key_lock,
            tls_alpn_01_data_lock,
            http_01_data_lock,
            dns_client,
            account: None,
            save_paths,
            post_obtain_command,
            error_message: Arc::new(parking_lot::RwLock::new(None)),
            cert_key,
            ocsp_handle,
            renewal: RenewalState::default(),
        }))
    }
}

/// Represents either an eager or on-demand ACME config.
pub enum AcmeConfigOrOnDemand {
    Eager(AcmeConfig),
    OnDemand(AcmeOnDemandConfig),
}

#[cfg(test)]
mod tests {
    use ferric_core::config::{ServerConfigurationDirectiveEntry, ServerConfigurationValue};

    use super::*;

    fn block(directives: Vec<(&str, ServerConfigurationValue)>) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                directives
                    .into_iter()
                    .map(|(name, value)| {
                        (
                            name.to_string(),
                            vec![ServerConfigurationDirectiveEntry {
                                args: vec![value],
                                children: None,
                                span: None,
                            }],
                        )
                    })
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    // Requirement: every path of `save` counts, in one directive or in two.
    #[test]
    fn save_paths_come_from_one_or_two_directives() {
        let entry = |paths: &[&str]| ServerConfigurationDirectiveEntry {
            args: paths
                .iter()
                .map(|path| ServerConfigurationValue::String((*path).to_string(), None))
                .collect(),
            children: None,
            span: None,
        };
        let paths = |entries| {
            parse_save_paths(&ServerConfigurationBlock {
                directives: Arc::new(std::iter::once(("save".to_string(), entries)).collect()),
                ..ServerConfigurationBlock::default()
            })
        };
        let expected = |key: &str| Some((PathBuf::from("/c/a.pem"), PathBuf::from(key)));
        assert_eq!(paths(vec![]), None);
        assert_eq!(paths(vec![entry(&["/c/a.pem"])]), expected("/c/a.key"));
        assert_eq!(paths(vec![entry(&["/c/a.pem", "/k/b"])]), expected("/k/b"));
        assert_eq!(
            paths(vec![entry(&["/c/a.pem"]), entry(&["/k/b"])]),
            expected("/k/b")
        );
    }

    fn key_algo(name: &str) -> (&'static str, ServerConfigurationValue) {
        (
            "key_algo",
            ServerConfigurationValue::String(name.to_string(), None),
        )
    }

    fn key_size(bits: i64) -> (&'static str, ServerConfigurationValue) {
        ("key_size", ServerConfigurationValue::Number(bits, None))
    }

    #[test]
    fn cert_key_spec_from_valid_directives() {
        assert_eq!(
            parse_cert_key_spec(&block(vec![])),
            Ok(CertKeySpec::Default)
        );
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_size(3072)])),
            Ok(CertKeySpec::DefaultRsa(rcgen::RsaKeySize::_3072))
        );
        // `key_algo` is matched case-insensitively.
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_algo("ecdsa")])),
            Ok(CertKeySpec::NonRsa(&rcgen::PKCS_ECDSA_P256_SHA256))
        );
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_algo("PKCS_RSA_SHA384")])),
            Ok(CertKeySpec::Rsa {
                algo: &rcgen::PKCS_RSA_SHA384,
                key_size: None,
            })
        );
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_algo("rsa"), key_size(4096)])),
            Ok(CertKeySpec::Rsa {
                algo: &rcgen::PKCS_RSA_SHA256,
                key_size: Some(rcgen::RsaKeySize::_4096),
            })
        );
    }

    #[test]
    fn cert_key_spec_errors_name_the_failing_directive() {
        let unknown_algo = parse_cert_key_spec(&block(vec![key_algo("dsa")]));
        assert_eq!(unknown_algo, Err(CertKeySpecError::UnsupportedAlgorithm));
        // The algorithm is checked before the key size.
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_algo("dsa"), key_size(1024)])),
            Err(CertKeySpecError::UnsupportedAlgorithm)
        );
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_size(1024)])),
            Err(CertKeySpecError::UnsupportedRsaKeySize)
        );
        // An unsupported size is reported before a size with a non-RSA algorithm.
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_algo("ecdsa"), key_size(1024)])),
            Err(CertKeySpecError::UnsupportedRsaKeySize)
        );
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_algo("ecdsa"), key_size(2048)])),
            Err(CertKeySpecError::RsaKeySizeWithNonRsaAlgorithm)
        );

        assert_eq!(
            CertKeySpecError::UnsupportedAlgorithm.directive(),
            "key_algo"
        );
        assert_eq!(
            CertKeySpecError::UnsupportedRsaKeySize.directive(),
            "key_size"
        );
        assert_eq!(
            CertKeySpecError::RsaKeySizeWithNonRsaAlgorithm.directive(),
            "key_size"
        );
        assert_eq!(
            CertKeySpecError::UnsupportedAlgorithm.to_string(),
            "unsupported private key signature algorithm"
        );
        assert_eq!(
            CertKeySpecError::UnsupportedRsaKeySize.to_string(),
            "unsupported RSA key size"
        );
        assert_eq!(
            CertKeySpecError::RsaKeySizeWithNonRsaAlgorithm.to_string(),
            "RSA key sizes cannot be used with non-RSA keys"
        );
    }
}
