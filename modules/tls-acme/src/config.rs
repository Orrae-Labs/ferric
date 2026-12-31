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
use ferric_core::config::validator::{ConfigurationValidationError, entry_span};
use ferric_core::config::{
    SecretError, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
};
use ferric_dns::DnsClient;
use ferric_tls::endpoint::{AskEndpoint, HttpEndpoint, InvalidEndpoint};
use instant_acme::ExternalAccountKey;
use rustls::ClientConfig;
use tokio::sync::RwLock;

use crate::cache::{AcmeCache, MemoryCache};
use crate::challenge::{ConfiguredChallenge, Http01DataLock, TlsAlpn01DataLock};
use crate::merkle_tree::{MerkleTreeConfig, MerkleTreeState, NegotiatedLock};
use crate::on_demand::{AskClient, OnDemandBlock};
use crate::provision::renewal::RenewalState;
use crate::resolver::{OcspHandle, get_ocsp_handle_if_enabled};

const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// The certificate of a host, once it is issued.
pub type CertifiedKeyLock = Arc<parking_lot::RwLock<Option<Arc<rustls::sign::CertifiedKey>>>>;

/// Why the last order for a host failed. `None` after a successful one.
pub type ErrorMessageLock = Arc<parking_lot::RwLock<Option<String>>>;

/// What a TLS handshake for a host uses. The provisioning updates both locks.
#[derive(Clone, Debug, Default)]
pub struct ServedCertificate {
    pub key: CertifiedKeyLock,
    pub error_message: ErrorMessageLock,
    /// Certificates that only some clients accept. The others get `key`.
    pub negotiated: NegotiatedLock,
}

/// The certificates issued on demand for a host block, by hostname.
pub type SniResolverLock =
    Arc<parking_lot::RwLock<std::collections::HashMap<String, ServedCertificate>>>;

/// Shared state that parsed ACME configurations register their resolvers and
/// challenge data into.
#[derive(Clone)]
pub struct AcmeSharedHandles {
    /// In-memory ACME account cache, used when no file cache is configured.
    pub memory_account_cache: MemoryCache,
    /// Shared TLS-ALPN-01 challenge data locks.
    pub tls_alpn_01_resolvers: Arc<parking_lot::RwLock<Vec<TlsAlpn01DataLock>>>,
    /// Shared HTTP-01 challenge data locks.
    pub http_01_resolvers: Arc<parking_lot::RwLock<Vec<Http01DataLock>>>,
}

impl AcmeSharedHandles {
    /// Creates the locks for the challenges of a certificate, and registers the one for
    /// `challenge_type`.
    pub(crate) fn register_challenge_locks(
        &self,
        challenge_type: ConfiguredChallenge,
    ) -> (TlsAlpn01DataLock, Http01DataLock) {
        let tls_alpn_01 = TlsAlpn01DataLock::default();
        let http_01 = Http01DataLock::default();
        match challenge_type {
            ConfiguredChallenge::TlsAlpn01 => {
                self.tls_alpn_01_resolvers.write().push(tls_alpn_01.clone());
            }
            ConfiguredChallenge::Http01 => self.http_01_resolvers.write().push(http_01.clone()),
            ConfiguredChallenge::Dns01 => {}
        }
        (tls_alpn_01, http_01)
    }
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
    /// Builds a provider config from a configuration block. Without a `contact`
    /// in it, the account has `inherited_contact`.
    ///
    /// # Errors
    ///
    /// Returns an error when `directory` is not an HTTP or HTTPS URL, or `eab`
    /// is not a usable key.
    pub fn from_block(
        block: &ServerConfigurationBlock,
        inherited_contact: &[String],
    ) -> Result<Self, AcmeConfigError> {
        let directory = HttpEndpoint::from_directive(block, "directory")
            .map_err(AcmeConfigError::Endpoint)?
            .map_or_else(
                || LETS_ENCRYPT_PRODUCTION.to_string(),
                |directory| directory.uri().to_string(),
            );
        let contact = last_value(block, "contact").map_or_else(
            || inherited_contact.to_vec(),
            |contact| vec![format!("mailto:{contact}")],
        );
        let eab_key = parse_eab(block)?;
        let profile = last_value(block, "profile");

        Ok(Self {
            directory,
            contact,
            eab_key,
            profile,
        })
    }
}

/// Why an ACME configuration cannot do what it says.
#[derive(Debug)]
pub enum AcmeConfigError {
    /// A URL or the credential for one.
    Endpoint(InvalidEndpoint),
    UnknownChallenge(String),
    /// `eab` without a key identifier and a MAC key.
    IncompleteEab,
    /// A value of `eab` that is blank, not a string, or an unset variable.
    UnusableEab(SecretError),
    /// The MAC key of `eab` is not base64url.
    MalformedEabKey(base64::DecodeError),
    CertKey(CertKeySpecError),
}

impl AcmeConfigError {
    /// Converts the error for a configuration validator, with the position of
    /// the directive in `config`.
    #[must_use]
    pub fn into_validation_error(
        self,
        config: &ServerConfigurationBlock,
    ) -> ConfigurationValidationError {
        let directive = match self {
            Self::Endpoint(error) => return error.into_validation_error(config),
            Self::UnknownChallenge(_) => "challenge",
            Self::IncompleteEab | Self::UnusableEab(_) | Self::MalformedEabKey(_) => "eab",
            Self::CertKey(error) => error.directive(),
        };
        let span = config
            .directives
            .get(directive)
            .and_then(|entries| entries.last())
            .and_then(entry_span);
        ConfigurationValidationError::from(self.to_string()).with_span(span)
    }
}

impl std::fmt::Display for AcmeConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Endpoint(error) => error.fmt(f),
            Self::UnknownChallenge(challenge) => write!(
                f,
                "Invalid `challenge` - `{challenge}` is not one of `http-01`, `tls-alpn-01` and \
                 `dns-01`"
            ),
            Self::IncompleteEab => f.write_str("Invalid `eab` - expected a key ID and an HMAC key"),
            Self::UnusableEab(error) => write!(f, "Invalid `eab` - {error}"),
            // The error would show a character of the key.
            Self::MalformedEabKey(_) => {
                f.write_str("Invalid `eab` - the HMAC key is not base64url-encoded")
            }
            Self::CertKey(error) => write!(f, "Invalid `{}` - {error}", error.directive()),
        }
    }
}

impl std::error::Error for AcmeConfigError {}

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
    ///
    /// # Errors
    ///
    /// Returns the errors of [`AcmeProviderConfig::from_block`].
    pub fn from_block(config: &ServerConfigurationBlock) -> Result<Self, AcmeConfigError> {
        let primary = AcmeProviderConfig::from_block(config, &[])?;
        let fallbacks = config
            .directives
            .get("fallback")
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.children.as_ref())
            .map(|block| AcmeProviderConfig::from_block(block, &primary.contact))
            .collect::<Result<_, _>>()?;

        Ok(Self { primary, fallbacks })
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
    pub certified_key_lock: CertifiedKeyLock,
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
    pub error_message: ErrorMessageLock,
    pub cert_key: CertKeySpec,
    /// Set when OCSP stapling is enabled.
    pub ocsp_handle: OcspHandle,
    pub renewal: RenewalState,
    /// Set if this is about a Merkle Tree Certificate, which is served next to another one.
    pub merkle_tree: Option<MerkleTreeState>,
}

/// The configurations of the certificates of one host.
pub struct HostConfigs {
    pub ordinary: AcmeConfig,
    pub merkle_tree: Option<AcmeConfig>,
}

impl HostConfigs {
    #[must_use]
    pub fn new(
        ordinary: AcmeConfig,
        merkle_tree: Option<&MerkleTreeConfig>,
        shared: &AcmeSharedHandles,
    ) -> Self {
        let merkle_tree = merkle_tree.map(|MerkleTreeConfig { provider, cert_key }| {
            let (tls_alpn_01_data_lock, http_01_data_lock) =
                shared.register_challenge_locks(ordinary.challenge_type);
            AcmeConfig {
                rustls_client_config: ordinary.rustls_client_config.clone(),
                domains: ordinary.domains.clone(),
                port: ordinary.port,
                challenge_type: ordinary.challenge_type,
                contact: provider.contact.clone(),
                directory: provider.directory.clone(),
                eab_key: provider.eab_key.clone(),
                profile: provider.profile.clone(),
                provider_list: Arc::new(RwLock::new(AcmeProviderList {
                    primary: provider.clone(),
                    fallbacks: Vec::new(),
                })),
                account_cache: ordinary.account_cache.clone(),
                certificate_cache: ordinary.certificate_cache.clone(),
                certified_key_lock: Arc::default(),
                tls_alpn_01_data_lock,
                http_01_data_lock,
                dns_client: ordinary.dns_client.clone(),
                account: None,
                save_paths: None,
                post_obtain_command: None,
                error_message: Arc::default(),
                cert_key: *cert_key,
                ocsp_handle: ordinary.ocsp_handle.clone(),
                renewal: RenewalState::default(),
                merkle_tree: Some(MerkleTreeState::default()),
            }
        });
        Self {
            ordinary,
            merkle_tree,
        }
    }

    /// What the TLS handshakes for the host use.
    #[must_use]
    pub fn certificate(&self) -> ServedCertificate {
        let merkle_tree = self
            .merkle_tree
            .as_ref()
            .and_then(|config| config.merkle_tree.as_ref());
        ServedCertificate {
            key: Arc::clone(&self.ordinary.certified_key_lock),
            error_message: Arc::clone(&self.ordinary.error_message),
            negotiated: merkle_tree.map_or_default(|state| Arc::clone(&state.negotiated)),
        }
    }

    pub fn into_configs(self) -> impl Iterator<Item = AcmeConfig> {
        std::iter::once(self.ordinary).chain(self.merkle_tree)
    }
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
    pub tls_alpn_01_resolver_lock: Arc<parking_lot::RwLock<Vec<TlsAlpn01DataLock>>>,
    /// Lock for HTTP-01 resolvers (shared).
    pub http_01_resolver_lock: Arc<parking_lot::RwLock<Vec<Http01DataLock>>>,
    /// DNS provider for DNS-01 challenges.
    pub dns_client: Option<Arc<dyn DnsClient>>,
    /// The host block this config belongs to.
    pub block: OnDemandBlock,
    /// Optional endpoint to ask before issuing a certificate.
    pub on_demand_ask: Option<Arc<AskClient>>,
    /// The profile for this provider.
    pub profile: Option<String>,
    pub cert_key: CertKeySpec,
    /// Set when OCSP stapling is enabled.
    pub ocsp_handle: OcspHandle,
    pub merkle_tree: Option<MerkleTreeConfig>,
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
    pub on_demand_ask: Option<Arc<AskClient>>,
    pub cert_key: CertKeySpec,
    /// Set when OCSP stapling is enabled.
    pub ocsp_handle: OcspHandle,
    pub merkle_tree: Option<MerkleTreeConfig>,
}

/// A signature algorithm that `key_algo` can name, with an RSA key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaAlgorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl RsaAlgorithm {
    /// The value of `key_algo`, which is part of the certificate cache key.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "PKCS_RSA_SHA256",
            Self::Sha384 => "PKCS_RSA_SHA384",
            Self::Sha512 => "PKCS_RSA_SHA512",
        }
    }

    #[must_use]
    pub const fn rcgen(self) -> &'static rcgen::SignatureAlgorithm {
        match self {
            Self::Sha256 => &rcgen::PKCS_RSA_SHA256,
            Self::Sha384 => &rcgen::PKCS_RSA_SHA384,
            Self::Sha512 => &rcgen::PKCS_RSA_SHA512,
        }
    }
}

/// A signature algorithm that `key_algo` can name, with a key other than RSA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonRsaAlgorithm {
    EcdsaP256Sha256,
    EcdsaP384Sha384,
    EcdsaP521Sha256,
    EcdsaP521Sha384,
    EcdsaP521Sha512,
    Ed25519,
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl NonRsaAlgorithm {
    /// The value of `key_algo`, which is part of the certificate cache key.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EcdsaP256Sha256 => "PKCS_ECDSA_P256_SHA256",
            Self::EcdsaP384Sha384 => "PKCS_ECDSA_P384_SHA384",
            Self::EcdsaP521Sha256 => "PKCS_ECDSA_P521_SHA256",
            Self::EcdsaP521Sha384 => "PKCS_ECDSA_P521_SHA384",
            Self::EcdsaP521Sha512 => "PKCS_ECDSA_P521_SHA512",
            Self::Ed25519 => "PKCS_ED25519",
            Self::MlDsa44 => "PKCS_ML_DSA_44",
            Self::MlDsa65 => "PKCS_ML_DSA_65",
            Self::MlDsa87 => "PKCS_ML_DSA_87",
        }
    }

    #[must_use]
    pub const fn rcgen(self) -> &'static rcgen::SignatureAlgorithm {
        match self {
            Self::EcdsaP256Sha256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            Self::EcdsaP384Sha384 => &rcgen::PKCS_ECDSA_P384_SHA384,
            Self::EcdsaP521Sha256 => &rcgen::PKCS_ECDSA_P521_SHA256,
            Self::EcdsaP521Sha384 => &rcgen::PKCS_ECDSA_P521_SHA384,
            Self::EcdsaP521Sha512 => &rcgen::PKCS_ECDSA_P521_SHA512,
            Self::Ed25519 => &rcgen::PKCS_ED25519,
            Self::MlDsa44 => &rcgen::PKCS_ML_DSA_44,
            Self::MlDsa65 => &rcgen::PKCS_ML_DSA_65,
            Self::MlDsa87 => &rcgen::PKCS_ML_DSA_87,
        }
    }
}

/// Key type and signature algorithm of issued certificates, from the
/// `key_algo` and `key_size` directives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertKeySpec {
    NonRsa(NonRsaAlgorithm),
    Rsa {
        algo: RsaAlgorithm,
        key_size: rcgen::RsaKeySize,
    },
}

impl Default for CertKeySpec {
    /// P-384, because NIST has deprecated smaller curves.
    fn default() -> Self {
        Self::NonRsa(NonRsaAlgorithm::EcdsaP384Sha384)
    }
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
            profile,
            directory,
            eab_key,
            cert_key: self.cert_key,
            ocsp_handle: self.ocsp_handle.clone(),
            merkle_tree: self.merkle_tree.clone(),
        }
    }

    /// Converts from a portable data config back to a full config with shared state.
    pub fn from_data_with_state(
        data: AcmeOnDemandConfigData,
        tls_alpn_01_resolver_lock: Arc<parking_lot::RwLock<Vec<TlsAlpn01DataLock>>>,
        http_01_resolver_lock: Arc<parking_lot::RwLock<Vec<Http01DataLock>>>,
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
            profile: data.profile,
            cert_key: data.cert_key,
            ocsp_handle: data.ocsp_handle,
            merkle_tree: data.merkle_tree,
        }
    }
}

fn last_value(config: &ServerConfigurationBlock, name: &str) -> Option<String> {
    config
        .get_value(name)
        .and_then(|v| v.as_string_with_interpolations(&std::collections::HashMap::new()))
}

/// Parses the `challenge` directive. The default is HTTP-01.
///
/// # Errors
///
/// Returns an error for a value that names no supported challenge type.
pub(crate) fn parse_challenge(
    config: &ServerConfigurationBlock,
) -> Result<ConfiguredChallenge, AcmeConfigError> {
    if !config.directives.contains_key("challenge") {
        return Ok(ConfiguredChallenge::Http01);
    }
    let challenge = last_value(config, "challenge").unwrap_or_default();
    crate::challenge::parse_challenge_type(&challenge)
        .ok_or(AcmeConfigError::UnknownChallenge(challenge))
}

/// Parses the EAB key from configuration.
///
/// Expects: `eab "key-id" "hmac-base64"`
///
/// # Errors
///
/// Returns an error when `eab` is present without a usable key. The CA could
/// otherwise get a request for an account without the binding.
pub fn parse_eab(
    config: &ServerConfigurationBlock,
) -> Result<Option<Arc<ExternalAccountKey>>, AcmeConfigError> {
    let Some(entry) = config.directives.get("eab").and_then(|it| it.last()) else {
        return Ok(None);
    };
    let [key_id, mac_key] = entry.args.as_slice() else {
        return Err(AcmeConfigError::IncompleteEab);
    };
    let secret = |value: &ferric_core::config::ServerConfigurationValue| {
        ServerConfigurationDirectiveEntry {
            args: vec![value.clone()],
            ..ServerConfigurationDirectiveEntry::default()
        }
        .get_secret()
        .map_err(AcmeConfigError::UnusableEab)
    };
    let mac_key = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(secret(mac_key)?.trim_end_matches('='))
        .map_err(AcmeConfigError::MalformedEabKey)?;
    Ok(Some(Arc::new(ExternalAccountKey::new(
        secret(key_id)?,
        &mac_key,
    ))))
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
        Ok(ferric_tls::client::unverified_client_config_builder()?.with_no_client_auth())
    } else {
        let root_store = ferric_tls::config::default_server_roots()?;

        Ok(ferric_tls::builder::client_config_builder()?
            .with_root_certificates(root_store)
            .with_no_client_auth())
    }
}

/// The signature algorithm a `key_algo` value names.
enum KeyAlgo {
    Rsa(RsaAlgorithm),
    NonRsa(NonRsaAlgorithm),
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
        Some("PKCS_ECDSA_P256_SHA256") => Some(KeyAlgo::NonRsa(NonRsaAlgorithm::EcdsaP256Sha256)),
        Some("PKCS_ECDSA_P384_SHA384" | "ECDSA") => {
            Some(KeyAlgo::NonRsa(NonRsaAlgorithm::EcdsaP384Sha384))
        }
        Some("PKCS_ECDSA_P521_SHA256") => Some(KeyAlgo::NonRsa(NonRsaAlgorithm::EcdsaP521Sha256)),
        Some("PKCS_ECDSA_P521_SHA384") => Some(KeyAlgo::NonRsa(NonRsaAlgorithm::EcdsaP521Sha384)),
        Some("PKCS_ECDSA_P521_SHA512") => Some(KeyAlgo::NonRsa(NonRsaAlgorithm::EcdsaP521Sha512)),

        Some("PKCS_ED25519") => Some(KeyAlgo::NonRsa(NonRsaAlgorithm::Ed25519)),

        Some("PKCS_ML_DSA_44") => Some(KeyAlgo::NonRsa(NonRsaAlgorithm::MlDsa44)),
        Some("PKCS_ML_DSA_65") => Some(KeyAlgo::NonRsa(NonRsaAlgorithm::MlDsa65)),
        Some("PKCS_ML_DSA_87") => Some(KeyAlgo::NonRsa(NonRsaAlgorithm::MlDsa87)),

        Some("PKCS_RSA_SHA256" | "RSA") => Some(KeyAlgo::Rsa(RsaAlgorithm::Sha256)),
        Some("PKCS_RSA_SHA384") => Some(KeyAlgo::Rsa(RsaAlgorithm::Sha384)),
        Some("PKCS_RSA_SHA512") => Some(KeyAlgo::Rsa(RsaAlgorithm::Sha512)),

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
        (None, None) => Ok(CertKeySpec::default()),
        (None, Some(key_size)) => Ok(CertKeySpec::Rsa {
            algo: RsaAlgorithm::Sha256,
            key_size,
        }),
        (Some(KeyAlgo::NonRsa(algo)), None) => Ok(CertKeySpec::NonRsa(algo)),
        (Some(KeyAlgo::NonRsa(_)), Some(_)) => Err(CertKeySpecError::RsaKeySizeWithNonRsaAlgorithm),
        (Some(KeyAlgo::Rsa(algo)), key_size) => Ok(CertKeySpec::Rsa {
            algo,
            key_size: key_size.unwrap_or(rcgen::RsaKeySize::_3072),
        }),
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
/// (see [`build_rustls_client_config`]), or when a setting is invalid (see
/// [`AcmeConfigError`], [`InvalidEndpoint`] and [`CertKeySpecError`]).
pub fn parse_acme_config(
    config: &ServerConfigurationBlock,
    domain: &str,
    ip: Option<IpAddr>,
    port: u16,
    shared: AcmeSharedHandles,
    dns_client: Option<Arc<dyn DnsClient>>,
) -> Result<AcmeConfigOrOnDemand, Box<dyn std::error::Error + Send + Sync>> {
    let challenge_type = parse_challenge(config)?;

    let contact = last_value(config, "contact").map_or_default(|c| vec![format!("mailto:{c}")]);

    let provider_list = AcmeProviderList::from_block(config)?;
    let merkle_tree = MerkleTreeConfig::from_config(config, &provider_list.primary)?;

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

        let on_demand_ask = AskEndpoint::from_config(config)?
            .map(|endpoint| {
                AskClient::new(endpoint, config.get_flag("on_demand_ask_no_verification"))
                    .map(Arc::new)
            })
            .transpose()?;

        Ok(AcmeConfigOrOnDemand::OnDemand(Box::new(
            AcmeOnDemandConfig {
                rustls_client_config: client_config,
                challenge_type,
                contact,
                provider_list: Arc::new(RwLock::new(provider_list)),
                cache_path,
                sni_resolver_lock: Arc::default(),
                tls_alpn_01_resolver_lock: shared.tls_alpn_01_resolvers,
                http_01_resolver_lock: shared.http_01_resolvers,
                dns_client,
                block: OnDemandBlock::new(domain.to_string(), ip, port),
                on_demand_ask,
                profile: None,
                cert_key,
                ocsp_handle,
                merkle_tree,
            },
        )))
    } else {
        let (tls_alpn_01_data_lock, http_01_data_lock) =
            shared.register_challenge_locks(challenge_type);
        let cache_path = resolve_cache_path(config);

        let account_cache = cache_path.as_ref().map_or_else(
            || AcmeCache::Memory(shared.memory_account_cache.clone()),
            |path| AcmeCache::File(path.clone()),
        );

        let certificate_cache = cache_path.as_ref().map_or_else(
            || AcmeCache::Memory(Arc::new(RwLock::new(std::collections::HashMap::new()))),
            |path| AcmeCache::File(path.clone()),
        );

        let ordinary = AcmeConfig {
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
            certified_key_lock: Arc::default(),
            tls_alpn_01_data_lock,
            http_01_data_lock,
            dns_client,
            account: None,
            save_paths,
            post_obtain_command,
            error_message: Arc::default(),
            cert_key,
            ocsp_handle,
            renewal: RenewalState::default(),
            merkle_tree: None,
        };
        Ok(AcmeConfigOrOnDemand::Eager(Box::new(HostConfigs::new(
            ordinary,
            merkle_tree.as_ref(),
            &shared,
        ))))
    }
}

/// Represents either an eager or on-demand ACME config.
pub enum AcmeConfigOrOnDemand {
    Eager(Box<HostConfigs>),
    OnDemand(Box<AcmeOnDemandConfig>),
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

    fn text(value: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(value.to_string(), None)
    }

    fn eab(args: &[&str]) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                std::iter::once((
                    "eab".to_string(),
                    vec![ServerConfigurationDirectiveEntry {
                        args: args.iter().map(|value| text(value)).collect(),
                        ..ServerConfigurationDirectiveEntry::default()
                    }],
                ))
                .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    // Requirement (RFC 8555 section 7.3.4): the MAC key is base64url. Another one
    // is an error, as an account without the binding would be requested.
    #[test]
    fn an_unusable_eab_key_is_an_error() {
        assert!(parse_eab(&block(vec![])).unwrap().is_none());
        for mac_key in ["c2VjcmV0", "c2VjcmV0LQ", "c2VjcmV0LQ==", "_-8"] {
            assert!(parse_eab(&eab(&["id", mac_key])).unwrap().is_some());
        }
        for args in [&["id"][..], &["id", ""], &["id", "+/8"], &["", "c2VjcmV0"]] {
            let error = parse_eab(&eab(args)).err().unwrap().to_string();
            assert!(error.contains("`eab`"), "{error}");
        }
    }

    // Requirement: an unknown challenge type is an error, and not HTTP-01.
    #[test]
    fn an_unknown_challenge_is_an_error() {
        let parse = |value| parse_challenge(&block(vec![("challenge", text(value))]));
        assert_eq!(
            parse_challenge(&block(vec![])).unwrap(),
            ConfiguredChallenge::Http01
        );
        assert_eq!(parse("DNS-01").unwrap(), ConfiguredChallenge::Dns01);
        let error = parse("dns01").unwrap_err().to_string();
        assert!(error.contains("`dns01`"), "{error}");
    }

    // Requirement: a fallback without a contact has that of the primary provider.
    #[test]
    fn a_fallback_inherits_the_contact() {
        let entry = |children| ServerConfigurationDirectiveEntry {
            children: Some(children),
            ..ServerConfigurationDirectiveEntry::default()
        };
        let mut directives =
            Arc::unwrap_or_clone(block(vec![("contact", text("a@a.test"))]).directives);
        directives.insert(
            "fallback".to_string(),
            vec![
                entry(block(vec![("directory", text("https://b.test/dir"))])),
                entry(block(vec![("contact", text("c@c.test"))])),
            ],
        );
        let list = AcmeProviderList::from_block(&ServerConfigurationBlock {
            directives: Arc::new(directives),
            ..ServerConfigurationBlock::default()
        })
        .unwrap();
        let [first, second] = list.fallbacks.as_slice() else {
            panic!("expected two fallbacks");
        };
        assert_eq!(first.directory, "https://b.test/dir");
        assert_eq!(first.contact, ["mailto:a@a.test"]);
        assert_eq!(second.contact, ["mailto:c@c.test"]);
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
            Ok(CertKeySpec::NonRsa(NonRsaAlgorithm::EcdsaP384Sha384))
        );
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_size(4096)])),
            Ok(CertKeySpec::Rsa {
                algo: RsaAlgorithm::Sha256,
                key_size: rcgen::RsaKeySize::_4096,
            })
        );
        // `key_algo` is matched case-insensitively.
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_algo("ecdsa")])),
            Ok(CertKeySpec::NonRsa(NonRsaAlgorithm::EcdsaP384Sha384))
        );
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_algo("PKCS_RSA_SHA384")])),
            Ok(CertKeySpec::Rsa {
                algo: RsaAlgorithm::Sha384,
                key_size: rcgen::RsaKeySize::_3072,
            })
        );
        assert_eq!(
            parse_cert_key_spec(&block(vec![key_algo("rsa"), key_size(4096)])),
            Ok(CertKeySpec::Rsa {
                algo: RsaAlgorithm::Sha256,
                key_size: rcgen::RsaKeySize::_4096,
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
