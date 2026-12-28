//! Shared TLS configuration types and parsing.
//!
//! Provides configuration structs that can be parsed from a
//! [`ServerConfigurationBlock`].
//! These types are reusable across any TLS resolver provider.

use ferron_core::config::validator::{ConfigurationValidationError, entry_span};
use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationSpan,
    ServerConfigurationValue,
};
use rustls_pki_types::pem::PemObject;
use std::sync::Arc;

/// Supported TLS cipher suites.
///
/// Only TLS 1.3 suites are listed: Ferron negotiates TLS 1.3 only, because
/// the post-quantum key exchange groups exist only in TLS 1.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsCipherSuite {
    /// `TLS_AES_128_GCM_SHA256` (TLS 1.3)
    Tls13Aes128GcmSha256,
    /// `TLS_AES_256_GCM_SHA384` (TLS 1.3)
    Tls13Aes256GcmSha384,
    /// `TLS_CHACHA20_POLY1305_SHA256` (TLS 1.3)
    Tls13Chacha20Poly1305Sha256,
}

impl TlsCipherSuite {
    #[must_use]
    pub fn try_parse(s: &str) -> Option<Self> {
        match s {
            "TLS_AES_128_GCM_SHA256" => Some(Self::Tls13Aes128GcmSha256),
            "TLS_AES_256_GCM_SHA384" => Some(Self::Tls13Aes256GcmSha384),
            "TLS_CHACHA20_POLY1305_SHA256" => Some(Self::Tls13Chacha20Poly1305Sha256),
            _ => None,
        }
    }
}

/// Supported key exchange groups.
///
/// Every group uses ML-KEM (FIPS 203), alone or in a hybrid with a classical
/// curve. Classical-only groups such as `x25519` are not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsKxGroup {
    /// X25519 with ML-KEM-768 hybrid key exchange.
    X25519Mlkem768,
    /// NIST P-256 with ML-KEM-768 hybrid key exchange.
    Secp256r1Mlkem768,
    /// NIST P-384 with ML-KEM-1024 hybrid key exchange.
    Secp384r1Mlkem1024,
    /// ML-KEM-768 standalone.
    Mlkem768,
    /// ML-KEM-1024 standalone.
    Mlkem1024,
}

impl TlsKxGroup {
    #[must_use]
    pub fn try_parse(s: &str) -> Option<Self> {
        match s {
            "x25519mlkem768" => Some(Self::X25519Mlkem768),
            "secp256r1mlkem768" => Some(Self::Secp256r1Mlkem768),
            "secp384r1mlkem1024" => Some(Self::Secp384r1Mlkem1024),
            "mlkem768" => Some(Self::Mlkem768),
            "mlkem1024" => Some(Self::Mlkem1024),
            _ => None,
        }
    }
}

/// Supported TLS protocol versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    /// TLS 1.3, the only version Ferron negotiates.
    Tls13,
}

impl TlsVersion {
    #[must_use]
    pub fn try_parse(s: &str) -> Option<Self> {
        match s {
            "TLSv1.3" => Some(Self::Tls13),
            _ => None,
        }
    }
}

/// Crypto provider settings parsed from configuration.
#[derive(Debug, Clone, Default)]
pub struct TlsCryptoConfig {
    /// Cipher suites to use (empty = all TLS 1.3 suites).
    pub cipher_suites: Vec<TlsCipherSuite>,
    /// Key exchange groups to use (empty = all post-quantum groups).
    pub kx_groups: Vec<TlsKxGroup>,
    /// Minimum TLS version (None = TLS 1.3).
    pub min_version: Option<TlsVersion>,
    /// Maximum TLS version (None = TLS 1.3).
    pub max_version: Option<TlsVersion>,
}

/// A TLS setting outside the post-quantum, TLS 1.3 only set of Ferron.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnsupportedTlsCrypto {
    KxGroup(String),
    CipherSuite(String),
    Version {
        directive: &'static str,
        version: String,
    },
}

impl std::fmt::Display for UnsupportedTlsCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KxGroup(curve) => write!(
                f,
                "`ecdh_curve {curve}` is not allowed: Ferron uses post-quantum key exchange only. \
                 Use x25519mlkem768, secp256r1mlkem768, secp384r1mlkem1024, mlkem768 or mlkem1024"
            ),
            Self::CipherSuite(suite) => write!(
                f,
                "`cipher_suite {suite}` is not allowed: Ferron negotiates TLS 1.3 only. \
                 Use TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256"
            ),
            Self::Version { directive, version } => write!(
                f,
                "`{directive} {version}` is not allowed: Ferron negotiates TLS 1.3 only, \
                 because post-quantum key exchange needs TLS 1.3"
            ),
        }
    }
}

impl std::error::Error for UnsupportedTlsCrypto {}

impl TlsCryptoConfig {
    /// # Errors
    ///
    /// Returns an [`UnsupportedTlsCrypto`] with its location for the first
    /// `ecdh_curve`, `cipher_suite`, `min_version` or `max_version` value that
    /// is not allowed.
    pub fn from_config(
        config: &ServerConfigurationBlock,
    ) -> Result<Self, ConfigurationValidationError> {
        let kx_groups = parse_crypto_values(
            config,
            "ecdh_curve",
            TlsKxGroup::try_parse,
            UnsupportedTlsCrypto::KxGroup,
        )?;
        let cipher_suites = parse_crypto_values(
            config,
            "cipher_suite",
            TlsCipherSuite::try_parse,
            UnsupportedTlsCrypto::CipherSuite,
        )?;
        let version = |directive| {
            parse_crypto_values(config, directive, TlsVersion::try_parse, |version| {
                UnsupportedTlsCrypto::Version { directive, version }
            })
            .map(|versions| versions.first().copied())
        };

        Ok(Self {
            cipher_suites,
            kx_groups,
            min_version: version("min_version")?,
            max_version: version("max_version")?,
        })
    }
}

/// The first value of each entry of a directive. The other values are checked
/// too.
// FIXME: `cipher_suite` and `ecdh_curve` accept several values in one entry,
// but only the first one takes effect, without a message about the others.
fn parse_crypto_values<T>(
    config: &ServerConfigurationBlock,
    directive: &str,
    parse: impl Fn(&str) -> Option<T>,
    unsupported: impl Fn(String) -> UnsupportedTlsCrypto,
) -> Result<Vec<T>, ConfigurationValidationError> {
    let mut first_values = Vec::new();
    for entry in config.directives.get(directive).into_iter().flatten() {
        let values = entry
            .args
            .iter()
            .filter_map(string_value)
            .map(|text| {
                parse(&text).ok_or_else(|| ConfigurationValidationError {
                    inner: unsupported(text).into(),
                    span: entry_span(entry),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        first_values.extend(values.into_iter().next());
    }
    Ok(first_values)
}

/// Source of trusted CA certificates for client certificate verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsClientAuthCaSource {
    /// Use the system native trust store (via `rustls-native-certs`).
    SystemRoots,
    /// Use the Mozilla root certificates bundle (via `webpki-roots`).
    WebPkiRoots,
    /// Load a single CA certificate from the given file path.
    SingleCaCert(String),
}

/// Client authentication (mTLS) configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsClientAuthConfig {
    Disabled,
    /// The server asks for a certificate that a CA of `ca_source` issued.
    Enabled {
        /// Whether a client without a certificate is refused.
        required: bool,
        ca_source: TlsClientAuthCaSource,
    },
}

impl TlsClientAuthConfig {
    /// Parse client auth settings from a TLS configuration block.
    ///
    /// Recognized directives:
    /// - `client_auth true|false`: enables/disables mTLS (default: `false`).
    /// - `client_auth_required true|false`: whether clients without a certificate
    ///   are refused (default: `true`).
    /// - `client_auth_ca <path|system|webpki>`: CA certificate source:
    ///   - A file path: load a single CA cert
    ///   - `system`: native OS trust store
    ///   - `webpki`: Mozilla root bundle
    ///
    /// If `client_auth_ca` is omitted, defaults to `webpki`.
    #[must_use]
    pub fn from_config(config: &ServerConfigurationBlock) -> Self {
        if !config.get_flag("client_auth") {
            return Self::Disabled;
        }
        let required = config
            .get_value("client_auth_required")
            .and_then(ServerConfigurationValue::as_boolean)
            .unwrap_or(true);
        let ca_source = match collect_first_string(config, "client_auth_ca").as_deref() {
            Some("system") => TlsClientAuthCaSource::SystemRoots,
            Some("webpki") | None => TlsClientAuthCaSource::WebPkiRoots,
            Some(path) => TlsClientAuthCaSource::SingleCaCert(path.to_string()),
        };

        Self::Enabled {
            required,
            ca_source,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TlsServerConfig {
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub crypto: TlsCryptoConfig,
    pub client_auth: TlsClientAuthConfig,
    pub ocsp: OcspConfig,
}

#[derive(Debug, Clone)]
pub struct OcspConfig {
    pub enabled: bool,
}

impl OcspConfig {
    /// OCSP stapling is on unless the block has `ocsp false`.
    #[must_use]
    pub fn from_config(config: &ServerConfigurationBlock) -> Self {
        let Some(ocsp_directive) = config.directives.get("ocsp") else {
            return Self { enabled: true };
        };
        let Some(ocsp_entry) = ocsp_directive.first() else {
            return Self { enabled: true };
        };

        let enabled = ocsp_entry.get_flag();

        Self { enabled }
    }
}

impl TlsServerConfig {
    /// # Errors
    ///
    /// Returns an error if [`TlsCryptoConfig::from_config`] refuses the block.
    pub fn from_config(
        config: &ServerConfigurationBlock,
    ) -> Result<Self, ConfigurationValidationError> {
        let cert_path = collect_first_string(config, "cert");
        let key_path = collect_first_string(config, "key");

        let crypto = TlsCryptoConfig::from_config(config)?;
        let client_auth = TlsClientAuthConfig::from_config(config);
        let ocsp = OcspConfig::from_config(config);

        Ok(Self {
            cert_path,
            key_path,
            crypto,
            client_auth,
            ocsp,
        })
    }
}

fn string_value(value: &ServerConfigurationValue) -> Option<String> {
    value.as_string_with_interpolations(&std::collections::HashMap::<String, String>::new())
}

fn collect_first_string(config: &ServerConfigurationBlock, name: &str) -> Option<String> {
    config.get_value(name).and_then(string_value)
}

/// Why the certificates of a [`TlsClientAuthCaSource`] cannot be used.
#[derive(Debug)]
pub enum ClientCaError {
    Unreadable(std::io::Error),
    MalformedPem(rustls_pki_types::pem::Error),
    InvalidCertificate(rustls::Error),
}

impl std::fmt::Display for ClientCaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(error) => error.fmt(f),
            Self::MalformedPem(error) => error.fmt(f),
            Self::InvalidCertificate(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ClientCaError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unreadable(error) => error.source(),
            Self::MalformedPem(error) => error.source(),
            Self::InvalidCertificate(error) => error.source(),
        }
    }
}

/// # Errors
///
/// Returns an error if the CA source cannot be loaded or holds an invalid
/// certificate.
pub fn build_root_cert_store(
    ca_source: &TlsClientAuthCaSource,
) -> Result<Arc<rustls::RootCertStore>, ClientCaError> {
    let mut root_store = rustls::RootCertStore::empty();

    match ca_source {
        TlsClientAuthCaSource::SingleCaCert(path) => {
            let certs = load_ca_cert_file(path)?;
            for cert in certs {
                root_store
                    .add(cert)
                    .map_err(ClientCaError::InvalidCertificate)?;
            }
        }
        TlsClientAuthCaSource::SystemRoots => {
            let native_certs = rustls_native_certs::load_native_certs();
            for err in native_certs.errors {
                ferron_core::log_warn!("Failed to load native root cert: {}", err);
            }
            let count = native_certs.certs.len();
            root_store.add_parsable_certificates(native_certs.certs);
            ferron_core::log_info!("Loaded {} native root certificates", count);
        }
        TlsClientAuthCaSource::WebPkiRoots => {
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            ferron_core::log_info!(
                "Loaded {} webpki root certificates",
                webpki_roots::TLS_SERVER_ROOTS.len()
            );
        }
    }

    Ok(Arc::new(root_store))
}

fn load_ca_cert_file(
    path: &str,
) -> Result<Vec<rustls_pki_types::CertificateDer<'static>>, ClientCaError> {
    let mut file = std::fs::File::open(path).map_err(ClientCaError::Unreadable)?;
    rustls_pki_types::CertificateDer::pem_reader_iter(&mut file)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| match e {
            rustls_pki_types::pem::Error::Io(err) => ClientCaError::Unreadable(err),
            err @ (rustls_pki_types::pem::Error::MissingSectionEnd { .. }
            | rustls_pki_types::pem::Error::IllegalSectionStart { .. }
            | rustls_pki_types::pem::Error::Base64Decode(_)
            | rustls_pki_types::pem::Error::NoItemsFound
            | rustls_pki_types::pem::Error::SectionTooLarge
            | _) => ClientCaError::MalformedPem(err),
        })
}

fn directive_value<'a>(
    config: &'a ServerConfigurationBlock,
    name: &str,
) -> Option<(
    &'a ServerConfigurationValue,
    Option<ServerConfigurationSpan>,
)> {
    let entry = config.directives.get(name)?.last()?;
    let value = entry.get_value()?;
    Some((value, entry_span(entry)))
}

/// Where OCSP stapling was turned off; the span is `None` when the entry has no location.
struct OcspDisabledAt(Option<ServerConfigurationSpan>);

// FIXME: `ocsp { enabled false }` is reported as disabled here, but
// `OcspConfig::from_config` ignores the nested directive and keeps stapling on.
fn ocsp_disabled(config: &ServerConfigurationBlock) -> Option<OcspDisabledAt> {
    let entry = config.directives.get("ocsp")?.first()?;

    if entry
        .args
        .first()
        .and_then(ServerConfigurationValue::as_boolean)
        == Some(false)
    {
        return Some(OcspDisabledAt(entry_span(entry)));
    }

    let ocsp_block = entry.children.as_ref()?;
    let enabled_entry = ocsp_block.directives.get("enabled")?.first()?;
    if enabled_entry.get_flag() {
        None
    } else {
        Some(OcspDisabledAt(entry_span(enabled_entry)))
    }
}

fn ticket_keys_enabled(entry: &ServerConfigurationDirectiveEntry) -> bool {
    entry
        .args
        .first()
        .and_then(ServerConfigurationValue::as_boolean)
        .unwrap_or(true)
}

fn ticket_keys_auto_rotate(block: &ServerConfigurationBlock) -> bool {
    block
        .directives
        .get("auto_rotate")
        .and_then(|entries| entries.first())
        .is_some_and(ServerConfigurationDirectiveEntry::get_flag)
}

/// Emit best-practice diagnostics for common TLS misconfigurations.
///
/// Checks for:
/// - `client_auth` with public trust stores (should use private CA)
/// - `ocsp` disabled
/// - `ticket_keys` without `auto_rotate`
/// - `ticket_keys.max_keys` outside 2-5 range
/// - `ticket_keys.rotation_interval` longer than 24 hours
pub fn add_tls_common_best_practice_diagnostics(
    config: &ServerConfigurationBlock,
    validator_ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
) {
    if config.get_flag("client_auth") {
        if let Some((ServerConfigurationValue::Boolean(false, _), span)) =
            directive_value(config, "client_auth_required")
        {
            validator_ctx.add_best_practice_violation(
                "`client_auth_required false` allows unauthenticated connections; if possible, prefer denying unauthenticated connections",
                span,
            );
        }
        match directive_value(config, "client_auth_ca") {
            Some((ServerConfigurationValue::String(source, _), span))
                if source == "system" || source == "webpki" =>
            {
                validator_ctx.add_best_practice_violation(
                    "`client_auth_ca` uses a public trust store; for mTLS, prefer a private CA bundle file that only trusts your client certificates",
                    span,
                );
            }
            None => {
                validator_ctx.add_best_practice_violation(
                    "`client_auth true` without `client_auth_ca` uses the default public webpki roots; prefer a private CA bundle file for mTLS",
                    config.span.clone(),
                );
            }
            Some(_) => {}
        }
    }

    if let Some(OcspDisabledAt(span)) = ocsp_disabled(config) {
        validator_ctx.add_best_practice_violation(
            "`ocsp` is disabled; keep OCSP stapling enabled for better TLS privacy, performance, and revocation behavior",
            span,
        );
    }

    if let Some(entry) = config
        .directives
        .get("ticket_keys")
        .and_then(|entries| entries.first())
        .filter(|entry| ticket_keys_enabled(entry))
        && let Some(block) = entry.children.as_ref()
    {
        if !ticket_keys_auto_rotate(block) {
            validator_ctx.add_best_practice_violation(
                    "`ticket_keys` is configured without `auto_rotate`; enable automatic rotation for production session ticket keys",
                    entry_span(entry),
                );
        }

        if let Some((ServerConfigurationValue::Number(max_keys, _), span)) =
            directive_value(block, "max_keys")
            && (*max_keys < 2 || *max_keys > 5)
        {
            validator_ctx.add_best_practice_violation(
                        "`ticket_keys.max_keys` should be between 2 and 5 so rotation keeps overlap without retaining too many old keys",
                        span,
                    );
        }

        if ticket_keys_auto_rotate(block)
            && let Some((value, span)) = directive_value(block, "rotation_interval")
            && value
                .as_duration()
                .is_some_and(|duration| duration > std::time::Duration::from_hours(24))
        {
            validator_ctx.add_best_practice_violation(
                            "`ticket_keys.rotation_interval` is longer than 24 hours; rotate session ticket keys every 12-24 hours in production",
                            span,
                        );
        }
    }
}

/// Validate common TLS configuration directives and emit best-practice diagnostics.
///
/// This macro validates the standard TLS directives (`cert`, `key`, `client_auth`,
/// `cipher_suite`, `ecdh_curve`, `min_version`, `max_version`, `ocsp`, `ticket_keys`)
/// and calls [`add_tls_common_best_practice_diagnostics`] for advisory checks.
///
/// # Usage
///
/// ```ignore
/// validate_tls_common!(config, validator_ctx);
/// ```
#[macro_export]
macro_rules! validate_tls_common {
    ($config:expr_2021, $validator_ctx: expr_2021) => {
       {
           use ferron_core::config::ServerConfigurationValue;
           use ferron_core::{validate_directive, validate_nested};

           {
           let used = &mut $validator_ctx.used_directives;

           // TLS certificate configuration
           validate_directive!($config, used, cert, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
           validate_directive!($config, used, key, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});

           // mTLS configuration
           validate_directive!($config, used, client_auth, optional args(1) => [ServerConfigurationValue::Boolean(_, _)], {});
           validate_directive!($config, used, client_auth_required, optional args(1) => [ServerConfigurationValue::Boolean(_, _)], {});
           validate_directive!($config, used, client_auth_ca, optional args(*) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});

           // TLS protocol configuration
           validate_directive!($config, used, cipher_suite, optional args(*) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
           validate_directive!($config, used, ecdh_curve, optional args(*) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
           validate_directive!($config, used, min_version, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
           validate_directive!($config, used, max_version, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});

           // OCSP stapling configuration
           validate_directive!($config, used, ocsp, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {
                let _ = ocsp;
           });

           // Session ticket keys configuration
           validate_directive!($config, used, ticket_keys, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {
                 let mut tk_used = std::collections::HashSet::new();
                 validate_nested!(ticket_keys, used(tk_used), file, args(1) => [ServerConfigurationValue::String(_, _) |
                     ServerConfigurationValue::InterpolatedString(_, _)]);
                 validate_nested!(ticket_keys, used(tk_used), auto_rotate, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                 validate_nested!(ticket_keys, used(tk_used), rotation_interval, args(1) => [ServerConfigurationValue::String(_, _) |
                     ServerConfigurationValue::InterpolatedString(_, _) |
                     ServerConfigurationValue::Number(_, _)]);
                 validate_nested!(ticket_keys, used(tk_used), max_keys, args(1) => [ServerConfigurationValue::Number(_, _)]);
                 ferron_core::check_unused_subdirectives!(ticket_keys, tk_used, &mut $validator_ctx.diagnostics, $validator_ctx.scope.clone());
           });
           }

           let _only_checked_here =
               $crate::config::TlsCryptoConfig::from_config($config)?;
           $crate::config::add_tls_common_best_practice_diagnostics($config, $validator_ctx);
       }
    };
}

#[cfg(test)]
mod crypto_validation_tests {
    use super::*;

    /// A block with one entry per `(directive, value)` pair.
    fn block(directives: &[(&str, &str)]) -> ServerConfigurationBlock {
        let mut map: std::collections::HashMap<String, Vec<ServerConfigurationDirectiveEntry>> =
            std::collections::HashMap::new();
        for (name, value) in directives {
            map.entry((*name).to_owned())
                .or_default()
                .push(ServerConfigurationDirectiveEntry {
                    args: vec![ServerConfigurationValue::String((*value).to_owned(), None)],
                    children: None,
                    span: None,
                });
        }
        ServerConfigurationBlock {
            directives: Arc::new(map.into_iter().collect()),
            matchers: rustc_hash::FxHashMap::default(),
            span: None,
        }
    }

    fn refusal(directives: &[(&str, &str)]) -> UnsupportedTlsCrypto {
        let error = TlsCryptoConfig::from_config(&block(directives)).unwrap_err();
        *error.inner.downcast().unwrap()
    }

    #[test]
    fn accepts_post_quantum_groups_tls13_suites_and_versions() {
        let config = block(&[
            ("ecdh_curve", "x25519mlkem768"),
            ("ecdh_curve", "secp256r1mlkem768"),
            ("ecdh_curve", "secp384r1mlkem1024"),
            ("ecdh_curve", "mlkem768"),
            ("ecdh_curve", "mlkem1024"),
            ("cipher_suite", "TLS_AES_256_GCM_SHA384"),
            ("min_version", "TLSv1.3"),
            ("max_version", "TLSv1.3"),
        ]);
        let crypto = TlsCryptoConfig::from_config(&config).unwrap();
        assert_eq!(
            crypto.kx_groups,
            [
                TlsKxGroup::X25519Mlkem768,
                TlsKxGroup::Secp256r1Mlkem768,
                TlsKxGroup::Secp384r1Mlkem1024,
                TlsKxGroup::Mlkem768,
                TlsKxGroup::Mlkem1024,
            ]
        );
        assert_eq!(crypto.cipher_suites, [TlsCipherSuite::Tls13Aes256GcmSha384]);
        assert_eq!(crypto.min_version, Some(TlsVersion::Tls13));
        assert_eq!(crypto.max_version, Some(TlsVersion::Tls13));

        let defaults = TlsCryptoConfig::from_config(&block(&[])).unwrap();
        assert_eq!(defaults.kx_groups, [] as [TlsKxGroup; 0]);
        assert_eq!(defaults.cipher_suites, [] as [TlsCipherSuite; 0]);
    }

    #[test]
    fn rejects_classical_groups() {
        for curve in ["x25519", "secp256r1", "secp384r1", "no-such-curve"] {
            let error = refusal(&[("ecdh_curve", "mlkem768"), ("ecdh_curve", curve)]);
            assert_eq!(error, UnsupportedTlsCrypto::KxGroup(curve.to_owned()));
            assert!(
                error.to_string().contains("post-quantum"),
                "{curve}: {error}"
            );
        }
    }

    #[test]
    fn rejects_tls12_cipher_suites_and_versions() {
        let suite = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
        assert_eq!(
            refusal(&[("cipher_suite", suite)]),
            UnsupportedTlsCrypto::CipherSuite(suite.to_owned())
        );
        for directive in ["min_version", "max_version"] {
            assert_eq!(
                refusal(&[(directive, "TLSv1.2")]),
                UnsupportedTlsCrypto::Version {
                    directive,
                    version: "TLSv1.2".to_owned(),
                }
            );
        }
    }
}

#[cfg(test)]
mod client_auth_config_tests {
    use super::*;

    fn parse(directives: &[(&str, ServerConfigurationValue)]) -> TlsClientAuthConfig {
        let directives = directives.iter().map(|(name, value)| {
            let entry = ServerConfigurationDirectiveEntry {
                args: vec![value.clone()],
                children: None,
                span: None,
            };
            ((*name).to_owned(), vec![entry])
        });
        TlsClientAuthConfig::from_config(&ServerConfigurationBlock {
            directives: Arc::new(directives.collect()),
            matchers: rustc_hash::FxHashMap::default(),
            span: None,
        })
    }

    // Requirement: the other settings have no effect without `client_auth`,
    // and with it a certificate is required and checked against the WebPKI
    // roots unless they say otherwise.
    #[test]
    fn client_auth_settings_count_only_when_it_is_on() {
        let flag = |value| ServerConfigurationValue::Boolean(value, None);
        let ca = || ServerConfigurationValue::String("/ca.pem".to_owned(), None);
        assert_eq!(parse(&[]), TlsClientAuthConfig::Disabled);
        assert_eq!(
            parse(&[
                ("client_auth", flag(false)),
                ("client_auth_required", flag(true)),
                ("client_auth_ca", ca()),
            ]),
            TlsClientAuthConfig::Disabled
        );
        assert_eq!(
            parse(&[("client_auth", flag(true))]),
            TlsClientAuthConfig::Enabled {
                required: true,
                ca_source: TlsClientAuthCaSource::WebPkiRoots,
            }
        );
        assert_eq!(
            parse(&[
                ("client_auth", flag(true)),
                ("client_auth_required", flag(false)),
                ("client_auth_ca", ca()),
            ]),
            TlsClientAuthConfig::Enabled {
                required: false,
                ca_source: TlsClientAuthCaSource::SingleCaCert("/ca.pem".to_owned()),
            }
        );
    }
}
