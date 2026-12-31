//! Shared TLS configuration types and parsing.
//!
//! Provides configuration structs that can be parsed from a
//! [`ServerConfigurationBlock`].
//! These types are reusable across any TLS resolver provider.

use ferric_core::config::validator::{ConfigurationValidationError, entry_span};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
    ServerConfigurationInterpolatedStringPart, ServerConfigurationSpan, ServerConfigurationValue,
    Variables,
};
use rustls_pki_types::pem::PemObject;
use std::sync::Arc;

/// Supported TLS cipher suites.
///
/// Only TLS 1.3 suites are listed: Ferric negotiates TLS 1.3 only, because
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

/// Crypto provider settings parsed from configuration.
#[derive(Debug, Clone, Default)]
pub struct TlsCryptoConfig {
    /// Cipher suites to use (empty = all TLS 1.3 suites).
    pub cipher_suites: Vec<TlsCipherSuite>,
    /// Key exchange groups to use (empty = all post-quantum groups).
    pub kx_groups: Vec<TlsKxGroup>,
}

/// A TLS setting outside the post-quantum, TLS 1.3 only set of Ferric.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnsupportedTlsCrypto {
    KxGroup(String),
    CipherSuite(String),
    /// The directive has no value, several ones, or one that is not text.
    NotOneValue {
        directive: &'static str,
    },
}

impl std::fmt::Display for UnsupportedTlsCrypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KxGroup(curve) => write!(
                f,
                "`ecdh_curve {curve}` is not allowed: Ferric uses post-quantum key exchange only. \
                 Use x25519mlkem768, secp256r1mlkem768, secp384r1mlkem1024, mlkem768 or mlkem1024"
            ),
            Self::CipherSuite(suite) => write!(
                f,
                "`cipher_suite {suite}` is not allowed: Ferric negotiates TLS 1.3 only. \
                 Use TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256"
            ),
            Self::NotOneValue { directive } => write!(
                f,
                "`{directive}` takes exactly one value. To allow several cipher suites or key \
                 exchange groups, repeat `cipher_suite` or `ecdh_curve` for each of them"
            ),
        }
    }
}

impl std::error::Error for UnsupportedTlsCrypto {}

impl TlsCryptoConfig {
    /// # Errors
    ///
    /// Returns an [`UnsupportedTlsCrypto`] with its location for the first
    /// `ecdh_curve` or `cipher_suite` value that is not allowed.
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

        Ok(Self {
            cipher_suites,
            kx_groups,
        })
    }
}

/// The value of each entry of a directive.
fn parse_crypto_values<T>(
    config: &ServerConfigurationBlock,
    directive: &'static str,
    parse: impl Fn(&str) -> Option<T>,
    unsupported: impl Fn(String) -> UnsupportedTlsCrypto,
) -> Result<Vec<T>, ConfigurationValidationError> {
    let entries = config.directives.get(directive).into_iter().flatten();
    entries
        .map(|entry| {
            let text = match entry.args.as_slice() {
                [value] => string_value(value),
                _ => None,
            };
            text.ok_or(UnsupportedTlsCrypto::NotOneValue { directive })
                .and_then(|text| parse(&text).ok_or_else(|| unsupported(text)))
                .map_err(|error| ConfigurationValidationError {
                    inner: error.into(),
                    span: entry_span(entry),
                })
        })
        .collect()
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
        /// The file with the certificate revocation lists.
        crl_file: Option<String>,
    },
}

/// A `client_auth*` setting that does not say what to do. A default in its place
/// could accept certificates that the operator did not mean to trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnusableClientAuth {
    /// `client_auth` or `client_auth_required` with another value than a boolean.
    NotBoolean {
        directive: &'static str,
    },
    /// `client_auth` is on, but the block has no `client_auth_ca`.
    NoCa,
    CaWithoutValue,
    EmptyCa,
    CaNotAString,
    CaWithSeveralValues,
    /// The value of `client_auth_ca` has a variable that is not set.
    CaWithUnsetVariable(String),
    /// `client_auth_crl` with anything but one file path.
    NotOneCrlFile,
    /// The value of `client_auth_crl` has a variable that is not set.
    CrlWithUnsetVariable(String),
}

impl std::fmt::Display for UnusableClientAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const CA_VALUES: &str = "It takes a file path with the CA certificates that you trust, \
                                 `system` or `webpki`";
        match self {
            Self::NotBoolean { directive } => {
                write!(
                    f,
                    "`{directive}` takes `true` or `false`, or no value for `true`"
                )
            }
            Self::NoCa => write!(
                f,
                "`client_auth` needs `client_auth_ca` in the same `tls` block. Name the file with \
                 the CA certificates that you trust. `system` and `webpki` trust every public CA"
            ),
            Self::CaWithoutValue => write!(f, "`client_auth_ca` has no value. {CA_VALUES}"),
            Self::EmptyCa => write!(f, "`client_auth_ca` is empty. {CA_VALUES}"),
            Self::CaNotAString => {
                write!(
                    f,
                    "`client_auth_ca` has a value that is not text. {CA_VALUES}"
                )
            }
            Self::CaWithSeveralValues => write!(
                f,
                "`client_auth_ca` has several different values, but takes one. Put all CA \
                 certificates that you trust in one file, and name only this file"
            ),
            Self::CaWithUnsetVariable(variable) => write!(
                f,
                "`client_auth_ca` uses the variable `{variable}`, which is not set. {CA_VALUES}"
            ),
            Self::NotOneCrlFile => write!(
                f,
                "`client_auth_crl` takes the path of one PEM file. Put the certificate revocation \
                 lists of all your CAs in it"
            ),
            Self::CrlWithUnsetVariable(variable) => write!(
                f,
                "`client_auth_crl` uses the variable `{variable}`, which is not set. It takes the \
                 path of a PEM file with certificate revocation lists"
            ),
        }
    }
}

impl std::error::Error for UnusableClientAuth {}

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
    /// - `client_auth_crl <path>`: certificate revocation lists (default: none).
    ///
    /// With `client_auth`, `client_auth_ca` is required. Without it, the others
    /// are not looked at.
    ///
    /// # Errors
    ///
    /// Returns an [`UnusableClientAuth`] with its location if a setting that
    /// counts has a value that cannot be used.
    pub fn from_config(
        config: &ServerConfigurationBlock,
    ) -> Result<Self, ConfigurationValidationError> {
        if !client_auth_flag(config, "client_auth")?.unwrap_or(false) {
            return Ok(Self::Disabled);
        }
        let required = client_auth_flag(config, "client_auth_required")?.unwrap_or(true);
        let ca_source = match last_entry(config, "client_auth_ca") {
            Some(entry) => {
                client_ca_source(entry).map_err(|error| ConfigurationValidationError {
                    inner: error.into(),
                    span: entry_span(entry),
                })?
            }
            None => {
                return Err(ConfigurationValidationError {
                    inner: UnusableClientAuth::NoCa.into(),
                    span: last_entry(config, "client_auth").and_then(entry_span),
                });
            }
        };

        let crl_file = last_entry(config, "client_auth_crl")
            .map(|entry| {
                client_crl_file(entry).map_err(|error| ConfigurationValidationError {
                    inner: error.into(),
                    span: entry_span(entry),
                })
            })
            .transpose()?;

        Ok(Self::Enabled {
            required,
            ca_source,
            crl_file,
        })
    }
}

pub(crate) fn last_entry<'a>(
    config: &'a ServerConfigurationBlock,
    directive: &str,
) -> Option<&'a ServerConfigurationDirectiveEntry> {
    config.directives.get(directive)?.last()
}

/// `None` if the directive is absent.
fn client_auth_flag(
    config: &ServerConfigurationBlock,
    directive: &'static str,
) -> Result<Option<bool>, ConfigurationValidationError> {
    let Some(entry) = last_entry(config, directive) else {
        return Ok(None);
    };
    match entry.args.as_slice() {
        [] => Ok(Some(true)),
        [ServerConfigurationValue::Boolean(value, _)] => Ok(Some(*value)),
        _ => Err(ConfigurationValidationError {
            inner: UnusableClientAuth::NotBoolean { directive }.into(),
            span: entry_span(entry),
        }),
    }
}

fn client_ca_source(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<TlsClientAuthCaSource, UnusableClientAuth> {
    let sources = entry
        .args
        .iter()
        .map(parse_client_ca_source)
        .collect::<Result<Vec<_>, _>>()?;
    let mut sources = sources.into_iter();
    let first = sources.next().ok_or(UnusableClientAuth::CaWithoutValue)?;
    if sources.any(|other| other != first) {
        return Err(UnusableClientAuth::CaWithSeveralValues);
    }
    Ok(first)
}

fn parse_client_ca_source(
    value: &ServerConfigurationValue,
) -> Result<TlsClientAuthCaSource, UnusableClientAuth> {
    if let Some(variable) = unset_variable(value) {
        return Err(UnusableClientAuth::CaWithUnsetVariable(variable.to_owned()));
    }
    let source = string_value(value).ok_or(UnusableClientAuth::CaNotAString)?;
    match source.as_str() {
        "" => Err(UnusableClientAuth::EmptyCa),
        "system" => Ok(TlsClientAuthCaSource::SystemRoots),
        "webpki" => Ok(TlsClientAuthCaSource::WebPkiRoots),
        _ => Ok(TlsClientAuthCaSource::SingleCaCert(source)),
    }
}

fn client_crl_file(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<String, UnusableClientAuth> {
    let [value] = entry.args.as_slice() else {
        return Err(UnusableClientAuth::NotOneCrlFile);
    };
    if let Some(variable) = unset_variable(value) {
        return Err(UnusableClientAuth::CrlWithUnsetVariable(
            variable.to_owned(),
        ));
    }
    string_value(value)
        .filter(|path| !path.is_empty())
        .ok_or(UnusableClientAuth::NotOneCrlFile)
}

/// The first variable of an interpolated string that [`string_value`] would
/// leave in the text as `{{name}}`.
pub(crate) fn unset_variable(value: &ServerConfigurationValue) -> Option<&str> {
    let ServerConfigurationValue::InterpolatedString(parts, _) = value else {
        return None;
    };
    parts.iter().find_map(|part| match part {
        ServerConfigurationInterpolatedStringPart::String(_) => None,
        ServerConfigurationInterpolatedStringPart::Variable(name) => {
            let is_set = name
                .strip_prefix("env.")
                .is_some_and(|name| LoadVariables.resolve_env(name).is_some());
            (!is_set).then_some(name.as_str())
        }
    })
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
    /// OCSP stapling is on unless the block has `ocsp false` or `ocsp { enabled false }`.
    #[must_use]
    pub fn from_config(config: &ServerConfigurationBlock) -> Self {
        Self {
            enabled: ocsp_disabled(config).is_none(),
        }
    }
}

impl TlsServerConfig {
    /// # Errors
    ///
    /// Returns an error if [`TlsCryptoConfig::from_config`] or
    /// [`TlsClientAuthConfig::from_config`] refuses the block.
    pub fn from_config(
        config: &ServerConfigurationBlock,
    ) -> Result<Self, ConfigurationValidationError> {
        let cert_path = collect_first_string(config, "cert");
        let key_path = collect_first_string(config, "key");

        let crypto = TlsCryptoConfig::from_config(config)?;
        let client_auth = TlsClientAuthConfig::from_config(config)?;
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

/// The variables that are known when the configuration is loaded: only `env.*`.
struct LoadVariables;

impl Variables for LoadVariables {
    fn resolve(&self, _name: &str) -> Option<String> {
        None
    }
}

pub(crate) fn string_value(value: &ServerConfigurationValue) -> Option<String> {
    value.as_string_with_interpolations(&LoadVariables)
}

/// The certificate and key files of each `negotiated_cert` directive, in their order.
#[must_use]
pub fn negotiated_certificate_files(config: &ServerConfigurationBlock) -> Vec<(String, String)> {
    let entries = config
        .directives
        .get("negotiated_cert")
        .into_iter()
        .flatten();
    entries
        .filter_map(|entry| {
            let [certificates, key] = entry.args.as_slice() else {
                return None;
            };
            string_value(certificates).zip(string_value(key))
        })
        .collect()
}

fn collect_first_string(config: &ServerConfigurationBlock, name: &str) -> Option<String> {
    config.get_value(name).and_then(string_value)
}

/// A `client_auth_ca` file that cannot be used.
#[derive(Debug)]
pub struct ClientCaError {
    pub file: String,
    pub reason: UnusableCaFile,
}

/// Why the certificates of a CA file cannot be used.
#[derive(Debug)]
pub enum UnusableCaFile {
    Unreadable(std::io::Error),
    MalformedPem(rustls_pki_types::pem::Error),
    InvalidCertificate(rustls::Error),
    NoCertificates,
}

impl std::fmt::Display for ClientCaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Cannot use the `client_auth_ca` file {:?}: ", self.file)?;
        match &self.reason {
            UnusableCaFile::Unreadable(error) => error.fmt(f),
            UnusableCaFile::MalformedPem(error) => error.fmt(f),
            UnusableCaFile::InvalidCertificate(error) => error.fmt(f),
            UnusableCaFile::NoCertificates => f.write_str("it has no PEM certificate"),
        }
    }
}

impl std::error::Error for ClientCaError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.reason {
            // `Display` already prints these errors.
            UnusableCaFile::Unreadable(error) => error.source(),
            UnusableCaFile::MalformedPem(error) => error.source(),
            UnusableCaFile::InvalidCertificate(error) => error.source(),
            UnusableCaFile::NoCertificates => None,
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
            root_store = load_ca_file(path).map_err(|reason| ClientCaError {
                file: path.clone(),
                reason,
            })?;
        }
        TlsClientAuthCaSource::SystemRoots => {
            let native_certs = rustls_native_certs::load_native_certs();
            for err in native_certs.errors {
                ferric_core::log_warn!("Failed to load native root cert: {}", err);
            }
            let (count, _) = crate::trust_anchors::add_usable(&mut root_store, native_certs.certs);
            ferric_core::log_info!("Loaded {} native root certificates", count);
        }
        TlsClientAuthCaSource::WebPkiRoots => {
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            ferric_core::log_info!(
                "Loaded {} webpki root certificates",
                webpki_roots::TLS_SERVER_ROOTS.len()
            );
        }
    }

    Ok(Arc::new(root_store))
}

/// Where the CA certificates of the operating system come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemRootsSource {
    /// The `SSL_CERT_FILE` or `SSL_CERT_DIR` environment variable.
    Environment,
    Platform,
}

/// There are CA certificates to use, but none of them can be.
#[derive(Debug)]
pub struct UnusableSystemRoots {
    pub source: SystemRootsSource,
    pub errors: Vec<rustls_native_certs::Error>,
}

impl std::fmt::Display for UnusableSystemRoots {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.source {
            SystemRootsSource::Environment => {
                "No usable CA certificate where `SSL_CERT_FILE` or `SSL_CERT_DIR` points to"
            }
            SystemRootsSource::Platform => "No CA certificate of the operating system can be used",
        })?;
        for error in &self.errors {
            write!(f, "; {error}")?;
        }
        Ok(())
    }
}

impl std::error::Error for UnusableSystemRoots {}

/// The certificate authorities that Ferric trusts as a client when the operator
/// names none: those of the operating system, or Mozilla's if it has no store.
///
/// Certificates of the operating system that cannot be used are left out and
/// logged. The result is never empty.
///
/// # Errors
///
/// Returns an error if `SSL_CERT_FILE` or `SSL_CERT_DIR` is set, or there is a
/// store, but no certificate in it can be used. Trust in Mozilla's authorities
/// would go beyond what the operator configured then.
pub fn default_server_roots() -> Result<rustls::RootCertStore, UnusableSystemRoots> {
    let is_set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    let source = if is_set("SSL_CERT_FILE") || is_set("SSL_CERT_DIR") {
        SystemRootsSource::Environment
    } else {
        SystemRootsSource::Platform
    };
    let native = rustls_native_certs::load_native_certs();
    server_roots(native.certs, native.errors, source)
}

fn server_roots(
    system_certs: Vec<rustls_pki_types::CertificateDer<'static>>,
    errors: Vec<rustls_native_certs::Error>,
    source: SystemRootsSource,
) -> Result<rustls::RootCertStore, UnusableSystemRoots> {
    let has_store = match source {
        SystemRootsSource::Environment => true,
        SystemRootsSource::Platform => !system_certs.is_empty() || !errors.is_empty(),
    };
    let mut roots = rustls::RootCertStore::empty();
    let (_, unsupported) = crate::trust_anchors::add_usable(&mut roots, system_certs);
    if roots.is_empty() && has_store {
        return Err(UnusableSystemRoots { source, errors });
    }
    for error in &errors {
        ferric_core::log_warn!("Skipped system CA certificates that could not be loaded: {error}");
    }
    if unsupported > 0 {
        ferric_core::log_warn!(
            "Skipped {unsupported} system CA certificates with an unsupported encoding"
        );
    }
    if roots.is_empty() {
        ferric_core::log_warn!("No system CA certificates found, using those of Mozilla");
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    Ok(roots)
}

fn load_ca_file(path: &str) -> Result<rustls::RootCertStore, UnusableCaFile> {
    let mut file = std::fs::File::open(path).map_err(UnusableCaFile::Unreadable)?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pki_types::CertificateDer::pem_reader_iter(&mut file) {
        let cert = cert.map_err(|e| match e {
            rustls_pki_types::pem::Error::Io(err) => UnusableCaFile::Unreadable(err),
            err @ (rustls_pki_types::pem::Error::MissingSectionEnd { .. }
            | rustls_pki_types::pem::Error::IllegalSectionStart { .. }
            | rustls_pki_types::pem::Error::Base64Decode(_)
            | rustls_pki_types::pem::Error::NoItemsFound
            | rustls_pki_types::pem::Error::SectionTooLarge
            | _) => UnusableCaFile::MalformedPem(err),
        })?;
        crate::trust_anchors::add(&mut roots, cert).map_err(UnusableCaFile::InvalidCertificate)?;
    }
    if roots.is_empty() {
        return Err(UnusableCaFile::NoCertificates);
    }
    Ok(roots)
}

fn directive_value<'a>(
    config: &'a ServerConfigurationBlock,
    name: &str,
) -> Option<(
    &'a ServerConfigurationValue,
    Option<ServerConfigurationSpan>,
)> {
    let entry = last_entry(config, name)?;
    let value = entry.get_value()?;
    Some((value, entry_span(entry)))
}

/// Where OCSP stapling was turned off; the span is `None` when the entry has no location.
struct OcspDisabledAt(Option<ServerConfigurationSpan>);

fn ocsp_disabled(config: &ServerConfigurationBlock) -> Option<OcspDisabledAt> {
    let entry = config.directives.get("ocsp")?.last()?;

    if entry
        .args
        .first()
        .and_then(ServerConfigurationValue::as_boolean)
        == Some(false)
    {
        return Some(OcspDisabledAt(entry_span(entry)));
    }

    let ocsp_block = entry.children.as_ref()?;
    let enabled_entry = ocsp_block.directives.get("enabled")?.last()?;
    if enabled_entry.get_flag() {
        None
    } else {
        Some(OcspDisabledAt(entry_span(enabled_entry)))
    }
}

/// Whether the entry is not `ticket_keys false`.
pub(crate) fn ticket_keys_enabled(entry: &ServerConfigurationDirectiveEntry) -> bool {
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
        .and_then(|entries| entries.last())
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
    validator_ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
) {
    // Invalid settings are an error of their own.
    let client_auth =
        TlsClientAuthConfig::from_config(config).unwrap_or(TlsClientAuthConfig::Disabled);
    let has_client_auth = client_auth != TlsClientAuthConfig::Disabled;
    if let TlsClientAuthConfig::Enabled {
        required,
        ca_source,
        crl_file: _,
    } = client_auth
    {
        if !required {
            validator_ctx.add_best_practice_violation(
                "`client_auth_required false` allows unauthenticated connections; if possible, prefer denying unauthenticated connections",
                last_entry(config, "client_auth_required").and_then(entry_span),
            );
        }
        match ca_source {
            TlsClientAuthCaSource::SystemRoots | TlsClientAuthCaSource::WebPkiRoots => {
                validator_ctx.add_best_practice_violation(
                    "`client_auth_ca` uses a public trust store; for mTLS, prefer a private CA bundle file that only trusts your client certificates",
                    last_entry(config, "client_auth_ca").and_then(entry_span),
                );
            }
            TlsClientAuthCaSource::SingleCaCert(_) => {}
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
        .and_then(|entries| entries.last())
        .filter(|entry| ticket_keys_enabled(entry))
        && let Some(block) = entry.children.as_ref()
    {
        if has_client_auth {
            validator_ctx.add_best_practice_violation(
                "`ticket_keys` has no effect with `client_auth`, because every connection has to check the client certificate; remove it",
                entry_span(entry),
            );
            return;
        }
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
            && let Ok(interval) = crate::tickets::rotation_interval(block)
            && interval > std::time::Duration::from_hours(24)
        {
            validator_ctx.add_best_practice_violation(
                            "`ticket_keys.rotation_interval` is longer than 24 hours; rotate session ticket keys every 12-24 hours in production",
                            last_entry(block, "rotation_interval").and_then(entry_span),
                        );
        }
    }
}

/// Validate common TLS configuration directives and emit best-practice diagnostics.
///
/// This macro validates the standard TLS directives (`cert`, `key`, `client_auth`,
/// `cipher_suite`, `ecdh_curve`, `ocsp`, `ticket_keys`)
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
           use ferric_core::config::ServerConfigurationValue;
           use ferric_core::{validate_directive, validate_nested};

           {
           let used = &mut $validator_ctx.used_directives;

           // TLS certificate configuration
           validate_directive!($config, used, cert, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
           validate_directive!($config, used, key, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});

           // mTLS configuration
           validate_directive!($config, used, client_auth, optional args(1) => [ServerConfigurationValue::Boolean(_, _)], {});
           validate_directive!($config, used, client_auth_required, optional args(1) => [ServerConfigurationValue::Boolean(_, _)], {});
           validate_directive!($config, used, client_auth_ca, optional args(*) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
           validate_directive!($config, used, client_auth_crl, optional args(*) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});

           // TLS crypto configuration
           validate_directive!($config, used, cipher_suite, optional args(*) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
           validate_directive!($config, used, ecdh_curve, optional args(*) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});

           // OCSP stapling configuration
           validate_directive!($config, used, ocsp, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)], {
                let mut ocsp_used = std::collections::HashSet::new();
                validate_nested!(ocsp, used(ocsp_used), enabled, optional args(1) => [ServerConfigurationValue::Boolean(_, _)] | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
                ferric_core::check_unused_subdirectives!(ocsp, ocsp_used, &mut $validator_ctx.diagnostics, $validator_ctx.scope.clone());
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
                 ferric_core::check_unused_subdirectives!(ticket_keys, tk_used, &mut $validator_ctx.diagnostics, $validator_ctx.scope.clone());
           });
           }

           let _only_checked_here =
               ($crate::config::TlsCryptoConfig::from_config($config)?,
                $crate::config::TlsClientAuthConfig::from_config($config)?);
           $crate::tickets::validate_ticket_keys($config)?;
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

    // Requirement: both ways to turn stapling off have an effect.
    #[test]
    fn stapling_can_be_turned_off_in_a_block() {
        let single = |name: &str, args, children| ServerConfigurationBlock {
            directives: Arc::new(
                std::iter::once((
                    name.to_owned(),
                    vec![ServerConfigurationDirectiveEntry {
                        args,
                        children,
                        span: None,
                    }],
                ))
                .collect(),
            ),
            ..ServerConfigurationBlock::default()
        };
        let flag = |value| vec![ServerConfigurationValue::Boolean(value, None)];
        let enabled = |value| Some(single("enabled", flag(value), None));
        for (config, expected) in [
            (ServerConfigurationBlock::default(), true),
            (single("ocsp", vec![], None), true),
            (single("ocsp", flag(false), None), false),
            (single("ocsp", vec![], enabled(true)), true),
            (single("ocsp", vec![], enabled(false)), false),
        ] {
            assert_eq!(OcspConfig::from_config(&config).enabled, expected);
        }
    }

    fn refusal(directives: &[(&str, &str)]) -> UnsupportedTlsCrypto {
        let error = TlsCryptoConfig::from_config(&block(directives)).unwrap_err();
        *error.inner.downcast().unwrap()
    }

    #[test]
    fn accepts_post_quantum_groups_and_tls13_suites() {
        let config = block(&[
            ("ecdh_curve", "x25519mlkem768"),
            ("ecdh_curve", "secp256r1mlkem768"),
            ("ecdh_curve", "secp384r1mlkem1024"),
            ("ecdh_curve", "mlkem768"),
            ("ecdh_curve", "mlkem1024"),
            ("cipher_suite", "TLS_AES_256_GCM_SHA384"),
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

        let defaults = TlsCryptoConfig::from_config(&block(&[])).unwrap();
        assert_eq!(defaults.kx_groups, [] as [TlsKxGroup; 0]);
        assert_eq!(defaults.cipher_suites, [] as [TlsCipherSuite; 0]);
    }

    // Requirement: a value that would not take effect is refused.
    #[test]
    fn rejects_entries_without_exactly_one_value() {
        let text = |value: &str| ServerConfigurationValue::String(value.to_owned(), None);
        for (directive, value, other) in [
            ("ecdh_curve", "x25519mlkem768", "mlkem1024"),
            (
                "cipher_suite",
                "TLS_AES_256_GCM_SHA384",
                "TLS_AES_128_GCM_SHA256",
            ),
        ] {
            for args in [
                vec![],
                vec![text(value), text(other)],
                vec![ServerConfigurationValue::Boolean(true, None)],
            ] {
                let mut config = block(&[]);
                let entry = ServerConfigurationDirectiveEntry {
                    args,
                    ..Default::default()
                };
                Arc::make_mut(&mut config.directives).insert(directive.to_owned(), vec![entry]);
                let error = TlsCryptoConfig::from_config(&config).unwrap_err();
                let error = *error.inner.downcast::<UnsupportedTlsCrypto>().unwrap();
                assert_eq!(error, UnsupportedTlsCrypto::NotOneValue { directive });
                assert!(error.to_string().contains(directive), "{error}");
            }
        }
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
    fn rejects_tls12_cipher_suites() {
        let suite = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
        assert_eq!(
            refusal(&[("cipher_suite", suite)]),
            UnsupportedTlsCrypto::CipherSuite(suite.to_owned())
        );
    }
}

#[cfg(test)]
mod diagnostics_tests {
    use super::*;
    use ferric_core::config::validator::ConfigurationValidatorContext;

    fn block(
        directives: Vec<(&str, Vec<ServerConfigurationDirectiveEntry>)>,
    ) -> ServerConfigurationBlock {
        let directives = directives.into_iter();
        ServerConfigurationBlock {
            directives: Arc::new(directives.map(|(name, e)| (name.to_owned(), e)).collect()),
            matchers: rustc_hash::FxHashMap::default(),
            span: None,
        }
    }

    fn entry(value: ServerConfigurationValue) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args: vec![value],
            ..Default::default()
        }
    }

    fn messages(config: &ServerConfigurationBlock) -> Vec<String> {
        let mut context = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        add_tls_common_best_practice_diagnostics(config, &mut context);
        let diagnostics = context.diagnostics.into_iter();
        diagnostics.map(|diagnostic| diagnostic.message).collect()
    }

    // Requirement: an operator learns that sessions are not resumed, and gets no
    // advice about keys that are not used.
    #[test]
    fn ticket_keys_with_client_auth_are_reported_as_unused() {
        let text = |value: &str| entry(ServerConfigurationValue::String(value.to_owned(), None));
        let ticket_keys = ServerConfigurationDirectiveEntry {
            children: Some(block(vec![("file", vec![text("/a.keys")])])),
            ..Default::default()
        };
        let config = block(vec![
            (
                "client_auth",
                vec![ServerConfigurationDirectiveEntry::default()],
            ),
            ("client_auth_ca", vec![text("/ca.pem")]),
            ("ticket_keys", vec![ticket_keys]),
        ]);
        let found = messages(&config);
        let [message] = found.as_slice() else {
            panic!("{found:?}");
        };
        assert!(
            message.contains("no effect with `client_auth`"),
            "{message}"
        );
    }

    // Requirement: the recommendations are about the values that count, which
    // are those of the last entry.
    #[test]
    fn recommendations_describe_the_values_in_use() {
        let flag = |value| entry(ServerConfigurationValue::Boolean(value, None));
        let number = |value| entry(ServerConfigurationValue::Number(value, None));
        let text = |value: &str| entry(ServerConfigurationValue::String(value.to_owned(), None));
        let client_auth = |name, first, second| {
            block(vec![
                ("client_auth", vec![flag(true)]),
                ("client_auth_ca", vec![text("/ca.pem")]),
                (name, vec![first, second]),
            ])
        };
        let ticket_keys = |name, first, second| {
            block(vec![(
                "ticket_keys",
                vec![ServerConfigurationDirectiveEntry {
                    children: Some(block(vec![
                        ("auto_rotate", vec![flag(true)]),
                        (name, vec![first, second]),
                    ])),
                    ..Default::default()
                }],
            )])
        };
        for (text, unusual_first, unusual_last) in [
            (
                "public trust store",
                client_auth("client_auth_ca", text("system"), text("/ca.pem")),
                client_auth("client_auth_ca", text("/ca.pem"), text("system")),
            ),
            (
                "`client_auth_required false`",
                client_auth("client_auth_required", flag(false), flag(true)),
                client_auth("client_auth_required", flag(true), flag(false)),
            ),
            (
                "max_keys",
                ticket_keys("max_keys", number(9), number(3)),
                ticket_keys("max_keys", number(3), number(9)),
            ),
            (
                "rotation_interval",
                ticket_keys("rotation_interval", text("48h"), text("12h")),
                ticket_keys("rotation_interval", text("12h"), text("48h")),
            ),
        ] {
            let found = messages(&unusual_last);
            assert!(found.iter().any(|m| m.contains(text)), "{text}: {found:?}");
            assert_eq!(messages(&unusual_first), [] as [String; 0], "{text}");
        }
    }
}

#[cfg(test)]
mod client_auth_config_tests {
    use super::*;

    fn block(directives: &[(&str, &[ServerConfigurationValue])]) -> ServerConfigurationBlock {
        let directives = directives.iter().map(|(name, values)| {
            let entry = ServerConfigurationDirectiveEntry {
                args: values.to_vec(),
                children: None,
                span: None,
            };
            ((*name).to_owned(), vec![entry])
        });
        ServerConfigurationBlock {
            directives: Arc::new(directives.collect()),
            matchers: rustc_hash::FxHashMap::default(),
            span: None,
        }
    }

    fn parse(directives: &[(&str, ServerConfigurationValue)]) -> TlsClientAuthConfig {
        let directives: Vec<_> = directives
            .iter()
            .map(|(name, value)| (*name, std::slice::from_ref(value)))
            .collect();
        TlsClientAuthConfig::from_config(&block(&directives)).unwrap()
    }

    // Requirement: a CA that cannot be read never becomes the default, which
    // trusts every public CA.
    #[test]
    fn an_unusable_ca_is_refused() {
        let text = |value: &str| ServerConfigurationValue::String(value.to_owned(), None);
        let variable = |name: &str| {
            ServerConfigurationValue::InterpolatedString(
                vec![ServerConfigurationInterpolatedStringPart::Variable(
                    name.to_owned(),
                )],
                None,
            )
        };
        for (values, expected) in [
            (vec![], UnusableClientAuth::CaWithoutValue),
            (vec![text("")], UnusableClientAuth::EmptyCa),
            (
                vec![ServerConfigurationValue::Boolean(true, None)],
                UnusableClientAuth::CaNotAString,
            ),
            (
                vec![ServerConfigurationValue::Number(1, None)],
                UnusableClientAuth::CaNotAString,
            ),
            (
                vec![text("/a.pem"), text("/b.pem")],
                UnusableClientAuth::CaWithSeveralValues,
            ),
            (vec![text("/a.pem"), text("")], UnusableClientAuth::EmptyCa),
            (
                vec![variable("env.FERRIC_TEST_UNSET_CA")],
                UnusableClientAuth::CaWithUnsetVariable("env.FERRIC_TEST_UNSET_CA".to_owned()),
            ),
            (
                vec![variable("request.host")],
                UnusableClientAuth::CaWithUnsetVariable("request.host".to_owned()),
            ),
        ] {
            let config = block(&[("client_auth", &[]), ("client_auth_ca", &values)]);
            let error = TlsClientAuthConfig::from_config(&config).unwrap_err();
            let error = error.inner.downcast::<UnusableClientAuth>().unwrap();
            assert_eq!(*error, expected, "{values:?}");
            assert!(error.to_string().contains("`client_auth_ca`"), "{error}");
        }

        // `PATH` is set wherever tests run.
        let config = block(&[
            ("client_auth", &[]),
            ("client_auth_ca", &[variable("env.PATH")]),
        ]);
        std::assert_matches!(
            TlsClientAuthConfig::from_config(&config),
            Ok(TlsClientAuthConfig::Enabled {
                ca_source: TlsClientAuthCaSource::SingleCaCert(_),
                ..
            })
        );
        for name in ["system", "webpki"] {
            let ca = text(name);
            let config = block(&[("client_auth", &[]), ("client_auth_ca", &[ca])]);
            assert_eq!(
                TlsClientAuthConfig::from_config(&config).unwrap(),
                TlsClientAuthConfig::Enabled {
                    required: true,
                    ca_source: if name == "system" {
                        TlsClientAuthCaSource::SystemRoots
                    } else {
                        TlsClientAuthCaSource::WebPkiRoots
                    },
                    crl_file: None,
                }
            );
        }
    }

    // Requirement: the other settings have no effect without `client_auth`. With
    // it, a certificate is required unless they say otherwise, and there is no
    // default for the CA.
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
        for required in [true, false] {
            let config = block(&[
                ("client_auth", &[flag(true)]),
                ("client_auth_required", &[flag(required)]),
            ]);
            let error = TlsClientAuthConfig::from_config(&config).unwrap_err();
            let error = error.inner.downcast::<UnusableClientAuth>().unwrap();
            assert_eq!(*error, UnusableClientAuth::NoCa);
        }
        assert_eq!(
            parse(&[("client_auth", flag(true)), ("client_auth_ca", ca())]),
            TlsClientAuthConfig::Enabled {
                required: true,
                ca_source: TlsClientAuthCaSource::SingleCaCert("/ca.pem".to_owned()),
                crl_file: None,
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
                crl_file: None,
            }
        );
    }

    #[test]
    fn client_auth_crl_takes_one_file() {
        let text = |text: &str| ServerConfigurationValue::String(text.to_owned(), None);
        let parse = |crl: &[ServerConfigurationValue]| {
            TlsClientAuthConfig::from_config(&block(&[
                ("client_auth", &[]),
                ("client_auth_ca", &[text("/ca.pem")]),
                ("client_auth_crl", crl),
            ]))
        };
        assert_eq!(
            parse(&[text("/crl.pem")]).unwrap(),
            TlsClientAuthConfig::Enabled {
                required: true,
                ca_source: TlsClientAuthCaSource::SingleCaCert("/ca.pem".to_owned()),
                crl_file: Some("/crl.pem".to_owned()),
            }
        );
        let unset = ServerConfigurationValue::InterpolatedString(
            vec![ServerConfigurationInterpolatedStringPart::Variable(
                "env.FERRIC_TEST_UNSET".to_owned(),
            )],
            None,
        );
        for (values, expected) in [
            (vec![], UnusableClientAuth::NotOneCrlFile),
            (vec![text("")], UnusableClientAuth::NotOneCrlFile),
            (
                vec![ServerConfigurationValue::Number(1, None)],
                UnusableClientAuth::NotOneCrlFile,
            ),
            (
                vec![text("/a.pem"), text("/b.pem")],
                UnusableClientAuth::NotOneCrlFile,
            ),
            (
                vec![unset],
                UnusableClientAuth::CrlWithUnsetVariable("env.FERRIC_TEST_UNSET".to_owned()),
            ),
        ] {
            let error = parse(&values).unwrap_err().inner;
            let error = error.downcast::<UnusableClientAuth>().unwrap();
            assert_eq!(*error, expected, "{values:?}");
            assert!(error.to_string().contains("`client_auth_crl`"), "{error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use rustls_pki_types::CertificateDer;

    use super::*;

    // Requirement: a public CA is not trusted next to the CAs of the operating
    // system, or in their place if there are some that cannot be used.
    #[test]
    fn mozilla_roots_are_only_used_without_system_roots() {
        use SystemRootsSource::{Environment, Platform};
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
        let broken = || CertificateDer::from(vec![0]);
        let missing = || {
            let path = std::path::Path::new("/nonexistent/ca.pem");
            rustls_native_certs::load_certs_from_paths(Some(path), None).errors
        };
        assert!(!missing().is_empty());

        for source in [Environment, Platform] {
            let roots = server_roots(vec![broken(), ca.der().clone()], missing(), source);
            assert_eq!(roots.unwrap().len(), 1);
            for (certs, errors) in [(vec![broken()], vec![]), (vec![], missing())] {
                assert_eq!(
                    server_roots(certs, errors, source).unwrap_err().source,
                    source
                );
            }
        }
        assert!(server_roots(vec![], vec![], Environment).is_err());
        let mozilla = server_roots(vec![], vec![], Platform).unwrap();
        assert_eq!(mozilla.len(), webpki_roots::TLS_SERVER_ROOTS.len());
    }
}
