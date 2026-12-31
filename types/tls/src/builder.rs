//! Reusable TLS builder utilities.
//!
//! Functions in this module take [`TlsCryptoConfig`](crate::config::TlsCryptoConfig), [`TlsClientAuthConfig`](crate::config::TlsClientAuthConfig),
//! and related types from the [`config`] module and produce
//! ready-to-use `rustls` objects. Any TLS provider can call these instead
//! of duplicating cipher/curve/version/client-auth logic.

use std::sync::Arc;

use ferric_core::config::ServerConfigurationBlock;
use ferric_core::config::validator::ConfigurationValidationError;
use ferric_core::registry::Registry;

use crate::config::{
    ClientCaError, TlsCipherSuite, TlsClientAuthConfig, TlsCryptoConfig, TlsKxGroup,
    build_root_cert_store,
};

use crate::merkle_tree::with_merkle_tree_proofs;
use crate::tickets::{
    AbandonedLocks, TicketKeyRotationConfig, TicketKeyRotator, create_ticket_keys,
    load_ticket_keys, validate_ticket_keys, validate_ticket_keys_file,
};

use rustls::crypto::aws_lc_rs::cipher_suite::{
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::crypto::aws_lc_rs::kx_group::{
    MLKEM768, MLKEM1024, SECP256R1MLKEM768, SECP384R1MLKEM1024, X25519MLKEM768,
};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{
    NoServerSessionStorage, ProducesTickets, VerifierBuilderError, WebPkiClientVerifier,
};
use rustls::version::TLS13;

/// The protocol versions Ferric negotiates, as a client and as a server.
///
/// TLS 1.3 only: the ML-KEM key exchange groups exist only in TLS 1.3.
pub static PROTOCOL_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&TLS13];

/// The key exchange groups Ferric offers and accepts, in preference order.
///
/// Every group uses ML-KEM (FIPS 203). `X25519MLKEM768` comes first because
/// browsers and most TLS libraries offer it; as a client, Ferric sends its key
/// share in the first `ClientHello`. Classical-only groups are left out, so a
/// peer without ML-KEM support fails the handshake instead of falling back.
pub static POST_QUANTUM_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    X25519MLKEM768,
    SECP256R1MLKEM768,
    SECP384R1MLKEM1024,
    MLKEM1024,
    MLKEM768,
];

/// The aws-lc-rs crypto provider restricted to post-quantum key exchange.
///
/// Every TLS client and server in Ferric starts from this provider. Under the
/// `fips` feature, groups and suites that are not FIPS-approved are removed.
#[must_use]
pub fn post_quantum_provider() -> CryptoProvider {
    let mut provider = default_provider();
    provider.kx_groups = POST_QUANTUM_KX_GROUPS.to_vec();
    provider.signature_verification_algorithms =
        with_merkle_tree_proofs(provider.signature_verification_algorithms);
    #[cfg(feature = "fips")]
    provider.kx_groups.retain(|group| group.fips());
    provider
}

/// A TLS client builder with the [`post_quantum_provider`] and
/// [`PROTOCOL_VERSIONS`].
///
/// # Errors
///
/// Returns an error if rustls rejects the provider, which only happens if it
/// is left with no cipher suites or key exchange groups.
pub fn client_config_builder()
-> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ClientConfig::builder_with_provider(Arc::new(post_quantum_provider()))
        .with_protocol_versions(PROTOCOL_VERSIONS)
}

/// A TLS server builder with the [`post_quantum_provider`] and
/// [`PROTOCOL_VERSIONS`].
///
/// # Errors
///
/// Returns an error if rustls rejects the provider, which only happens if it
/// is left with no cipher suites or key exchange groups.
pub fn server_config_builder()
-> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ServerConfig::builder_with_provider(Arc::new(post_quantum_provider()))
        .with_protocol_versions(PROTOCOL_VERSIONS)
}

/// Why the TLS settings of a server cannot be used.
#[derive(Debug)]
pub enum TlsBuildError {
    /// None of the configured cipher suites is FIPS-approved.
    NoUsableCipherSuites,
    /// None of the configured key exchange groups is FIPS-approved.
    NoUsableKxGroups,
    /// rustls refused the combination of cipher suites, groups and versions.
    CryptoProvider(rustls::Error),
    ClientCa(ClientCaError),
    ClientVerifier(VerifierBuilderError),
}

impl std::fmt::Display for TlsBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoUsableCipherSuites => {
                f.write_str("No valid cipher suites could be resolved from config")
            }
            Self::NoUsableKxGroups => {
                f.write_str("No valid key exchange groups could be resolved from config")
            }
            Self::CryptoProvider(error) => error.fmt(f),
            Self::ClientCa(error) => error.fmt(f),
            Self::ClientVerifier(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for TlsBuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NoUsableCipherSuites | Self::NoUsableKxGroups => None,
            Self::CryptoProvider(error) => error.source(),
            Self::ClientCa(error) => error.source(),
            Self::ClientVerifier(error) => error.source(),
        }
    }
}

/// Build a `CryptoProvider` with cipher suites and key exchange groups
/// from the given [`TlsCryptoConfig`].
///
/// Starts from [`post_quantum_provider`]. If `cipher_suites` or `kx_groups`
/// are empty, all of that provider's suites or groups are used. Under the
/// `fips` feature, configured values that are not FIPS-approved are left out.
///
/// # Errors
///
/// Returns an error if none of the configured cipher suites or key exchange
/// groups can be used (for example, all are filtered out under `fips`).
pub fn build_crypto_provider(crypto: &TlsCryptoConfig) -> Result<CryptoProvider, TlsBuildError> {
    let mut provider = post_quantum_provider();

    if !crypto.cipher_suites.is_empty() {
        #[cfg(feature = "fips")]
        let cipher_suites = crypto
            .cipher_suites
            .iter()
            .map(|cs| cipher_suite_to_rustls(*cs))
            .filter(rustls::SupportedCipherSuite::fips)
            .collect::<Vec<_>>();
        #[cfg(not(feature = "fips"))]
        let cipher_suites = crypto
            .cipher_suites
            .iter()
            .map(|cs| cipher_suite_to_rustls(*cs))
            .collect::<Vec<_>>();
        if cipher_suites.is_empty() {
            return Err(TlsBuildError::NoUsableCipherSuites);
        }
        provider.cipher_suites = cipher_suites;
    }

    if !crypto.kx_groups.is_empty() {
        #[cfg(feature = "fips")]
        let kx_groups = crypto
            .kx_groups
            .iter()
            .map(|kg| kx_group_to_rustls(*kg))
            .filter(|kg| kg.fips())
            .collect::<Vec<_>>();
        #[cfg(not(feature = "fips"))]
        let kx_groups = crypto
            .kx_groups
            .iter()
            .map(|kg| kx_group_to_rustls(*kg))
            .collect::<Vec<_>>();
        if kx_groups.is_empty() {
            return Err(TlsBuildError::NoUsableKxGroups);
        }
        provider.kx_groups = kx_groups;
    }

    Ok(provider)
}

const fn cipher_suite_to_rustls(cs: TlsCipherSuite) -> rustls::SupportedCipherSuite {
    match cs {
        TlsCipherSuite::Tls13Aes128GcmSha256 => TLS13_AES_128_GCM_SHA256,
        TlsCipherSuite::Tls13Aes256GcmSha384 => TLS13_AES_256_GCM_SHA384,
        TlsCipherSuite::Tls13Chacha20Poly1305Sha256 => TLS13_CHACHA20_POLY1305_SHA256,
    }
}

const fn kx_group_to_rustls(kg: TlsKxGroup) -> &'static dyn rustls::crypto::SupportedKxGroup {
    match kg {
        TlsKxGroup::X25519Mlkem768 => X25519MLKEM768,
        TlsKxGroup::Secp256r1Mlkem768 => SECP256R1MLKEM768,
        TlsKxGroup::Secp384r1Mlkem1024 => SECP384R1MLKEM1024,
        TlsKxGroup::Mlkem768 => MLKEM768,
        TlsKxGroup::Mlkem1024 => MLKEM1024,
    }
}

/// How a server resumes the sessions of returning clients.
#[derive(Debug, Clone)]
pub enum SessionResumption {
    /// Every connection does a full handshake.
    Disabled,
    Tickets(Arc<dyn ProducesTickets>),
    /// The session cache of rustls, for when no ticket key can be made.
    InMemory,
}

impl SessionResumption {
    /// Reads the `ticket_keys` of a `tls` block. The `registry` is the one of this
    /// start or reload.
    ///
    /// With `client_auth`, sessions are never resumed: rustls does not look at
    /// the client certificate again when it resumes one, does not limit the age
    /// of a session, and issues a new ticket each time. A client could stay
    /// connected long after its certificate has expired.
    ///
    /// # Errors
    ///
    /// Returns an error with its location if a `client_auth*` or `ticket_keys`
    /// setting is invalid.
    pub fn from_config(
        config: &ServerConfigurationBlock,
        registry: &Registry,
    ) -> Result<Self, ConfigurationValidationError> {
        match TlsClientAuthConfig::from_config(config)? {
            TlsClientAuthConfig::Enabled { .. } => {
                validate_ticket_keys(config)?;
                Ok(Self::Disabled)
            }
            TlsClientAuthConfig::Disabled => {
                let rotation = TicketKeyRotationConfig::from_config(config)?;
                let ticketer = build_ticketer(rotation, &registry.shared());
                Ok(ticketer.map_or(Self::InMemory, Self::Tickets))
            }
        }
    }

    /// Sets up a `server` that was just built.
    pub fn apply_to(&self, server: &mut rustls::ServerConfig) {
        match self {
            Self::Disabled => {
                server.session_storage = Arc::new(NoServerSessionStorage {});
                server.send_tls13_tickets = 0;
                server.max_tls13_tickets = 0;
            }
            Self::Tickets(ticketer) => server.ticketer = Arc::clone(ticketer),
            Self::InMemory => {}
        }
    }
}

/// Builds the ticketer of the `ticket_keys` block, or one with random keys.
fn build_ticketer(
    rot_config: Option<TicketKeyRotationConfig>,
    abandoned: &AbandonedLocks,
) -> Option<Arc<dyn ProducesTickets>> {
    let Some(rot_config) = rot_config else {
        return rustls::crypto::aws_lc_rs::Ticketer::new().ok();
    };

    if !std::path::Path::new(&rot_config.file).exists() {
        if rot_config.rotation_interval.is_none() {
            ferric_core::log_warn!(
                "Ticket keys file {} does not exist and auto-rotation is disabled; \
                TLS session tickets use random keys in memory",
                rot_config.file
            );
            return rustls::crypto::aws_lc_rs::Ticketer::new().ok();
        }
        if let Err(e) = create_ticket_keys(&rot_config.file, rot_config.max_keys, abandoned) {
            ferric_core::log_warn!("Failed to generate initial ticket keys: {e}");
            return rustls::crypto::aws_lc_rs::Ticketer::new().ok();
        }
    } else if let Err(e) = validate_ticket_keys_file(&rot_config.file) {
        ferric_core::log_warn!("Invalid ticket keys file: {e}");
        return rustls::crypto::aws_lc_rs::Ticketer::new().ok();
    }

    match load_ticket_keys(&rot_config.file) {
        Ok(ticket_keys) => {
            ferric_core::log_info!(
                "Loaded {} ticket keys from {}{}",
                ticket_keys.len(),
                rot_config.file,
                rot_config
                    .rotation_interval
                    .map_or_else(String::new, |interval| {
                        format!(" (rotation interval: {interval:?})")
                    })
            );

            match TicketKeyRotator::new(
                &ticket_keys,
                rot_config.rotation_interval,
                rot_config.file.clone(),
                rot_config.max_keys,
            ) {
                Ok(rotator) => {
                    if let Some(interval) = rot_config.rotation_interval {
                        ferric_core::log_info!(
                            "TLS session ticket key rotation enabled \
                              (interval: {:?}, max_keys: {})",
                            interval,
                            rot_config.max_keys
                        );
                    }
                    Some(Arc::new(rotator) as Arc<dyn ProducesTickets>)
                }
                Err(e) => {
                    ferric_core::log_warn!("Failed to create ticket key rotator: {e}");
                    rustls::crypto::aws_lc_rs::Ticketer::new().ok()
                }
            }
        }
        Err(e) => {
            ferric_core::log_warn!("Failed to load ticket keys: {e}");
            rustls::crypto::aws_lc_rs::Ticketer::new().ok()
        }
    }
}

/// Build a `ClientCertVerifier` from [`TlsClientAuthConfig`].
///
/// When client authentication is disabled, returns
/// `WebPkiClientVerifier::no_client_auth()`. When it is enabled but not
/// `required`, clients may connect without a certificate.
///
/// The `provider` is forwarded to `WebPkiClientVerifier::builder_with_provider`
/// so the verifier uses the same crypto backend.
///
/// # Errors
///
/// Returns an error if the CA source cannot be loaded or the verifier cannot
/// be built from it.
pub fn build_client_cert_verifier(
    client_auth: &TlsClientAuthConfig,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ClientCertVerifier>, TlsBuildError> {
    let (required, ca_source) = match client_auth {
        TlsClientAuthConfig::Disabled => return Ok(WebPkiClientVerifier::no_client_auth()),
        TlsClientAuthConfig::Enabled {
            required,
            ca_source,
        } => (*required, ca_source),
    };

    let root_store = build_root_cert_store(ca_source).map_err(TlsBuildError::ClientCa)?;

    let mut builder = WebPkiClientVerifier::builder_with_provider(root_store, provider.clone());

    if !required {
        builder = builder.allow_unauthenticated();
    }

    builder.build().map_err(TlsBuildError::ClientVerifier)
}

/// Build a `rustls::ConfigBuilder` for a server, pre-configured with
/// crypto, protocol versions, and client certificate verifier.
///
/// # Errors
///
/// Returns an error if the crypto provider, protocol versions or client
/// certificate verifier cannot be built from the configuration.
pub fn build_server_config_builder(
    crypto: &TlsCryptoConfig,
    client_auth: &TlsClientAuthConfig,
) -> Result<
    rustls::ConfigBuilder<rustls::ServerConfig, rustls::server::WantsServerCert>,
    TlsBuildError,
> {
    let provider = Arc::new(build_crypto_provider(crypto)?);
    let client_verifier = build_client_cert_verifier(client_auth, &provider)?;

    Ok(rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(PROTOCOL_VERSIONS)
        .map_err(TlsBuildError::CryptoProvider)?
        .with_client_cert_verifier(client_verifier))
}

/// A copy of `server` for QUIC. `server` was built from `crypto` and
/// `client_auth`.
///
/// The first packets of a QUIC connection use the AEAD of
/// `TLS_AES_128_GCM_SHA256` (RFC 9001 section 5.2), and rustls takes it from
/// the cipher suites of the configuration. If `crypto` leaves the suite out,
/// the copy has it as its last choice. It is then negotiated only with a client
/// that offers no suite of `server`, and the caller must refuse such a client.
///
/// # Errors
///
/// Returns the errors of [`build_server_config_builder`].
pub fn quic_server_config(
    server: &rustls::ServerConfig,
    crypto: &TlsCryptoConfig,
    client_auth: &TlsClientAuthConfig,
) -> Result<rustls::ServerConfig, TlsBuildError> {
    let has_initial_suite = server
        .crypto_provider()
        .cipher_suites
        .contains(&TLS13_AES_128_GCM_SHA256);
    if has_initial_suite {
        return Ok(server.clone());
    }
    let mut crypto = crypto.clone();
    crypto
        .cipher_suites
        .push(TlsCipherSuite::Tls13Aes128GcmSha256);
    let mut quic = build_server_config_builder(&crypto, client_auth)?
        .with_cert_resolver(Arc::clone(&server.cert_resolver));
    quic.ignore_client_order = true;
    quic.session_storage = Arc::clone(&server.session_storage);
    quic.ticketer = Arc::clone(&server.ticketer);
    quic.send_tls13_tickets = server.send_tls13_tickets;
    quic.max_tls13_tickets = server.max_tls13_tickets;
    Ok(quic)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{TlsClientAuthCaSource, UnusableCaFile};
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, X25519};
    use rustls::pki_types::pem;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

    /// A self-signed certificate for `localhost` and a root store that trusts it.
    fn test_identity() -> (
        CertificateDer<'static>,
        PrivateKeyDer<'static>,
        rustls::RootCertStore,
    ) {
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key_pair)
            .unwrap();
        let cert_der = cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        (cert_der, key, roots)
    }

    /// Run a handshake in memory and return the group the server chose.
    fn handshake(
        server: rustls::ServerConfig,
        client: rustls::ClientConfig,
    ) -> Result<rustls::NamedGroup, rustls::Error> {
        let mut client = rustls::ClientConnection::new(
            Arc::new(client),
            ServerName::try_from("localhost").unwrap(),
        )?;
        let mut server = rustls::ServerConnection::new(Arc::new(server))?;
        while client.is_handshaking() || server.is_handshaking() {
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            server.read_tls(&mut buf.as_slice()).unwrap();
            server.process_new_packets()?;
            buf.clear();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            client.read_tls(&mut buf.as_slice()).unwrap();
            client.process_new_packets()?;
        }
        Ok(server.negotiated_key_exchange_group().unwrap().name())
    }

    fn ferric_server(
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> rustls::ServerConfig {
        server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap()
    }

    /// A client config with the given groups, trusting `roots`.
    fn client_with(
        groups: Vec<&'static dyn SupportedKxGroup>,
        roots: rustls::RootCertStore,
    ) -> rustls::ClientConfig {
        let mut provider = default_provider();
        provider.kx_groups = groups;
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(PROTOCOL_VERSIONS)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth()
    }

    #[test]
    fn provider_offers_only_post_quantum_groups_and_tls13_suites() {
        let provider = post_quantum_provider();
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups,
            [
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::secp256r1MLKEM768,
                rustls::NamedGroup::secp384r1MLKEM1024,
                rustls::NamedGroup::MLKEM1024,
                rustls::NamedGroup::MLKEM768,
            ]
        );
        // AES-128-GCM and AES-256-GCM, plus ChaCha20-Poly1305 outside FIPS builds.
        let expected_suites = if cfg!(feature = "fips") { 2 } else { 3 };
        assert_eq!(provider.cipher_suites.len(), expected_suites);
        assert!(
            provider
                .cipher_suites
                .iter()
                .all(|suite| suite.version() == &TLS13)
        );
    }

    #[test]
    fn server_negotiates_hybrid_ml_kem_with_a_browser_like_client() {
        let (cert, key, roots) = test_identity();
        let server = server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let client = client_with(vec![X25519MLKEM768, X25519], roots);
        assert_eq!(
            handshake(server, client).unwrap(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn server_refuses_a_client_without_ml_kem() {
        let (cert, key, roots) = test_identity();
        let client = client_with(vec![X25519, SECP256R1], roots);
        assert_eq!(
            handshake(ferric_server(cert, key), client).unwrap_err(),
            rustls::PeerIncompatible::NoKxGroupsInCommon.into()
        );
    }

    /// A `ClientHello` record. It has the extension `supported_versions` if
    /// `versions` is given, and it is otherwise acceptable to Ferric.
    fn client_hello(versions: Option<&[u8]>) -> Vec<u8> {
        let mut extensions = vec![
            0x00, 0x0a, 0, 4, 0, 2, 0x11, 0xec, // supported_groups: X25519MLKEM768
            0x00, 0x0d, 0, 4, 0, 2, 0x04, 0x03, // signature_algorithms: ECDSA with P-256
            0x00, 0x33, 0, 2, 0, 0, // key_share: none yet
        ];
        if let Some(versions) = versions {
            let len = u8::try_from(versions.len()).unwrap();
            extensions.extend([0x00, 0x2b, 0, len + 1, len]);
            extensions.extend(versions);
        }

        let mut body = vec![0x03, 0x03]; // legacy_version: TLS 1.2
        body.extend([0x5a; 32]); // random
        body.push(0); // session ID
        // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 and TLS_AES_128_GCM_SHA256
        body.extend([0, 4, 0xc0, 0x2b, 0x13, 0x01]);
        body.extend([1, 0]); // compression methods
        body.extend(u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend(extensions);

        let len = u16::try_from(body.len()).unwrap();
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend((len + 4).to_be_bytes());
        record.extend([0x01, 0x00]);
        record.extend(len.to_be_bytes());
        record.extend(body);
        record
    }

    /// Ferric's reaction to a client's first bytes, and the bytes it sends back.
    fn answer(mut client_hello: &[u8]) -> (Result<(), rustls::Error>, Vec<u8>) {
        let (cert, key, _) = test_identity();
        let mut server = rustls::ServerConnection::new(Arc::new(ferric_server(cert, key))).unwrap();
        server.read_tls(&mut client_hello).unwrap();
        let result = server.process_new_packets().map(|_| ());
        let mut sent = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut sent).unwrap();
        }
        (result, sent)
    }

    // RFC 8446 section 4.2.1: a server without a common version sends the alert
    // "protocol_version". The rustls client cannot offer TLS 1.2, so the
    // messages are written by hand.
    #[test]
    fn server_refuses_tls12() {
        const HANDSHAKE: u8 = 22;
        const FATAL_PROTOCOL_VERSION: [u8; 7] = [21, 0x03, 0x03, 0, 2, 2, 70];

        // The same hello with TLS 1.3 is answered, with a HelloRetryRequest.
        let (result, sent) = answer(&client_hello(Some(&[0x03, 0x04])));
        assert_eq!(result, Ok(()));
        assert_eq!(sent.first(), Some(&HANDSHAKE));

        for (versions, reason) in [
            (
                Some(&[0x03, 0x03][..]),
                rustls::PeerIncompatible::Tls12NotOfferedOrEnabled,
            ),
            (
                None,
                rustls::PeerIncompatible::SupportedVersionsExtensionRequired,
            ),
        ] {
            let (result, sent) = answer(&client_hello(versions));
            assert_eq!(result, Err(reason.into()));
            assert_eq!(sent, FATAL_PROTOCOL_VERSION);
        }
    }

    #[test]
    fn client_refuses_a_server_without_ml_kem() {
        let (cert, key, roots) = test_identity();
        let mut provider = default_provider();
        provider.kx_groups = vec![X25519, SECP256R1];
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let client = client_config_builder()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        assert_eq!(
            handshake(server, client).unwrap_err(),
            rustls::PeerIncompatible::NoKxGroupsInCommon.into()
        );
    }

    #[test]
    fn client_negotiates_hybrid_ml_kem_with_a_ferric_server() {
        let (cert, key, roots) = test_identity();
        let server = server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let client = client_config_builder()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        assert_eq!(
            handshake(server, client).unwrap(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    // Requirement: each failure keeps its own class, and a message that already
    // contains the wrapped error is not repeated by the error chain.
    #[test]
    fn client_ca_failures_are_told_apart() {
        let directory = tempfile::tempdir().unwrap();
        let ca_file = |name: &str, content: &str| {
            let path = directory.path().join(name);
            std::fs::write(&path, content).unwrap();
            path.display().to_string()
        };
        let verifier = |path: String| {
            let client_auth = TlsClientAuthConfig::Enabled {
                required: true,
                ca_source: TlsClientAuthCaSource::SingleCaCert(path),
            };
            let provider = Arc::new(post_quantum_provider());
            let error = build_client_cert_verifier(&client_auth, &provider).unwrap_err();
            let text = error.to_string();
            assert!(std::error::Error::source(&error).is_none());
            let TlsBuildError::ClientCa(ClientCaError { file, reason }) = error else {
                panic!("{error:?}");
            };
            assert!(text.contains(&format!("{file:?}")), "{text}");
            (text, reason)
        };

        let missing = directory.path().join("missing.pem").display().to_string();
        let (text, reason) = verifier(missing.clone());
        std::assert_matches!(
            reason,
            UnusableCaFile::Unreadable(error) if error.kind() == std::io::ErrorKind::NotFound
        );
        let cause = std::fs::read(missing).unwrap_err().to_string();
        assert!(text.ends_with(&cause), "{text}");

        let (text, reason) = verifier(ca_file(
            "truncated.pem",
            "-----BEGIN CERTIFICATE-----\nAAAA\n",
        ));
        std::assert_matches!(
            reason,
            UnusableCaFile::MalformedPem(pem::Error::MissingSectionEnd { .. })
        );
        assert!(text.contains("missing section end marker:"), "{text}");
        let not_base64 = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
        std::assert_matches!(
            verifier(ca_file("base64.pem", not_base64)).1,
            UnusableCaFile::MalformedPem(pem::Error::Base64Decode(_))
        );

        let not_a_certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        std::assert_matches!(
            verifier(ca_file("invalid.pem", not_a_certificate)).1,
            UnusableCaFile::InvalidCertificate(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding
            ))
        );
        std::assert_matches!(
            verifier(ca_file("empty.pem", "")).1,
            UnusableCaFile::NoCertificates
        );
    }

    #[test]
    fn build_crypto_provider_keeps_the_configured_groups() {
        let crypto = TlsCryptoConfig {
            cipher_suites: vec![TlsCipherSuite::Tls13Aes128GcmSha256],
            kx_groups: vec![TlsKxGroup::Mlkem1024],
        };
        let provider = build_crypto_provider(&crypto).unwrap();
        assert_eq!(provider.cipher_suites.len(), 1);
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), rustls::NamedGroup::MLKEM1024);
    }
}
