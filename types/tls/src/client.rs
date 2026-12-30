use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, WantsClientCert};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ConfigBuilder, DigitallySignedStruct, SignatureScheme};

use crate::builder::client_config_builder;

/// How long sessions are resumed after the first of them began.
///
/// The server only shows its certificate in a full handshake. Each resumed
/// session brings tickets for the next one, so without a limit an expired
/// certificate would never be noticed.
const MAX_SESSION_AGE: Duration = Duration::from_hours(1);

/// A TLS client that resumes sessions, but checks the certificate of each server
/// at least once an hour.
#[derive(Debug)]
pub struct ResumingClient {
    current: RwLock<Generation>,
}

#[derive(Debug)]
struct Generation {
    config: Arc<ClientConfig>,
    began: Instant,
}

impl ResumingClient {
    /// Connects with the settings of `config`, but not with its sessions.
    #[must_use]
    pub fn new(config: ClientConfig) -> Self {
        Self {
            current: RwLock::new(Generation::new(config, Instant::now())),
        }
    }

    /// The configuration for a new connection. Do not keep it for later ones.
    #[must_use]
    pub fn config(&self) -> Arc<ClientConfig> {
        self.config_at(Instant::now())
    }

    fn config_at(&self, now: Instant) -> Arc<ClientConfig> {
        {
            let current = self.current.read();
            if !current.is_over(now) {
                return Arc::clone(&current.config);
            }
        }
        let mut current = self.current.write();
        // Another connection can have been faster.
        if current.is_over(now) {
            *current = Generation::new(ClientConfig::clone(&current.config), now);
        }
        Arc::clone(&current.config)
    }
}

impl Generation {
    /// Connections that still use an older generation store their tickets there,
    /// so none of them reaches this one.
    fn new(mut config: ClientConfig, now: Instant) -> Self {
        config.resumption = Resumption::default();
        Self {
            config: Arc::new(config),
            began: now,
        }
    }

    fn is_over(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.began) >= MAX_SESSION_AGE
    }
}

/// A TLS client builder that accepts every certificate of a server.
///
/// Anyone on the network path can pose as the server, so call this only for a
/// destination that the administrator marked with `no_verification`. The rules
/// of [`client_config_builder`] for key exchange and versions stay in force.
///
/// # Errors
///
/// Returns the errors of [`client_config_builder`].
pub fn unverified_client_config_builder()
-> Result<ConfigBuilder<ClientConfig, WantsClientCert>, rustls::Error> {
    let builder = client_config_builder()?;
    let schemes = builder
        .crypto_provider()
        .signature_verification_algorithms
        .supported_schemes();
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoServerVerifier { schemes })))
}

/// Accepts every certificate and signature.
#[derive(Debug)]
struct NoServerVerifier {
    /// The signature schemes that the client offers. A server whose key needs
    /// another one ends the handshake.
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for NoServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

#[cfg(test)]
mod tests {
    use rustls::HandshakeKind;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

    use super::*;
    use crate::builder::{POST_QUANTUM_KX_GROUPS, PROTOCOL_VERSIONS, server_config_builder};

    fn client_and_server() -> (ResumingClient, Arc<rustls::ServerConfig>) {
        client_and_server_with(&rcgen::PKCS_ECDSA_P256_SHA256)
    }

    /// A server with a self-signed certificate for a key of `algorithm`, and a
    /// client that trusts it.
    fn client_and_server_with(
        algorithm: &'static rcgen::SignatureAlgorithm,
    ) -> (ResumingClient, Arc<rustls::ServerConfig>) {
        let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client = client_config_builder()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let server = server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
        (ResumingClient::new(client), Arc::new(server))
    }

    /// Connects, and gives the client its tickets.
    fn connect(client: Arc<ClientConfig>, server: &Arc<rustls::ServerConfig>) -> HandshakeKind {
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = rustls::ClientConnection::new(client, name).unwrap();
        let mut server = rustls::ServerConnection::new(Arc::clone(server)).unwrap();
        while client.wants_write() || server.wants_write() {
            let mut sent = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut sent).unwrap();
            }
            let mut sent = sent.as_slice();
            while !sent.is_empty() {
                server.read_tls(&mut sent).unwrap();
                server.process_new_packets().unwrap();
            }
            let mut answer = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut answer).unwrap();
            }
            let mut answer = answer.as_slice();
            while !answer.is_empty() {
                client.read_tls(&mut answer).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        client.handshake_kind().unwrap()
    }

    // Requirement: sessions are resumed, but the certificate of the server is
    // checked at least once an hour, however often sessions are resumed.
    #[test]
    fn sessions_end_an_hour_after_the_first_one() {
        let (client, server) = client_and_server();
        let start = Instant::now();
        let kinds = [0, 20, 40, 59, 61, 80].map(|minutes| {
            let now = start + Duration::from_mins(minutes);
            connect(client.config_at(now), &server)
        });
        assert_eq!(
            kinds,
            [
                HandshakeKind::Full,
                HandshakeKind::Resumed,
                HandshakeKind::Resumed,
                HandshakeKind::Resumed,
                HandshakeKind::Full,
                HandshakeKind::Resumed,
            ]
        );
    }

    // Requirement: a connection from before the end of the hour does not hand its
    // tickets to later ones.
    #[test]
    fn late_tickets_are_not_used() {
        let (client, server) = client_and_server();
        let before = client.config();
        let after = client.config_at(Instant::now() + Duration::from_mins(61));
        assert_eq!(connect(before, &server), HandshakeKind::Full);
        assert_eq!(connect(after, &server), HandshakeKind::Full);
    }

    // Requirement: `no_verification` connects to a server with any kind of key
    // that Ferric can use for a certificate of its own.
    #[test]
    fn without_verification_every_kind_of_key_is_accepted() {
        for algorithm in [
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ED25519,
            &rcgen::PKCS_ML_DSA_44,
            &rcgen::PKCS_ML_DSA_65,
            &rcgen::PKCS_ML_DSA_87,
        ] {
            let (_, server) = client_and_server_with(algorithm);
            let client = unverified_client_config_builder()
                .unwrap()
                .with_no_client_auth();
            assert_eq!(connect(Arc::new(client), &server), HandshakeKind::Full);
        }
    }

    // Requirement: `no_verification` is about certificates only. The connection
    // still needs TLS 1.3 with a post-quantum key exchange.
    #[test]
    fn without_verification_the_key_exchange_stays_post_quantum() {
        let builder = unverified_client_config_builder().unwrap();
        let groups = |groups: &[&'static dyn rustls::crypto::SupportedKxGroup]| {
            groups.iter().map(|group| group.name()).collect::<Vec<_>>()
        };
        assert_eq!(
            groups(&builder.crypto_provider().kx_groups),
            groups(POST_QUANTUM_KX_GROUPS)
        );
        assert_eq!(PROTOCOL_VERSIONS, [&rustls::version::TLS13]);
    }
}
