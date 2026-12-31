use std::sync::{Arc, OnceLock};

use ferric_observability::log_output::with_causes;
use ferric_tls::builder::client_config_builder;
use ferric_tls::client::{ResumingClient, unverified_client_config_builder};
use ferric_tls::trust_anchors;
use rustls::{ClientConfig, RootCertStore};

use crate::config::tls_files::{TlsFileStore, TlsFiles};
use crate::recent::RecentCache;
use crate::types::upstream::{CaBundle, MtlsCredentials, ServerVerification, UpstreamProtocol};

/// All settings of a TLS client. Connections share sessions only if these are
/// equal, so none resumes a session that began with another client certificate
/// or with other trusted authorities.
///
/// The files count by their content, so the paths that a request can spell in
/// many ways do not add clients.
#[derive(PartialEq, Eq, Hash)]
struct TlsClientKey {
    protocol: UpstreamProtocol,
    verification: ServerVerification,
    credentials: Option<Arc<MtlsCredentials>>,
    ca_bundle: Option<Arc<CaBundle>>,
}

/// What upstream connections share until the next configuration load.
#[derive(Default)]
struct TlsClientCache {
    clients: parking_lot::RwLock<RecentCache<TlsClientKey, ResumingClient>>,
    default_roots: OnceLock<Arc<RootCertStore>>,
}

/// The certificate files of upstreams and the TLS clients that use them.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UpstreamTls {
    files: TlsFileStore,
    clients: arc_swap::ArcSwap<TlsClientCache>,
}

impl UpstreamTls {
    pub(crate) const fn files(&self) -> &TlsFileStore {
        &self.files
    }

    /// Uses `files`, those of a new configuration, and forgets the TLS sessions.
    pub(crate) fn on_reload(&self, files: TlsFiles) {
        files.install(&self.files);
        self.clients.store(Arc::default());
    }

    /// The settings for a connection, with the sessions of earlier ones.
    ///
    /// # Errors
    ///
    /// When rustls rejects the crypto provider of Ferric.
    pub(crate) fn client_config(
        &self,
        protocol: UpstreamProtocol,
        verification: ServerVerification,
        credentials: Option<Arc<MtlsCredentials>>,
        ca_bundle: Option<Arc<CaBundle>>,
    ) -> Result<Arc<ClientConfig>, rustls::Error> {
        let key = TlsClientKey {
            protocol,
            verification,
            credentials,
            ca_bundle,
        };
        Ok(self.clients.load().client(key)?.config())
    }
}

/// The certificate authorities of the operating system and of Mozilla, for
/// upstreams without `ca`.
///
/// System certificates that cannot be used are left out and logged.
fn default_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for error in &native.errors {
        ferric_core::log_warn!(
            "Reverse proxy: skipped system CA certificates that could not be loaded: {}",
            with_causes(error)
        );
    }
    let (_, unsupported) = trust_anchors::add_usable(&mut roots, native.certs);
    if unsupported > 0 {
        ferric_core::log_warn!(
            "Reverse proxy: skipped {unsupported} system CA certificates with an unsupported encoding"
        );
    }
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

fn build_tls_config(
    key: &TlsClientKey,
    cache: &TlsClientCache,
) -> Result<ClientConfig, rustls::Error> {
    let roots = match (key.verification, &key.ca_bundle) {
        (ServerVerification::Skip, _) => None,
        (ServerVerification::Verify, Some(bundle)) => Some(bundle.roots()),
        (ServerVerification::Verify, None) => {
            let roots = cache
                .default_roots
                .get_or_init(|| Arc::new(default_roots()));
            Some(Arc::clone(roots))
        }
    };
    let requested = roots.as_deref().map_or_default(trust_anchors::requested);
    let builder = match roots {
        Some(roots) => client_config_builder()?.with_root_certificates(roots),
        None => unverified_client_config_builder()?,
    };
    let mut tls_client_config = if let Some(credentials) = &key.credentials {
        builder.with_client_cert_resolver(credentials.resolver())
    } else {
        builder.with_no_client_auth()
    };

    if !requested.is_empty() {
        tls_client_config.trust_anchors = Some(requested);
    }
    tls_client_config.alpn_protocols = match key.protocol {
        UpstreamProtocol::Http1 => vec![b"http/1.1".to_vec()],
        UpstreamProtocol::PreferHttp2 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        UpstreamProtocol::Http2Only => vec![b"h2".to_vec()],
        UpstreamProtocol::Http3Only => vec![b"h3".to_vec()],
    };

    Ok(tls_client_config)
}

impl TlsClientCache {
    fn client(&self, key: TlsClientKey) -> Result<Arc<ResumingClient>, rustls::Error> {
        let known = self.clients.read().get(&key);
        if let Some(client) = known {
            return Ok(client);
        }
        let client = Arc::new(ResumingClient::new(build_tls_config(&key, self)?));
        let mut clients = self.clients.write();
        // Another connection can have been faster.
        if let Some(client) = clients.get(&key) {
            return Ok(client);
        }
        clients.remember(key, Arc::clone(&client));
        drop(clients);
        Ok(client)
    }
}

#[cfg(test)]
mod tests {
    use rustls::HandshakeKind;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::server::WebPkiClientVerifier;

    use super::*;
    use crate::recent::MAX_RECENT;

    struct Identity {
        cert: CertificateDer<'static>,
        key: PrivatePkcs8KeyDer<'static>,
    }

    impl Identity {
        fn new() -> Self {
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            Self {
                cert: cert.der().clone(),
                key: PrivatePkcs8KeyDer::from(key.serialize_der()),
            }
        }

        fn key(&self) -> PrivateKeyDer<'static> {
            PrivateKeyDer::Pkcs8(self.key.clone_key())
        }

        /// As read from its files.
        fn credentials(&self) -> Arc<MtlsCredentials> {
            let credentials = MtlsCredentials::new(vec![self.cert.clone()], self.key());
            Arc::new(credentials.unwrap())
        }
    }

    /// As read from a file with the certificates of `authorities`.
    fn bundle(authorities: &[&Identity]) -> Arc<CaBundle> {
        let certificates = authorities.iter().map(|identity| identity.cert.clone());
        let (bundle, _) = CaBundle::new(certificates.collect()).unwrap();
        Arc::new(bundle)
    }

    // Requirement: a backend is told which Merkle Tree CAs `ca` has, because it can only then use
    // their certificates.
    #[test]
    fn merkle_tree_authorities_are_requested() {
        use rustls::pki_types::pem::PemObject as _;

        let merkle_tree = include_bytes!("../../../../types/tls/src/merkle_tree/verify/ca.pem");
        let merkle_tree = CertificateDer::from_pem_slice(merkle_tree).unwrap();
        let requested = |certificate: CertificateDer<'static>| {
            let (ca_bundle, left_out) = CaBundle::new(vec![certificate]).unwrap();
            assert_eq!(left_out, 0);
            let key = TlsClientKey {
                protocol: UpstreamProtocol::PreferHttp2,
                verification: ServerVerification::Verify,
                credentials: None,
                ca_bundle: Some(Arc::new(ca_bundle)),
            };
            let config = build_tls_config(&key, &TlsClientCache::default()).unwrap();
            config.trust_anchors.map(|ids| ids.len())
        };
        assert_eq!(requested(merkle_tree), Some(1));
        assert_eq!(requested(Identity::new().cert), None);
    }

    /// A backend that asks for a certificate of one of `clients`.
    fn backend(identity: &Identity, clients: &[&Identity]) -> Arc<rustls::ServerConfig> {
        let mut roots = RootCertStore::empty();
        for client in clients {
            roots.add(client.cert.clone()).unwrap();
        }
        let provider = Arc::new(ferric_tls::builder::post_quantum_provider());
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
        let config = ferric_tls::builder::server_config_builder()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![identity.cert.clone()], identity.key())
            .unwrap();
        Arc::new(config)
    }

    /// Connects, and returns the kind of the handshake and the certificate that
    /// the backend takes the client for.
    fn connect(
        cache: &TlsClientCache,
        backend: &Arc<rustls::ServerConfig>,
        credentials: Arc<MtlsCredentials>,
        ca_bundle: Option<Arc<CaBundle>>,
    ) -> Result<(HandshakeKind, CertificateDer<'static>), rustls::Error> {
        let client = cache.client(TlsClientKey {
            protocol: UpstreamProtocol::PreferHttp2,
            verification: ServerVerification::Verify,
            credentials: Some(credentials),
            ca_bundle,
        })?;
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = rustls::ClientConnection::new(client.config(), name)?;
        let mut server = rustls::ServerConnection::new(Arc::clone(backend))?;
        while client.wants_write() || server.wants_write() {
            let mut sent = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut sent).unwrap();
            }
            let mut sent = sent.as_slice();
            while !sent.is_empty() {
                server.read_tls(&mut sent).unwrap();
                server.process_new_packets()?;
            }
            let mut answer = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut answer).unwrap();
            }
            let mut answer = answer.as_slice();
            while !answer.is_empty() {
                client.read_tls(&mut answer).unwrap();
                client.process_new_packets()?;
            }
        }
        let certificate = server.peer_certificates().unwrap()[0].clone();
        Ok((client.handshake_kind().unwrap(), certificate))
    }

    // Requirement: connections with a client certificate and `ca` resume the
    // sessions of earlier ones with the same files, and the backend still knows
    // the client.
    #[test]
    fn sessions_with_a_client_certificate_are_resumed() {
        let (server, client) = (Identity::new(), Identity::new());
        let backend = backend(&server, &[&client]);
        let cache = TlsClientCache::default();
        for kind in [
            HandshakeKind::Full,
            HandshakeKind::Resumed,
            HandshakeKind::Resumed,
        ] {
            let connection = connect(
                &cache,
                &backend,
                client.credentials(),
                Some(bundle(&[&server])),
            );
            assert_eq!(connection, Ok((kind, client.cert.clone())));
        }
        assert_eq!(cache.clients.read().len(), 1);
    }

    // Requirement: a connection never takes over the session of another client
    // certificate, or the trust of another `ca`.
    #[test]
    fn other_certificates_and_authorities_do_not_share_sessions() {
        let [server, client, other] = [(); 3].map(|()| Identity::new());
        let backend = backend(&server, &[&client, &other]);
        let cache = TlsClientCache::default();
        let connect = |client: &Identity, ca_bundle| {
            connect(&cache, &backend, client.credentials(), ca_bundle)
        };

        let first = connect(&client, Some(bundle(&[&server])));
        assert_eq!(first, Ok((HandshakeKind::Full, client.cert.clone())));
        let first = connect(&other, Some(bundle(&[&server])));
        assert_eq!(first, Ok((HandshakeKind::Full, other.cert.clone())));
        let first = connect(&client, Some(bundle(&[&server, &other])));
        assert_eq!(first, Ok((HandshakeKind::Full, client.cert.clone())));

        // The certificate of the backend is not from this authority.
        for ca_bundle in [Some(bundle(&[&other])), None] {
            connect(&client, ca_bundle).unwrap_err();
        }

        let again = connect(&other, Some(bundle(&[&server])));
        assert_eq!(again, Ok((HandshakeKind::Resumed, other.cert.clone())));
    }

    // Requirement: certificates that depend on the request do not fill the memory.
    #[test]
    fn the_number_of_clients_is_limited() {
        let identity = Identity::new();
        let cache = TlsClientCache::default();
        for number in 1..=MAX_RECENT + 10 {
            let intermediate = CertificateDer::from(number.to_be_bytes().to_vec());
            let chain = vec![identity.cert.clone(), intermediate];
            let credentials = MtlsCredentials::new(chain, identity.key()).unwrap();
            cache
                .client(TlsClientKey {
                    protocol: UpstreamProtocol::Http1,
                    verification: ServerVerification::Verify,
                    credentials: Some(Arc::new(credentials)),
                    ca_bundle: Some(bundle(&[&identity])),
                })
                .unwrap();
        }
        assert_eq!(cache.clients.read().len(), MAX_RECENT);
    }
}
