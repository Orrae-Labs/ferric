//! TLS resolvers for ACME-managed certificates.
//!
//! Provides:
//! - `AcmeResolver`: Resolves the certified key obtained via ACME.
//! - `TlsAcmeResolver`: Wraps an `AcmeResolver` and optionally TLS-ALPN-01
//!   challenge locks to implement `TlsResolver`.

use std::sync::Arc;

use ferric_tls::TlsResolver;
use ferric_tls::builder::SessionResumption;
use ferric_tls::negotiation::negotiate;
use rustls::server::{ClientHello, ResolvedServerCert, ResolvesServerCert, ServerConfig};
use rustls::sign::CertifiedKey;
use tokio_rustls::StartHandshake;
use tokio_rustls::server::TlsStream;

use crate::challenge::ACME_TLS_ALPN_NAME;
use crate::config::{ServedCertificate, SniResolverLock};
use crate::on_demand::{OnDemandBlock, OnDemandRequest};

/// Where an `AcmeResolver` finds the certificate for a handshake.
#[derive(Debug)]
pub enum AcmeResolverInner {
    Eager(ServedCertificate),
    OnDemand(SniResolverLock),
}

impl AcmeResolverInner {
    /// The certificate of the host that a client names in the handshake.
    fn certificate(&self, server_name: Option<&str>) -> Option<ServedCertificate> {
        match self {
            Self::Eager(certificate) => Some(certificate.clone()),
            Self::OnDemand(certificates) => certificates.read().get(server_name?).cloned(),
        }
    }
}

/// Resolves the ACME-obtained certificate for a handshake from its
/// [`AcmeResolverInner`] source, and queues an on-demand request when there is
/// none yet.
///
/// Used as the inner resolver in `TlsAcmeResolver`.
#[derive(Debug)]
pub struct AcmeResolver {
    pub(crate) source: AcmeResolverInner,
    on_demand_tx: Option<(async_channel::Sender<OnDemandRequest>, OnDemandBlock)>,
}

impl AcmeResolver {
    #[must_use]
    pub const fn new(
        source: AcmeResolverInner,
        on_demand_tx: Option<(async_channel::Sender<OnDemandRequest>, OnDemandBlock)>,
    ) -> Self {
        Self {
            source,
            on_demand_tx,
        }
    }
}

impl ResolvesServerCert for AcmeResolver {
    fn resolve(&self, client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let server_name = client_hello.server_name();
        let certified_key = self
            .source
            .certificate(server_name)
            .and_then(|certificate| certificate.key.read().clone());

        if certified_key.is_none()
            && let Some((tx, block)) = &self.on_demand_tx
            && let Some(server_name) = server_name
        {
            // The send fails when too many requests wait, and the next
            // handshake asks again.
            let _request_not_queued = tx.try_send(OnDemandRequest {
                sni_hostname: server_name.to_string(),
                block: block.clone(),
            });
        }

        certified_key
    }

    fn resolve_path(&self, client_hello: ClientHello<'_>) -> Option<ResolvedServerCert> {
        let negotiated = self
            .source
            .certificate(client_hello.server_name())
            .map_or_default(|certificate| Arc::clone(&certificate.negotiated.read()));
        negotiate(&negotiated, client_hello, || {
            self.resolve(client_hello).map(ResolvedServerCert::from)
        })
    }
}

use ferric_tls::config::OcspConfig;

/// A `TlsResolver` implementation for ACME-managed TLS.
///
/// Uses `LazyConfigAcceptor` to inspect the `ClientHello` before committing to a
/// `ServerConfig`. If the client sends the `acme-tls/1` ALPN, the resolver looks
/// up the matching challenge certificate from the shared TLS-ALPN-01 locks.
pub struct TlsAcmeResolver {
    /// The configuration of every handshake but those of challenges. They share
    /// it, because it holds the sessions that clients can resume.
    tls_config: Arc<ServerConfig>,
    acme_resolver: Arc<AcmeResolver>,
    tls_alpn_01_resolvers:
        Option<Arc<parking_lot::RwLock<Vec<crate::challenge::TlsAlpn01DataLock>>>>,
    /// Shared file cache dirs for distributed TLS-ALPN-01 fallback.
    challenge_cache_dirs: Arc<parking_lot::RwLock<Vec<std::path::PathBuf>>>,
}

pub type OcspHandle = Option<ferric_ocsp::OcspServiceHandle>;

/// Per-listener settings applied to every served `ServerConfig`.
pub struct TlsServingOptions {
    pub alpn_protocols: Vec<Vec<u8>>,
    /// Set when OCSP stapling is enabled; see [`get_ocsp_handle_if_enabled`].
    pub ocsp_handle: OcspHandle,
    pub resumption: SessionResumption,
}

impl TlsAcmeResolver {
    /// `on_demand_tx` is set in on-demand mode only, with the host block of the resolver.
    #[must_use]
    pub fn new(
        tls_config_builder: rustls::ConfigBuilder<
            rustls::ServerConfig,
            rustls::server::WantsServerCert,
        >,
        source: AcmeResolverInner,
        tls_alpn_01_resolvers: Option<
            Arc<parking_lot::RwLock<Vec<crate::challenge::TlsAlpn01DataLock>>>,
        >,
        serving: TlsServingOptions,
        on_demand_tx: Option<(async_channel::Sender<OnDemandRequest>, OnDemandBlock)>,
        challenge_cache_dirs: Arc<parking_lot::RwLock<Vec<std::path::PathBuf>>>,
    ) -> Self {
        let acme_resolver = Arc::new(AcmeResolver::new(source, on_demand_tx));
        let TlsServingOptions {
            alpn_protocols,
            ocsp_handle,
            resumption,
        } = serving;

        let mut tls_config = tls_config_builder.with_cert_resolver(acme_resolver.clone());
        tls_config.alpn_protocols = alpn_protocols;
        if let Some(handle) = &ocsp_handle {
            tls_config.cert_resolver = Arc::new(ferric_ocsp::OcspStapler::new(
                tls_config.cert_resolver,
                handle,
            ));
        }
        resumption.apply_to(&mut tls_config);

        Self {
            tls_config: Arc::new(tls_config),
            acme_resolver,
            tls_alpn_01_resolvers,
            challenge_cache_dirs,
        }
    }

    /// Looks up a challenge certificate for TLS-ALPN-01 from the shared locks.
    fn find_challenge_cert(&self, server_name: &str) -> Option<Arc<CertifiedKey>> {
        crate::challenge::tlsalpn01::find_challenge_key(
            &self.tls_alpn_01_resolvers.as_ref()?.read(),
            server_name,
        )
    }

    /// Falls back to challenge files published by peers on the shared cache.
    ///
    /// Uses `zincio::fs` because the handshake runs on the
    /// primary runtime without a Tokio reactor, where `tokio::fs` would panic.
    #[expect(
        clippy::future_not_send,
        reason = "TLS handshakes run on the thread-per-core runtime with zincio filesystem calls, so the future never moves between threads"
    )]
    async fn find_challenge_cert_shared(&self, server_name: &str) -> Option<Arc<CertifiedKey>> {
        let dirs = self.challenge_cache_dirs.read().clone();
        for dir in &dirs {
            if let Some(cert) =
                crate::challenge_sync::load_tlsalpn01_challenge_cert(dir, server_name).await
            {
                return Some(cert);
            }
        }
        None
    }
}

#[async_trait::async_trait(?Send)]
impl TlsResolver for TlsAcmeResolver {
    fn get_tls_config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.tls_config)
    }

    async fn handshake(
        &self,
        io: StartHandshake<ferric_tls::TlsInnerSocket>,
    ) -> Result<Option<TlsStream<ferric_tls::TlsInnerSocket>>, std::io::Error> {
        let client_hello = io.client_hello();

        let is_acme_challenge = self.tls_alpn_01_resolvers.is_some()
            && client_hello
                .alpn()
                .into_iter()
                .flatten()
                .eq([ACME_TLS_ALPN_NAME]);

        if is_acme_challenge {
            // Look up the matching challenge certificate: first in-memory,
            // then in shared challenge files published by peers.
            let server_name = client_hello.server_name();
            let mut challenge_cert = server_name.and_then(|name| self.find_challenge_cert(name));
            if challenge_cert.is_none()
                && let Some(name) = server_name
            {
                challenge_cert = self.find_challenge_cert_shared(name).await;
            }

            match challenge_cert {
                Some(cert) => {
                    let challenge_config =
                        build_challenge_config(cert).map_err(std::io::Error::other)?;
                    // Only the ACME server's validation matters; it reports the outcome
                    // through the order, so the handshake result is not needed here.
                    let _handshake_result = io.into_stream(Arc::new(challenge_config)).await;
                    return Ok(None);
                }
                None => {
                    return Err(std::io::Error::other(
                        "TLS-ALPN-01 challenge requested for unknown domain",
                    ));
                }
            }
        }

        Ok(Some(io.into_stream(Arc::clone(&self.tls_config)).await?))
    }

    #[inline]
    fn get_tls_background_error(&self, server_name: Option<&str>) -> Option<String> {
        let certificate = self.acme_resolver.source.certificate(server_name)?;
        certificate.error_message.read().clone()
    }
}

/// Gets the OCSP service handle if OCSP stapling is enabled.
#[must_use]
pub fn get_ocsp_handle_if_enabled(ocsp_config: &OcspConfig) -> OcspHandle {
    if ocsp_config.enabled {
        Some(ferric_ocsp::get_service_handle())
    } else {
        None
    }
}

/// Builds a `ServerConfig` for the TLS-ALPN-01 challenge response.
///
/// Fails only if rustls rejects Ferric's post-quantum crypto provider.
fn build_challenge_config(certified_key: Arc<CertifiedKey>) -> Result<ServerConfig, rustls::Error> {
    let mut config = ferric_tls::builder::server_config_builder()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertResolver(certified_key)));
    config.alpn_protocols = vec![ACME_TLS_ALPN_NAME.to_vec()];
    Ok(config)
}

/// A resolver that always returns the same certified key.
#[derive(Debug)]
struct SingleCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for SingleCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: the background error of a hostname is its own, and not that of
    // another one that the same host block serves.
    #[test]
    fn on_demand_hosts_have_their_own_errors() {
        let failed = ServedCertificate::default();
        *failed.error_message.write() = Some("order failed".to_string());
        let certificates = [
            ("failed.test".to_string(), failed),
            ("other.test".to_string(), ServedCertificate::default()),
        ];
        let tls = ferric_tls::builder::server_config_builder()
            .unwrap()
            .with_no_client_auth();
        let resolver = TlsAcmeResolver::new(
            tls,
            AcmeResolverInner::OnDemand(Arc::new(parking_lot::RwLock::new(
                certificates.into_iter().collect(),
            ))),
            None,
            TlsServingOptions {
                alpn_protocols: Vec::new(),
                ocsp_handle: None,
                resumption: SessionResumption::Disabled,
            },
            None,
            Arc::default(),
        );
        assert_eq!(
            resolver.get_tls_background_error(Some("failed.test")),
            Some("order failed".to_string())
        );
        for name in [Some("other.test"), Some("unknown.test"), None] {
            assert_eq!(resolver.get_tls_background_error(name), None);
        }
    }

    /// A connection over a socket pair, whose server end does a handshake with
    /// `resolver`. Returns whether the client resumed a session.
    #[cfg(unix)]
    fn connect(resolver: &TlsAcmeResolver, client: &Arc<rustls::ClientConfig>) -> bool {
        use std::io::{Read as _, Write as _};

        let (mut near, mut far) = std::os::unix::net::UnixStream::pair().unwrap();
        let server_config = resolver.get_tls_config();
        let server = std::thread::spawn(move || {
            let mut connection = rustls::ServerConnection::new(server_config).unwrap();
            let mut stream = rustls::Stream::new(&mut connection, &mut far);
            stream.write_all(b"x").unwrap();
        });
        let name = "resumed.test".try_into().unwrap();
        let mut connection = rustls::ClientConnection::new(Arc::clone(client), name).unwrap();
        let mut stream = rustls::Stream::new(&mut connection, &mut near);
        // The session tickets arrive before the data.
        stream.read_exact(&mut [0]).unwrap();
        server.join().unwrap();
        connection.handshake_kind() == Some(rustls::HandshakeKind::Resumed)
    }

    // Requirement: a client can resume its session when the sessions are kept in
    // memory (RFC 8446 section 2.2).
    #[cfg(unix)]
    #[test]
    fn a_session_in_memory_is_resumed() {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["resumed.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let signing_key = rustls::crypto::aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(key.serialize_der().try_into().unwrap())
            .unwrap();
        let served = ServedCertificate::default();
        *served.key.write() = Some(Arc::new(CertifiedKey::new(
            vec![certificate.der().clone()],
            signing_key,
        )));
        let resolver = TlsAcmeResolver::new(
            ferric_tls::builder::server_config_builder()
                .unwrap()
                .with_no_client_auth(),
            AcmeResolverInner::Eager(served),
            None,
            TlsServingOptions {
                alpn_protocols: Vec::new(),
                ocsp_handle: None,
                resumption: SessionResumption::InMemory,
            },
            None,
            Arc::default(),
        );
        let client = Arc::new(
            ferric_tls::client::unverified_client_config_builder()
                .unwrap()
                .with_no_client_auth(),
        );
        assert!(!connect(&resolver, &client));
        assert!(connect(&resolver, &client));
    }
}
