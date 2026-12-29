use std::collections::HashMap;
use std::sync::{Arc, LazyLock, OnceLock};

use ferron_tls::client::ResumingClient;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

use crate::types::error::with_causes;
use crate::types::upstream::{CaBundle, MtlsCredentials, ServerVerification, UpstreamProtocol};

type TlsClientMap = HashMap<(UpstreamProtocol, ServerVerification), Arc<ResumingClient>>;

/// What upstream connections share until the next configuration load.
#[derive(Default)]
struct TlsClientCache {
    clients: parking_lot::RwLock<TlsClientMap>,
    default_roots: OnceLock<Arc<RootCertStore>>,
}

// FIXME: this has no owner, for the same reason as `TLS_FILES` in
// `config::tls_files`.
static TLS_CLIENT_CACHE: LazyLock<arc_swap::ArcSwap<TlsClientCache>> =
    LazyLock::new(arc_swap::ArcSwap::default);

/// The certificate authorities of the operating system and of Mozilla, for
/// upstreams without `ca`.
///
/// System certificates that cannot be used are left out and logged.
fn default_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for error in &native.errors {
        ferron_core::log_warn!(
            "Reverse proxy: skipped system CA certificates that could not be loaded: {}",
            with_causes(error)
        );
    }
    let (_, unsupported) = roots.add_parsable_certificates(native.certs);
    if unsupported > 0 {
        ferron_core::log_warn!(
            "Reverse proxy: skipped {unsupported} system CA certificates with an unsupported encoding"
        );
    }
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

#[inline]
fn build_tls_config(
    protocol: UpstreamProtocol,
    verification: ServerVerification,
    mtls_credentials: Option<Arc<MtlsCredentials>>,
    ca_bundle: Option<Arc<CaBundle>>,
    cache: &TlsClientCache,
) -> Result<ClientConfig, rustls::Error> {
    let builder = ferron_tls::builder::client_config_builder()?;
    let builder = match (verification, ca_bundle) {
        (ServerVerification::Skip, _) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoServerVerifier)),
        (ServerVerification::Verify, Some(bundle)) => {
            builder.with_root_certificates(bundle.roots())
        }
        (ServerVerification::Verify, None) => {
            let roots = cache
                .default_roots
                .get_or_init(|| Arc::new(default_roots()));
            builder.with_root_certificates(Arc::clone(roots))
        }
    };
    let mut tls_client_config = if let Some(client_auth) = mtls_credentials {
        builder.with_client_cert_resolver(client_auth.resolver())
    } else {
        builder.with_no_client_auth()
    };

    tls_client_config.alpn_protocols = match protocol {
        UpstreamProtocol::Http1 => vec![b"http/1.1".to_vec()],
        UpstreamProtocol::PreferHttp2 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        UpstreamProtocol::Http2Only => vec![b"h2".to_vec()],
    };

    Ok(tls_client_config)
}

/// # Errors
///
/// When rustls rejects the crypto provider of Ferron.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn cached_tls_config(
    protocol: UpstreamProtocol,
    verification: ServerVerification,
    mtls_credentials: Option<Arc<MtlsCredentials>>,
    ca_bundle: Option<Arc<CaBundle>>,
) -> Result<Arc<ClientConfig>, rustls::Error> {
    let cache = TLS_CLIENT_CACHE.load();
    let cache_key =
        (mtls_credentials.is_none() && ca_bundle.is_none()).then_some((protocol, verification));
    if let Some(cache_key) = cache_key
        && let Some(client) = cache.clients.read().get(&cache_key)
    {
        return Ok(client.config());
    }

    let client = ResumingClient::new(build_tls_config(
        protocol,
        verification,
        mtls_credentials,
        ca_bundle,
        &cache,
    )?);
    Ok(match cache_key {
        Some(cache_key) => {
            let mut clients = cache.clients.write();
            clients
                .entry(cache_key)
                .or_insert_with(|| Arc::new(client))
                .config()
        }
        None => client.config(),
    })
}

#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn clear_tls_client_config_cache() {
    TLS_CLIENT_CACHE.store(Arc::default());
}

#[derive(Debug)]
struct NoServerVerifier;

impl ServerCertVerifier for NoServerVerifier {
    #[inline]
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

    #[inline]
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    #[inline]
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    #[inline]
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
