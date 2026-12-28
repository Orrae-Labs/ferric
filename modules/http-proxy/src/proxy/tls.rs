use std::collections::HashMap;
use std::sync::{Arc, LazyLock, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

use crate::types::error::with_causes;
use crate::types::upstream::{CaBundle, MtlsCredentials, ServerVerification, UpstreamProtocol};

type TlsClientConfigMap = HashMap<(UpstreamProtocol, ServerVerification), Arc<ClientConfig>>;

/// What upstream connections share until the next configuration load.
#[derive(Default)]
struct TlsClientCache {
    configs: parking_lot::RwLock<TlsClientConfigMap>,
    default_roots: OnceLock<Arc<RootCertStore>>,
}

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
#[expect(
    clippy::expect_used,
    reason = "the aws-lc-rs default provider supports the safe default protocol versions (TLS 1.2 and 1.3), so the builder cannot fail"
)]
fn build_tls_config(
    protocol: UpstreamProtocol,
    verification: ServerVerification,
    mtls_credentials: Option<Arc<MtlsCredentials>>,
    ca_bundle: Option<Arc<CaBundle>>,
    cache: &TlsClientCache,
) -> ClientConfig {
    let builder = ferron_tls::builder::client_config_builder()
        .expect("failed to initialize Rustls client builder");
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

    tls_client_config
}

#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn cached_tls_config(
    protocol: UpstreamProtocol,
    verification: ServerVerification,
    mtls_credentials: Option<Arc<MtlsCredentials>>,
    ca_bundle: Option<Arc<CaBundle>>,
) -> Arc<ClientConfig> {
    let cache = TLS_CLIENT_CACHE.load();
    let cache_key =
        (mtls_credentials.is_none() && ca_bundle.is_none()).then_some((protocol, verification));
    if let Some(cache_key) = cache_key
        && let Some(config) = cache.configs.read().get(&cache_key)
    {
        return Arc::clone(config);
    }

    let config = Arc::new(build_tls_config(
        protocol,
        verification,
        mtls_credentials,
        ca_bundle,
        &cache,
    ));
    match cache_key {
        Some(cache_key) => {
            let mut configs = cache.configs.write();
            Arc::clone(configs.entry(cache_key).or_insert(config))
        }
        None => config,
    }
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
