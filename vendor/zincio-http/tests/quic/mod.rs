//! Configurations with post-quantum key exchange only, as Ferric uses them

use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls::{
    RootCertStore,
    crypto::{
        CryptoProvider,
        aws_lc_rs::{default_provider, kx_group::X25519MLKEM768},
    },
    pki_types::{CertificateDer, PrivateKeyDer},
    version::TLS13,
};

fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![X25519MLKEM768],
        ..default_provider()
    })
}

/// A server that shows `cert` and accepts 0-RTT
pub(super) fn server_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> quinn::ServerConfig {
    let mut tls = quinn::rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    tls.max_early_data_size = u32::MAX;
    quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()))
}

/// A client that trusts `cert` and sends 0-RTT when it can
pub(super) fn client_config(cert: CertificateDer<'static>) -> quinn::ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut tls = quinn::rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.enable_early_data = true;
    quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()))
}
