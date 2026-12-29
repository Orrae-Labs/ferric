//! TLS-ALPN-01 ACME challenge implementation.
//!
//! The TLS-ALPN-01 challenge requires responding with a self-signed certificate
//! when the client connects with the `acme-tls/1` ALPN protocol and matching SNI.

use std::fmt::Write;
use std::net::IpAddr;
use std::sync::Arc;

use instant_acme::KeyAuthorization;
use rcgen::{CertificateParams, CustomExtension, KeyPair};
use rustls::sign::CertifiedKey;
use rustls_pki_types::PrivateKeyDer;

use super::TlsAlpn01DataLock;

/// A TLS-ALPN-01 challenge certificate, with its PEM material for sharing
/// with peer nodes.
pub struct ChallengeCert {
    pub certified_key: Arc<CertifiedKey>,
    pub certificate_chain_pem: String,
    pub private_key_pem: String,
}

/// Generates a self-signed certificate for a TLS-ALPN-01 challenge.
///
/// The certificate contains the ACME identifier extension with the
/// SHA-256 digest of the key authorization.
///
/// The PEM-encoded certificate chain and private key let the challenge be
/// shared with peer nodes via the shared `cache` directory (see
/// `challenge_sync`).
///
/// # Errors
///
/// Returns an error when the certificate parameters are invalid for
/// `identifier`, or when key generation, self-signing or loading the
/// signing key fails.
pub fn generate_challenge_cert(
    identifier: &str,
    key_authorization: &KeyAuthorization,
) -> Result<ChallengeCert, Box<dyn std::error::Error + Send + Sync>> {
    let mut params = CertificateParams::new(vec![identifier.to_string()])?;
    params
        .custom_extensions
        .push(CustomExtension::new_acme_identifier(
            key_authorization.digest().as_ref(),
        ));
    let key_pair = KeyPair::generate()?;
    let certificate = params.self_signed(&key_pair)?;
    let certificate_chain_pem = certificate.pem();
    let private_key_pem = key_pair.serialize_pem();
    let private_key = PrivateKeyDer::try_from(key_pair.serialize_der())?;

    let signing_key = rustls::crypto::aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(private_key)?;

    let certified_key = Arc::new(CertifiedKey::new(
        vec![certificate.der().to_owned()],
        signing_key,
    ));

    Ok(ChallengeCert {
        certified_key,
        certificate_chain_pem,
        private_key_pem,
    })
}

/// The SNI name that the ACME server sends to validate `identifier`: the name
/// itself, or the reverse DNS name of an IP address (RFC 8738 section 6).
#[must_use]
pub fn validation_server_name(identifier: &str) -> String {
    match identifier.parse() {
        Ok(IpAddr::V4(ip)) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        Ok(IpAddr::V6(ip)) => {
            let mut name = String::new();
            for octet in ip.octets().iter().rev() {
                let _infallible = write!(name, "{:x}.{:x}.", octet & 0xf, octet >> 4);
            }
            name.push_str("ip6.arpa");
            name
        }
        Err(_) => identifier.to_ascii_lowercase(),
    }
}

/// Returns the challenge certificate published for `server_name`, if any.
///
/// Data locks that are being written are skipped.
pub(crate) fn find_challenge_key(
    data_locks: &[TlsAlpn01DataLock],
    server_name: &str,
) -> Option<Arc<CertifiedKey>> {
    data_locks.iter().find_map(|lock| {
        lock.try_read()
            .ok()?
            .as_ref()
            .filter(|challenge| challenge.server_name.eq_ignore_ascii_case(server_name))
            .map(|challenge| Arc::clone(&challenge.certified_key))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement (RFC 8738 section 6): the SNI for an IP address is its reverse
    // DNS name. The IPv6 example is the one of that section.
    #[test]
    fn the_server_name_of_an_ip_address_is_its_reverse_name() {
        for (identifier, server_name) in [
            ("example.com", "example.com"),
            ("Example.COM", "example.com"),
            ("192.0.2.1", "1.2.0.192.in-addr.arpa"),
            (
                "2001:db8::1",
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
            ),
        ] {
            assert_eq!(validation_server_name(identifier), server_name);
        }
    }
}
