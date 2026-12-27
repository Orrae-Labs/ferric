//! The identity of a set of trusted certificate authorities.

use aws_lc_rs::digest;
use rustls::RootCertStore;

/// A digest of the certificate authorities of a root store. Two stores have
/// the same one exactly when they accept the same certificates, whatever files
/// the authorities came from.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TrustAnchors([u8; digest::SHA256_OUTPUT_LEN]);

impl TrustAnchors {
    #[must_use]
    pub fn of(roots: &RootCertStore) -> Self {
        let mut anchors: Vec<Vec<u8>> = roots
            .roots
            .iter()
            .map(|anchor| {
                let constraints = anchor.name_constraints.as_deref().unwrap_or_default();
                let mut encoded = Vec::new();
                for field in [
                    &*anchor.subject,
                    &*anchor.subject_public_key_info,
                    constraints,
                ] {
                    encoded.extend_from_slice(&field.len().to_be_bytes());
                    encoded.extend_from_slice(field);
                }
                encoded
            })
            .collect();
        // Neither the order of the certificates in a CA file nor a repeated
        // one has a meaning.
        anchors.sort_unstable();
        anchors.dedup();

        let mut context = digest::Context::new(&digest::SHA256);
        for anchor in &anchors {
            context.update(anchor);
        }
        let mut identity = [0; digest::SHA256_OUTPUT_LEN];
        identity.copy_from_slice(context.finish().as_ref());
        Self(identity)
    }
}

impl AsRef<[u8]> for TrustAnchors {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authority(name: &str) -> rustls::pki_types::CertificateDer<'static> {
        let mut parameters = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
        parameters.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        parameters
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap()
            .der()
            .clone()
    }

    fn anchors(certificates: &[&rustls::pki_types::CertificateDer<'static>]) -> TrustAnchors {
        let mut roots = RootCertStore::empty();
        for certificate in certificates {
            roots.add((*certificate).clone()).unwrap();
        }
        TrustAnchors::of(&roots)
    }

    // Requirement: the identity depends on the authorities alone, not on how a
    // CA file lists them.
    #[test]
    fn equal_authorities_have_one_identity() {
        let (first, second) = (authority("first.test"), authority("second.test"));
        assert_eq!(anchors(&[&first, &second]), anchors(&[&second, &first]));
        assert_eq!(anchors(&[&first]), anchors(&[&first, &first]));
        assert_ne!(anchors(&[&first]), anchors(&[&second]));
        assert_ne!(anchors(&[&first]), anchors(&[&first, &second]));
        assert_ne!(anchors(&[&first]), anchors(&[]));
    }
}
