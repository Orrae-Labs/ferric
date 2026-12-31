//! Sets of trusted certificate authorities.

use aws_lc_rs::digest;
use rustls::{CertificateError, OtherError, RootCertStore, TrustAnchorId};
use rustls_pki_types::CertificateDer;

use crate::merkle_tree;

/// Trusts the certificate authority of `certificate`, which can be one for Merkle Tree
/// Certificates.
///
/// # Errors
///
/// Returns an error if `certificate` cannot be used.
pub fn add(
    roots: &mut RootCertStore,
    certificate: CertificateDer<'_>,
) -> Result<(), rustls::Error> {
    match merkle_tree::trust_anchor(&certificate) {
        Ok(Some(anchor)) => {
            roots.roots.push(anchor);
            Ok(())
        }
        Ok(None) => roots.add(certificate),
        Err(error) => Err(CertificateError::Other(OtherError(std::sync::Arc::new(error))).into()),
    }
}

/// Like [`add`] for each of `certificates`, but leaves out those that cannot be used. Returns the
/// number of the others and of those.
pub fn add_usable(
    roots: &mut RootCertStore,
    certificates: impl IntoIterator<Item = CertificateDer<'static>>,
) -> (usize, usize) {
    certificates
        .into_iter()
        .fold((0, 0), |(added, left_out), certificate| {
            if add(roots, certificate).is_ok() {
                (added + 1, left_out)
            } else {
                (added, left_out + 1)
            }
        })
}

/// The trust anchors in `roots` that a client has to request, because servers do not use their
/// certificates otherwise.
#[must_use]
pub fn requested(roots: &RootCertStore) -> Vec<TrustAnchorId> {
    roots
        .roots
        .iter()
        .filter_map(merkle_tree::anchor_id)
        .collect()
}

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
