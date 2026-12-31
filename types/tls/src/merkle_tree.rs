//! Merkle Tree Certificates of draft-ietf-plants-merkle-tree-certs-09.

use rustls::TrustAnchorId;
use rustls_pki_types::{CertificateDer, TrustAnchor};

use crate::certification_path::{CertificateProperties, TrustAnchorIdPattern};

mod der;
mod proof;
mod verify;

use der::{INTEGER, OBJECT_IDENTIFIER, RELATIVE_OID, SEQUENCE, SET, VERSION};

pub use verify::{UnusableAuthority, trust_anchor, with_merkle_tree_proofs};

/// `id-alg-mtcProof`
const MTC_PROOF: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 6, 67];
/// `id-rdna-trustAnchorID`
const TRUST_ANCHOR_ID: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 25, 3];

/// The ID of the CA that issued `certificate`, or `None` if it is not a Merkle Tree Certificate.
#[must_use]
pub fn issuer_id(certificate: &CertificateDer<'_>) -> Option<TrustAnchorId> {
    let (certificate, _) = der::read(certificate, SEQUENCE)?;
    let (tbs, rest) = der::read(certificate, SEQUENCE)?;
    let (algorithm, _) = der::read(rest, SEQUENCE)?;
    if der::read(algorithm, OBJECT_IDENTIFIER)? != (MTC_PROOF, &[]) {
        return None;
    }
    let (_, tbs) = der::read(tbs, VERSION)?;
    let (_, tbs) = der::read(tbs, INTEGER)?;
    let (_, tbs) = der::read(tbs, SEQUENCE)?;
    let (issuer, _) = der::read(tbs, SEQUENCE)?;
    ca_id(issuer)
}

/// The CA ID in the content of a distinguished name that has nothing else in it (section 5.1).
fn ca_id(name: &[u8]) -> Option<TrustAnchorId> {
    let attribute = der::read_only(der::read_only(name, SET)?, SEQUENCE)?;
    let (attribute_type, value) = der::read(attribute, OBJECT_IDENTIFIER)?;
    if attribute_type != TRUST_ANCHOR_ID {
        return None;
    }
    TrustAnchorId::new(der::read_only(value, RELATIVE_OID)?.to_vec())
}

/// The ID of `anchor`, if it has one.
pub(crate) fn anchor_id(anchor: &TrustAnchor<'_>) -> Option<TrustAnchorId> {
    ca_id(&anchor.subject)
}

/// The properties of a standalone certificate of the CA `ca_id`, for CAs that do not send them.
/// They are what sections 8.1 and 8.2.1 tell CAs to send.
#[must_use]
pub fn standalone_properties(ca_id: TrustAnchorId) -> Option<CertificateProperties> {
    /// `2.{0-}.{0-}`
    const ANY_LANDMARK_GROUP: &[u8] = &[2, 2, 0, 0x80, 0, 0x80];

    let mut pattern = Vec::new();
    for component in ca_id.as_ref().split_inclusive(|byte| byte & 0x80 == 0) {
        pattern.extend([component, component].concat());
    }
    pattern.extend(ANY_LANDMARK_GROUP);
    let group = TrustAnchorIdPattern::try_from(pattern.as_slice()).ok()?;
    Some(CertificateProperties::new(ca_id, vec![group]))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: the example of section 8.2.1 of the draft, with CA 32473.100.
    #[test]
    fn standalone_certificates_match_all_landmark_groups_of_their_ca() {
        const CA: [u8; 4] = [0x81, 0xfd, 0x59, 100];

        let id = |suffix: &[u8]| TrustAnchorId::new([&CA, suffix].concat()).unwrap();
        let properties = standalone_properties(id(&[])).unwrap();
        assert_eq!(properties.trust_anchor_id(), Some(&id(&[])));
        for (suffix, expected) in [
            (&[][..], true),
            (&[2, 8, 42], true),
            (&[2, 0, 0], true),
            (&[2, 0x83, 0x7f, 0xff, 0x7f], true),
            (&[1, 8, 42], false),
            (&[2, 8], false),
        ] {
            assert_eq!(properties.matches(&[id(suffix)]), expected, "{suffix:?}");
        }
    }

    #[test]
    fn only_merkle_tree_certificates_have_an_issuer_id() {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        assert_eq!(issuer_id(certificate.der()), None);
    }
}
