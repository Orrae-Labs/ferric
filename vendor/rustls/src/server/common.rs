use pki_types::CertificateDer;

use crate::msgs::handshake::TrustAnchorId;
use crate::server::ResolvedServerCert;
use crate::sign;

/// `ActiveCertifiedKey` wraps [`sign::CertifiedKey`] and tracks OSCP state in a single handshake.
pub(super) struct ActiveCertifiedKey<'a> {
    key: &'a sign::CertifiedKey,
    ocsp: Option<&'a [u8]>,
    matches_trust_anchor: bool,
    available_trust_anchors: &'a [TrustAnchorId],
}

impl ActiveCertifiedKey<'_> {
    pub(super) fn from_resolved(resolved: &ResolvedServerCert) -> ActiveCertifiedKey<'_> {
        ActiveCertifiedKey {
            key: &resolved.certified_key,
            ocsp: resolved.certified_key.ocsp.as_deref(),
            matches_trust_anchor: resolved.matches_trust_anchor,
            available_trust_anchors: &resolved.available_trust_anchors,
        }
    }

    pub(super) const fn matches_trust_anchor(&self) -> bool {
        self.matches_trust_anchor
    }

    pub(super) const fn available_trust_anchors(&self) -> &[TrustAnchorId] {
        self.available_trust_anchors
    }

    /// Get the certificate chain
    #[inline]
    pub(super) fn get_cert(&self) -> &[CertificateDer<'static>] {
        &self.key.cert
    }

    /// Get the signing key
    #[inline]
    pub(super) fn get_key(&self) -> &dyn sign::SigningKey {
        &*self.key.key
    }

    #[inline]
    pub(super) const fn get_ocsp(&self) -> Option<&[u8]> {
        self.ocsp
    }
}
