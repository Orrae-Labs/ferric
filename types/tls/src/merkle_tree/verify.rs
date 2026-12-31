//! Certificate authorities that issue Merkle Tree Certificates, and the verification of what they
//! issue (section 7).
//!
//! The proof in a certificate is verified as if it was a signature, so all other checks of a
//! certification path stay those of `webpki`. The trust anchor of such a CA has a public key of a
//! type that only this verification accepts. So the key of the CA is never used for a certificate
//! that it signed directly, which section 5.5 forbids, and no other CA can issue Merkle Tree
//! Certificates.

use std::sync::LazyLock;

use rustls::crypto::{WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, Der, InvalidSignature, SignatureVerificationAlgorithm,
    TrustAnchor,
};

use super::der::{self, BIT_STRING, BOOLEAN, EXTENSIONS, OCTET_STRING};
use super::proof::{Hash, Proof, Subtree, hash};
use super::{INTEGER, OBJECT_IDENTIFIER, SEQUENCE, VERSION, ca_id};

/// `id-pe-mtcCertificationAuthority-SHA256`
const CERTIFICATION_AUTHORITY: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 38];
/// The same identifier as the algorithm of a public key. The key consists of the
/// `MTCCertificationAuthority` and the `SubjectPublicKeyInfo` of the CA.
const CA_KEY_ALGORITHM: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[OBJECT_IDENTIFIER, 8, 0x2b, 6, 1, 5, 5, 7, 1, 38]);
const PROOF_ALGORITHM: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&[OBJECT_IDENTIFIER, 8, 0x2b, 6, 1, 5, 5, 7, 6, 67]);
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 19];
const KEY_USAGE: &[u8] = &[0x55, 0x1d, 15];
const KEY_CERT_SIGN: u8 = 0x04;
/// The bits of a serial number that are the index in the log.
const INDEX_BITS: u32 = 48;

/// `algorithms` with the one for the proofs in Merkle Tree Certificates. It has no signature scheme
/// of TLS, so it changes nothing in handshakes.
#[must_use]
pub fn with_merkle_tree_proofs(algorithms: WebPkiSupportedAlgorithms) -> WebPkiSupportedAlgorithms {
    static ALL: LazyLock<Vec<&'static dyn SignatureVerificationAlgorithm>> = LazyLock::new(|| {
        let ordinary = signature_algorithms().iter().copied();
        ordinary.chain([&MerkleTreeProof as _]).collect()
    });
    WebPkiSupportedAlgorithms {
        all: &ALL,
        ..algorithms
    }
}

/// The algorithms for the signatures of cosigners.
fn signature_algorithms() -> &'static [&'static dyn SignatureVerificationAlgorithm] {
    aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .all
}

/// Why the certificate of a CA for Merkle Tree Certificates cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnusableAuthority {
    Malformed,
    /// The subject is not a CA ID.
    NoCaId,
    /// The certificate is not for a CA that may issue certificates.
    NotAnAuthority,
    /// There is a critical extension that Ferric does not know.
    UnknownCriticalExtension,
    UnsupportedSignatureAlgorithm,
}

impl std::fmt::Display for UnusableAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "the certificate of the Merkle Tree CA is malformed",
            Self::NoCaId => "the subject of the Merkle Tree CA is not a CA ID",
            Self::NotAnAuthority => "the Merkle Tree CA must not issue certificates",
            Self::UnknownCriticalExtension => {
                "the certificate of the Merkle Tree CA has an unknown critical extension"
            }
            Self::UnsupportedSignatureAlgorithm => {
                "the signature algorithm of the Merkle Tree CA is not supported"
            }
        })
    }
}

impl std::error::Error for UnusableAuthority {}

/// The trust anchor for `certificate`, or `None` if it is not from a CA that issues Merkle Tree
/// Certificates. A signature of the certificate itself is not checked.
///
/// # Errors
///
/// Returns an error if it is from such a CA, but does not follow section 5.5.
pub fn trust_anchor(
    certificate: &CertificateDer<'_>,
) -> Result<Option<TrustAnchor<'static>>, UnusableAuthority> {
    let Some((tbs, extensions)) = tbs_and_extensions(certificate) else {
        // `webpki` reports what is wrong with it.
        return Ok(None);
    };
    let Some(authority) = extensions
        .iter()
        .find(|extension| extension.id == CERTIFICATION_AUTHORITY)
    else {
        return Ok(None);
    };
    CaKey::parse(authority.value, tbs.public_key)?;
    let subject = der::read_only(tbs.subject, SEQUENCE).ok_or(UnusableAuthority::Malformed)?;
    ca_id(subject)
        .and_then(|id| dotted(id.as_ref()))
        .ok_or(UnusableAuthority::NoCaId)?;

    let (mut is_ca, mut can_sign) = (false, false);
    for extension in &extensions {
        match extension.id {
            CERTIFICATION_AUTHORITY => {}
            BASIC_CONSTRAINTS => is_ca = is_certification_authority(extension.value),
            KEY_USAGE => can_sign = is_for_certificates(extension.value),
            _ if extension.is_critical => return Err(UnusableAuthority::UnknownCriticalExtension),
            _ => {}
        }
    }
    if !authority.is_critical || !is_ca || !can_sign {
        return Err(UnusableAuthority::NotAnAuthority);
    }

    let key = [&[0], authority.value, tbs.public_key].concat();
    let public_key = [
        der::write(SEQUENCE, &CA_KEY_ALGORITHM),
        der::write(BIT_STRING, &key),
    ]
    .concat();
    Ok(Some(TrustAnchor {
        subject: Der::from(subject.to_vec()),
        subject_public_key_info: Der::from(public_key),
        name_constraints: None,
    }))
}

fn is_certification_authority(basic_constraints: &[u8]) -> bool {
    der::read_only(basic_constraints, SEQUENCE)
        .and_then(|constraints| der::read(constraints, BOOLEAN))
        .is_some_and(|(is_ca, _)| is_ca == [0xff])
}

fn is_for_certificates(key_usage: &[u8]) -> bool {
    der::read_only(key_usage, BIT_STRING)
        .is_some_and(|bits| matches!(bits, [_, usage, ..] if usage & KEY_CERT_SIGN != 0))
}

/// The fields of a `TBSCertificate` that matter here.
struct Tbs<'a> {
    version: &'a [u8],
    /// The content of the serial number.
    serial: &'a [u8],
    issuer: &'a [u8],
    validity: &'a [u8],
    subject: &'a [u8],
    public_key: &'a [u8],
    /// The unique identifiers and the extensions.
    rest: &'a [u8],
}

impl<'a> Tbs<'a> {
    fn parse(tbs: &'a [u8]) -> Option<Self> {
        let (version, rest) = der::split(tbs, VERSION)?;
        let (serial, rest) = der::read(rest, INTEGER)?;
        let (_signature, rest) = der::split(rest, SEQUENCE)?;
        let (issuer, rest) = der::split(rest, SEQUENCE)?;
        let (validity, rest) = der::split(rest, SEQUENCE)?;
        let (subject, rest) = der::split(rest, SEQUENCE)?;
        let (public_key, rest) = der::split(rest, SEQUENCE)?;
        Some(Self {
            version,
            serial,
            issuer,
            validity,
            subject,
            public_key,
            rest,
        })
    }

    /// The hash of the entry for this certificate in the log (section 7.2, steps 7 to 9).
    /// `extensions` are those of the entry.
    fn entry_hash(&self, extensions: &[u8]) -> Option<Hash> {
        const LEAF: &[u8] = &[0];
        const TBS_CERT_ENTRY: &[u8] = &[0, 1];

        let public_key = der::read_only(self.public_key, SEQUENCE)?;
        let (algorithm, _) = der::split(public_key, SEQUENCE)?;
        Some(hash(&[
            LEAF,
            extensions,
            TBS_CERT_ENTRY,
            self.version,
            self.issuer,
            self.validity,
            self.subject,
            algorithm,
            &der::write(OCTET_STRING, &hash(&[self.public_key])),
            self.rest,
        ]))
    }
}

struct Extension<'a> {
    id: &'a [u8],
    is_critical: bool,
    value: &'a [u8],
}

fn tbs_and_extensions<'a>(
    certificate: &'a CertificateDer<'_>,
) -> Option<(Tbs<'a>, Vec<Extension<'a>>)> {
    let certificate = der::read_only(certificate, SEQUENCE)?;
    let (tbs, _) = der::read(certificate, SEQUENCE)?;
    let tbs = Tbs::parse(tbs)?;
    let mut rest = der::read_only(der::read_only(tbs.rest, EXTENSIONS)?, SEQUENCE)?;
    let mut extensions = Vec::new();
    while !rest.is_empty() {
        let (extension, others) = der::read(rest, SEQUENCE)?;
        let (id, value) = der::read(extension, OBJECT_IDENTIFIER)?;
        let (is_critical, value) = der::read(value, BOOLEAN)
            .map_or((false, value), |(critical, value)| (critical != [0], value));
        extensions.push(Extension {
            id,
            is_critical,
            value: der::read_only(value, OCTET_STRING)?,
        });
        rest = others;
    }
    Some((tbs, extensions))
}

/// The key of the CA cosigner, and the certificates that the CA can issue.
struct CaKey<'a> {
    algorithm: &'static dyn SignatureVerificationAlgorithm,
    public_key: &'a [u8],
    serials: std::ops::RangeInclusive<u64>,
}

impl<'a> CaKey<'a> {
    /// Reads an `MTCCertificationAuthority` and a `SubjectPublicKeyInfo`.
    fn parse(authority: &[u8], public_key: &'a [u8]) -> Result<Self, UnusableAuthority> {
        let parse = || {
            let authority = der::read_only(authority, SEQUENCE)?;
            let (signature_id, authority) = der::read(authority, SEQUENCE)?;
            let (min_serial, authority) = der::read(authority, INTEGER)?;
            let max_serial = der::read_only(authority, INTEGER)?;
            let public_key = der::read_only(public_key, SEQUENCE)?;
            let (key_id, public_key) = der::read(public_key, SEQUENCE)?;
            let [0, public_key @ ..] = der::read_only(public_key, BIT_STRING)? else {
                return None;
            };
            let serials = der::unsigned(min_serial)?..=der::unsigned(max_serial)?;
            Some((signature_id, key_id, public_key, serials))
        };
        let (signature_id, key_id, public_key, serials) =
            parse().ok_or(UnusableAuthority::Malformed)?;
        let algorithm = signature_algorithms()
            .iter()
            .find(|algorithm| {
                algorithm.signature_alg_id().as_ref() == signature_id
                    && algorithm.public_key_alg_id().as_ref() == key_id
            })
            .copied()
            .ok_or(UnusableAuthority::UnsupportedSignatureAlgorithm)?;
        Ok(Self {
            algorithm,
            public_key,
            serials,
        })
    }
}

/// `id-alg-mtcProof`. The "public key" is that of a [`trust_anchor`], the "signature" is an
/// `MTCProof`.
#[derive(Debug)]
struct MerkleTreeProof;

impl SignatureVerificationAlgorithm for MerkleTreeProof {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify(public_key, message, signature).ok_or(InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        CA_KEY_ALGORITHM
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        PROOF_ALGORITHM
    }

    fn fips(&self) -> bool {
        // The hash and the signatures are those of the same module.
        signature_algorithms()
            .iter()
            .all(|algorithm| algorithm.fips())
    }
}

/// Section 7.2, with the policy that the CA has to be a cosigner. The caller has checked that the
/// key is that of the issuer.
fn verify(ca_key: &[u8], tbs: &[u8], proof: &[u8]) -> Option<()> {
    let (authority, public_key) = der::split(ca_key, SEQUENCE)?;
    let ca_key = CaKey::parse(authority, public_key).ok()?;
    let tbs = Tbs::parse(der::read_only(tbs, SEQUENCE)?)?;
    let proof = Proof::parse(proof)?;

    let serial = der::unsigned(tbs.serial)?;
    let log_number = serial >> INDEX_BITS;
    let index = serial & ((1 << INDEX_BITS) - 1);
    if log_number == 0 || !ca_key.serials.contains(&serial) {
        return None;
    }
    let entry = tbs.entry_hash(proof.extensions)?;
    let root = proof.subtree.root(index, entry, proof.path)?;

    let ca_id = ca_id(der::read_only(tbs.issuer, SEQUENCE)?)?;
    let (_, signature) = proof
        .signatures
        .iter()
        .find(|(cosigner, _)| *cosigner == ca_id.as_ref())?;
    let message = cosigned_subtree(ca_id.as_ref(), log_number, proof.subtree, &root)?;
    ca_key
        .algorithm
        .verify_signature(ca_key.public_key, &message, signature)
        .ok()
}

/// The `CosignedSubtree` that the CA signs as a cosigner of its own log (section 5.3.1).
fn cosigned_subtree(
    ca_id: &[u8],
    log_number: u64,
    subtree: Subtree,
    root: &Hash,
) -> Option<Vec<u8>> {
    const TIMESTAMP: [u8; 8] = [0; 8];

    let cosigner = format!("oid/1.3.6.1.4.1.{}", dotted(ca_id)?);
    let log = format!("{cosigner}.0.{log_number}");
    Some(
        [
            b"subtree/v1\n\0",
            &[u8::try_from(cosigner.len()).ok()?][..],
            cosigner.as_bytes(),
            &TIMESTAMP,
            &[u8::try_from(log.len()).ok()?],
            log.as_bytes(),
            &subtree.start.to_be_bytes(),
            &subtree.end.to_be_bytes(),
            root,
        ]
        .concat(),
    )
}

/// The text form of a relative object identifier. The draft allows a limit for its components,
/// which is `u128::MAX` here.
fn dotted(id: &[u8]) -> Option<String> {
    let components = id
        .split_inclusive(|byte| byte & 0x80 == 0)
        .map(|component| {
            let is_minimal = component.first() != Some(&0x80);
            let is_complete = component.last().is_some_and(|byte| byte & 0x80 == 0);
            if !is_minimal || !is_complete {
                return None;
            }
            component.iter().try_fold(0_u128, |value, byte| {
                value
                    .checked_mul(0x80)
                    .map(|value| value | u128::from(byte & 0x7f))
            })
        })
        .map(|component| component.map(|value| value.to_string()))
        .collect::<Option<Vec<_>>>()?;
    Some(components.join("."))
}

#[cfg(test)]
mod tests;
