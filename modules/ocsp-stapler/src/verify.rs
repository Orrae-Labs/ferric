//! OCSP response signature and single-response verification.

use std::time::{Duration, SystemTime};

use anyhow::{Result, anyhow, bail};
use aws_lc_rs::signature::{self, VerificationAlgorithm};
use chrono::{DateTime, Utc};
use rasn::error::EncodeError;
use rasn::prelude::*;
use rasn_ocsp::{BasicOcspResponse, CertStatus, SingleResponse};
use rasn_pkix::{AlgorithmIdentifier, Certificate, Time};

use crate::crypto::CertIdHash;
use crate::der::{extract_certificate_tbs_bytes, extract_tbs_bytes};

const ID_RSASSA_PSS: &[u32] = &[1, 2, 840, 113_549, 1, 1, 10];
const ID_MGF1: &[u32] = &[1, 2, 840, 113_549, 1, 1, 8];

/// `RSASSA-PSS-params` (RFC 4055 section 3.1). Absent fields have defaults.
#[derive(AsnType, Decode)]
struct RsassaPssParams {
    #[rasn(tag(explicit(context, 0)))]
    hash_algorithm: Option<AlgorithmIdentifier>,
    #[rasn(tag(explicit(context, 1)))]
    mask_gen_algorithm: Option<AlgorithmIdentifier>,
    #[rasn(tag(explicit(context, 2)))]
    salt_length: Option<Integer>,
    #[rasn(tag(explicit(context, 3)))]
    trailer_field: Option<Integer>,
}

/// The hash functions of RSASSA-PSS signatures that are accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PssHash {
    Sha256,
    Sha384,
    Sha512,
}

impl PssHash {
    const fn from_oid(oid: &[u32]) -> Option<Self> {
        match oid {
            [2, 16, 840, 1, 101, 3, 4, 2, 1] => Some(Self::Sha256),
            [2, 16, 840, 1, 101, 3, 4, 2, 2] => Some(Self::Sha384),
            [2, 16, 840, 1, 101, 3, 4, 2, 3] => Some(Self::Sha512),
            _ => None,
        }
    }

    /// The length of the digest in bytes.
    const fn len(self) -> u32 {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    const fn verification_algorithm(self) -> &'static dyn VerificationAlgorithm {
        match self {
            Self::Sha256 => &signature::RSA_PSS_2048_8192_SHA256,
            Self::Sha384 => &signature::RSA_PSS_2048_8192_SHA384,
            Self::Sha512 => &signature::RSA_PSS_2048_8192_SHA512,
        }
    }
}

/// Checked `RSASSA-PSS-params`: MGF1 uses the hash of the signature, which RFC
/// 4055 section 3.1 recommends and the cryptography library requires.
struct PssScheme {
    hash: PssHash,
    salt_length: Integer,
}

impl PssScheme {
    fn from_parameters(parameters: &Any) -> Result<Self> {
        let params: RsassaPssParams = rasn::der::decode(parameters.as_bytes())
            .map_err(|error| anyhow!("Invalid RSASSA-PSS parameters: {error}"))?;
        // The default is SHA-1, which is not accepted.
        let hash = params
            .hash_algorithm
            .as_ref()
            .and_then(|hash| PssHash::from_oid(&hash.algorithm))
            .ok_or_else(|| anyhow!("Unsupported hash function in the RSASSA-PSS parameters"))?;
        let mask_hash = params
            .mask_gen_algorithm
            .filter(|mask| **mask.algorithm == *ID_MGF1)
            .and_then(|mask| mask.parameters)
            .and_then(|hash| rasn::der::decode::<AlgorithmIdentifier>(hash.as_bytes()).ok())
            .and_then(|hash| PssHash::from_oid(&hash.algorithm));
        if mask_hash != Some(hash) {
            bail!("Unsupported mask generation function in the RSASSA-PSS parameters");
        }
        if params
            .trailer_field
            .is_some_and(|field| field != Integer::from(1))
        {
            bail!("Unsupported trailer field in the RSASSA-PSS parameters");
        }
        Ok(Self {
            hash,
            salt_length: params.salt_length.unwrap_or_else(|| Integer::from(20)),
        })
    }
}

/// The algorithm of an RSASSA-PSS signature, whose parameters are those of the
/// signature and not those of the key (RFC 4055 section 3.1).
fn pss_verification_algorithm(
    signature_algorithm: &AlgorithmIdentifier,
    key_algorithm: &AlgorithmIdentifier,
) -> Result<&'static dyn VerificationAlgorithm> {
    let parameters = signature_algorithm
        .parameters
        .as_ref()
        .ok_or_else(|| anyhow!("The RSASSA-PSS signature has no parameters"))?;
    let scheme = PssScheme::from_parameters(parameters)?;
    if scheme.salt_length != Integer::from(scheme.hash.len()) {
        bail!("The salt length of the RSASSA-PSS signature is not the length of its hash");
    }
    // RFC 4055 section 3.3: parameters of an RSASSA-PSS key restrict its
    // signatures to the same functions and to a salt of at least that length.
    if **key_algorithm.algorithm == *ID_RSASSA_PSS
        && let Some(parameters) = &key_algorithm.parameters
    {
        let allowed = PssScheme::from_parameters(parameters)?;
        if allowed.hash != scheme.hash || allowed.salt_length > scheme.salt_length {
            bail!("The parameters of the RSASSA-PSS key do not allow the signature");
        }
    }
    Ok(scheme.hash.verification_algorithm())
}

/// Verify the signature on the OCSP response using the issuer's public key.
#[inline]
fn verify_ocsp_signature(
    response_bytes: &[u8],
    basic_response: &BasicOcspResponse,
    issuer_cert: &Certificate,
) -> Result<()> {
    // `response` is an OCTET STRING containing the DER-encoded BasicOcspResponse.
    // Keep the raw bytes for signature verification — re-encoding `tbs_response_data`
    // via `rasn::der::encode` is not byte-identical to the original (e.g. an empty
    // `singleExtensions [1] SEQUENCE OF` with 0 elements is omitted on re-encode,
    // 4 bytes shorter) and causes ECDSA verification to fail.
    verify_signature(
        &basic_response.signature,
        &basic_response.signature_algorithm,
        &extract_tbs_bytes(response_bytes)
            .map_err(|e| anyhow::anyhow!("OCSP response signature verification failed: {e}"))?,
        issuer_cert,
    )
}

/// Verify a signature using the issuer's public key.
fn verify_signature(
    signature: &BitString,
    signature_algorithm: &AlgorithmIdentifier,
    message: &[u8],
    issuer_cert: &Certificate,
) -> Result<()> {
    let spki = &issuer_cert.tbs_certificate.subject_public_key_info;
    verification_algorithm(signature_algorithm, &spki.algorithm)?
        .verify_sig(
            spki.subject_public_key.as_raw_slice(),
            message,
            signature.as_raw_slice(),
        )
        .map_err(|_| anyhow!("Signature verification failed"))
}

fn verification_algorithm(
    signature_algorithm: &AlgorithmIdentifier,
    key_algorithm: &AlgorithmIdentifier,
) -> Result<&'static dyn VerificationAlgorithm> {
    // RFC 4055 section 1.2: an RSASSA-PSS key is only for such signatures.
    if **key_algorithm.algorithm == *ID_RSASSA_PSS
        && **signature_algorithm.algorithm != *ID_RSASSA_PSS
    {
        bail!("The RSASSA-PSS key does not allow another kind of signature");
    }
    let algorithm: &dyn VerificationAlgorithm = match **signature_algorithm.algorithm {
        // RSA + PKCS#1
        [1, 2, 840, 113_549, 1, 1, 11] => &signature::RSA_PKCS1_2048_8192_SHA256,
        [1, 2, 840, 113_549, 1, 1, 12] => &signature::RSA_PKCS1_2048_8192_SHA384,
        [1, 2, 840, 113_549, 1, 1, 13] => &signature::RSA_PKCS1_2048_8192_SHA512,
        #[cfg(not(feature = "fips"))]
        [1, 2, 840, 113_549, 1, 1, 5] => &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,

        // RSA-PSS
        [1, 2, 840, 113_549, 1, 1, 10] => {
            pss_verification_algorithm(signature_algorithm, key_algorithm)?
        }

        // Ed25519
        #[cfg(not(feature = "fips"))]
        [1, 3, 101, 112] => &signature::ED25519,

        // ECDSA
        [1, 2, 840, 10045, 4, 3, algo] => {
            let curve_oid: Option<ObjectIdentifier> = key_algorithm
                .parameters
                .as_ref()
                .map(rasn::types::Any::as_bytes)
                .and_then(|v| rasn::der::decode::<ObjectIdentifier>(v).ok());
            let curve_oid_u32: Option<&[u32]> =
                curve_oid.as_deref().map(std::convert::AsRef::as_ref);
            match (curve_oid_u32, algo) {
                // P-256
                (Some([1, 2, 840, 10045, 3, 1, 7]), 2) => &signature::ECDSA_P256_SHA256_ASN1,
                (Some([1, 2, 840, 10045, 3, 1, 7]), 3) => &signature::ECDSA_P256_SHA384_ASN1,
                (Some([1, 2, 840, 10045, 3, 1, 7]), 4) => &signature::ECDSA_P256_SHA512_ASN1,

                // P-384
                (Some([1, 3, 132, 0, 34]), 2) => &signature::ECDSA_P384_SHA256_ASN1,
                (Some([1, 3, 132, 0, 34]), 3) => &signature::ECDSA_P384_SHA384_ASN1,
                (Some([1, 3, 132, 0, 34]), 4) => &signature::ECDSA_P384_SHA512_ASN1,

                // P-521
                (Some([1, 3, 132, 0, 35]), 2) => &signature::ECDSA_P521_SHA256_ASN1,
                (Some([1, 3, 132, 0, 35]), 3) => &signature::ECDSA_P521_SHA384_ASN1,
                (Some([1, 3, 132, 0, 35]), 4) => &signature::ECDSA_P521_SHA512_ASN1,

                // secp256k1 (not common but handle just in case)
                #[cfg(not(feature = "fips"))]
                (Some([1, 3, 132, 0, 10]), 2) => &signature::ECDSA_P256K1_SHA256_ASN1,

                _ => {
                    return Err(anyhow!(
                        "Unsupported signature algorithm OID: {}",
                        signature_algorithm.algorithm
                    ));
                }
            }
        }

        _ => {
            return Err(anyhow!(
                "Unsupported signature algorithm OID: {}",
                signature_algorithm.algorithm
            ));
        }
    };

    Ok(algorithm)
}

fn is_valid_at(certificate: &Certificate, now: SystemTime) -> bool {
    let validity = &certificate.tbs_certificate.validity;
    let now = DateTime::<Utc>::from(now);
    let started = match validity.not_before {
        Time::Utc(not_before) => not_before <= now,
        Time::General(not_before) => not_before <= now,
    };
    let ended = match validity.not_after {
        Time::Utc(not_after) => not_after < now,
        Time::General(not_after) => not_after < now,
    };
    started && !ended
}

/// Checks that the issuer authorized `certificate` to sign OCSP responses at
/// `now` (RFC 6960 sections 3.2 and 4.2.2.2). `signed_bytes` is its
/// `tbsCertificate` as received.
fn check_delegate(
    certificate: &Certificate,
    signed_bytes: &[u8],
    issuer_cert: &Certificate,
    now: SystemTime,
) -> Result<()> {
    verify_signature(
        &certificate.signature_value,
        &certificate.signature_algorithm,
        signed_bytes,
        issuer_cert,
    )
    .map_err(|error| anyhow!("not signed by the issuer ({error})"))?;
    if !allows_ocsp_signing(certificate) {
        bail!("no extended key usage for OCSP signing");
    }
    if !is_valid_at(certificate, now) {
        bail!("expired or not yet valid");
    }
    Ok(())
}

fn allows_ocsp_signing(certificate: &Certificate) -> bool {
    certificate
        .tbs_certificate
        .extensions
        .iter()
        .flat_map(|extensions| extensions.iter())
        .filter(|extension| {
            extension.extn_id
                == Oid::JOINT_ISO_ITU_T_DS_CERTIFICATE_EXTENSION_AUTHORITY_EXT_KEY_USAGE
        })
        .filter_map(|extension| {
            rasn::der::decode::<rasn_pkix::ExtKeyUsageSyntax>(&extension.extn_value).ok()
        })
        .any(|usages| {
            usages.iter().any(|usage| {
                usage
                    == Oid::ISO_IDENTIFIED_ORGANISATION_DOD_INTERNET_SECURITY_MECHANISMS_PKIX_KP_OCSP_SIGNING
            })
        })
}

/// Verifies the signature of an OCSP response, by the issuer or by a responder
/// that the issuer authorized with a certificate in the `certs` field.
///
/// # Errors
///
/// Names why the issuer and each certificate in the field do not count.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn verify_ocsp_signature_with_certs_field(
    response_bytes: &[u8],
    basic_response: &BasicOcspResponse,
    issuer_cert: &Certificate,
    now: SystemTime,
) -> Result<()> {
    let Err(issuer_error) = verify_ocsp_signature(response_bytes, basic_response, issuer_cert)
    else {
        return Ok(());
    };
    let certificates = basic_response.certs.as_deref().unwrap_or_default();
    let signed_bytes = extract_certificate_tbs_bytes(response_bytes)?;
    if signed_bytes.len() != certificates.len() {
        bail!("OCSP response has an invalid certs field");
    }

    let mut reasons = vec![format!("issuer: {issuer_error}")];
    for (index, (certificate, signed_bytes)) in certificates.iter().zip(signed_bytes).enumerate() {
        let result = check_delegate(certificate, signed_bytes, issuer_cert, now)
            .and_then(|()| verify_ocsp_signature(response_bytes, basic_response, certificate));
        let Err(error) = result else {
            return Ok(());
        };
        reasons.push(format!("responder certificate {}: {error}", index + 1));
    }
    Err(anyhow!(
        "OCSP response has no valid signature: {}",
        reasons.join("; ")
    ))
}

/// Why a signed response gives no usable status of the certificate.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum StatusError {
    EncodeIssuer(EncodeError),
    /// No entry is for the certificate.
    NoEntry,
    NoNextUpdate,
    NotCurrent,
}

impl std::fmt::Display for StatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EncodeIssuer(error) => write!(f, "{error}"),
            Self::NoEntry => write!(f, "OCSP response has no status for the certificate"),
            Self::NoNextUpdate => write!(f, "OCSP response has no nextUpdate"),
            Self::NotCurrent => write!(f, "OCSP response is not current"),
        }
    }
}

/// A `SingleResponse` for the requested certificate that is current.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CurrentStatus {
    pub(crate) cert_status: CertStatus,
    pub(crate) this_update: SystemTime,
    pub(crate) next_update: SystemTime,
}

/// Finds the status of the leaf certificate among `responses`. A responder may
/// add entries for other certificates, and one entry per `CertID` hash (RFC 9919
/// section 3.2.1), so the entry with the requested `hash` is preferred and
/// entries for other certificates are ignored.
///
/// # Errors
///
/// Fails when no entry is for the leaf certificate, which would allow the
/// replay of a response for another one, or when its entry is not current.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn find_current_status(
    responses: &[SingleResponse],
    leaf_cert: &Certificate,
    issuer_cert: &Certificate,
    hash: CertIdHash,
    now: SystemTime,
) -> Result<CurrentStatus, StatusError> {
    let issuer_name = rasn::der::encode(&issuer_cert.tbs_certificate.subject)
        .map_err(StatusError::EncodeIssuer)?;
    let issuer_key = issuer_cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_raw_slice();
    let entry_hashed_with = |hash: CertIdHash| {
        let name_hash = hash.digest(&issuer_name);
        let key_hash = hash.digest(issuer_key);
        responses.iter().find(|entry| {
            let cert_id = &entry.cert_id;
            *cert_id.hash_algorithm.algorithm == *hash.oid()
                && *cert_id.issuer_name_hash == *name_hash
                && *cert_id.issuer_key_hash == *key_hash
                && cert_id.serial_number == leaf_cert.tbs_certificate.serial_number
        })
    };
    let entry = std::iter::once(hash)
        .chain(CertIdHash::ALL.iter().copied())
        .find_map(entry_hashed_with)
        .ok_or(StatusError::NoEntry)?;

    Ok(CurrentStatus {
        next_update: check_current(&entry.this_update, entry.next_update.as_ref(), now)?,
        this_update: SystemTime::from(entry.this_update),
        cert_status: entry.cert_status.clone(),
    })
}

/// How far `thisUpdate` may lie ahead of the local clock, to allow for
/// network latency and clock differences.
const CLOCK_SKEW: Duration = Duration::from_secs(60);

/// Returns when the response stops being current, its `nextUpdate`.
///
/// # Errors
///
/// Fails when `this_update` is more than `CLOCK_SKEW` after `now`, or
/// `next_update` is absent, before `this_update` or before `now`.
fn check_current(
    this_update: &GeneralizedTime,
    next_update: Option<&GeneralizedTime>,
    now: SystemTime,
) -> Result<SystemTime, StatusError> {
    // RFC 9919 section 5: a client rejects a response without nextUpdate.
    let next_update = next_update.ok_or(StatusError::NoNextUpdate)?;
    let latest_this_update = DateTime::<Utc>::from(now + CLOCK_SKEW);
    if *this_update > latest_this_update
        // RFC 6960 section 4.2.2.1: nextUpdate is when newer information is
        // available, so it cannot come first. Both can be within `CLOCK_SKEW`.
        || next_update < this_update
        || *next_update < DateTime::<Utc>::from(now)
    {
        return Err(StatusError::NotCurrent);
    }
    Ok(SystemTime::from(*next_update))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use chrono::{DateTime, Utc};
    use rasn::types::GeneralizedTime;

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{RSA_PKCS1_SHA256, RSA_PSS_SHA256, RsaEncoding, RsaKeyPair};
    use rasn::types::{Any, BitString, ObjectIdentifier};
    use rasn_pkix::{AlgorithmIdentifier, Certificate};

    use super::{ID_RSASSA_PSS, check_current, verify_signature};

    /// RSASSA-PSS-params (RFC 4055 section 3.1) with SHA-256, MGF1 with SHA-256
    /// and a salt of 32 bytes, as `OpenSSL` writes them.
    const PSS_SHA256: [u8; 54] = [
        0x30, 0x34, 0xA0, 0x0F, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x02, 0x01, 0x05, 0x00, 0xA1, 0x1C, 0x30, 0x1A, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7,
        0x0D, 0x01, 0x01, 0x08, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x02, 0x01, 0x05, 0x00, 0xA2, 0x03, 0x02, 0x01, 0x20,
    ];

    fn pss(parameters: Option<&[u8]>) -> AlgorithmIdentifier {
        AlgorithmIdentifier {
            algorithm: ObjectIdentifier::new_unchecked(ID_RSASSA_PSS.into()),
            parameters: parameters.map(|der| Any::new(der.to_vec())),
        }
    }

    /// `PSS_SHA256` with another byte at `index`.
    fn changed(index: usize, byte: u8) -> Vec<u8> {
        let mut parameters = PSS_SHA256.to_vec();
        *parameters.get_mut(index).unwrap() = byte;
        parameters
    }

    struct RsaIssuer {
        certificate: Certificate,
        key: RsaKeyPair,
    }

    impl RsaIssuer {
        fn new() -> Self {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
            let certificate = rcgen::CertificateParams::default()
                .self_signed(&key)
                .unwrap();
            Self {
                certificate: rasn::der::decode(certificate.der()).unwrap(),
                key: RsaKeyPair::from_pkcs8(key.serialized_der()).unwrap(),
            }
        }

        fn verify(
            &self,
            encoding: &'static dyn RsaEncoding,
            algorithm: &AlgorithmIdentifier,
        ) -> Result<(), String> {
            let mut signature = vec![0; self.key.public_modulus_len()];
            self.key
                .sign(encoding, &SystemRandom::new(), b"message", &mut signature)
                .unwrap();
            verify_signature(
                &BitString::from_slice(&signature),
                algorithm,
                b"message",
                &self.certificate,
            )
            .map_err(|error| error.to_string())
        }
    }

    // Requirement (RFC 4055 section 3.1): the parameters of an RSASSA-PSS
    // signature are in its own algorithm identifier, also when the key is an
    // ordinary RSA key.
    #[test]
    fn a_pss_signature_of_an_rsa_key_is_verified() {
        let issuer = RsaIssuer::new();
        let refused = |parameters: Option<&[u8]>| {
            issuer
                .verify(&RSA_PSS_SHA256, &pss(parameters))
                .unwrap_err()
        };

        assert_eq!(
            issuer.verify(&RSA_PSS_SHA256, &pss(Some(&PSS_SHA256))),
            Ok(())
        );
        assert_eq!(
            issuer.verify(&RSA_PKCS1_SHA256, &pss(Some(&PSS_SHA256))),
            Err("Signature verification failed".to_string())
        );
        assert_eq!(refused(None), "The RSASSA-PSS signature has no parameters");
        // The default hash function is SHA-1.
        assert_eq!(
            refused(Some(&[0x30, 0])),
            "Unsupported hash function in the RSASSA-PSS parameters"
        );
        // SHA-384 for the signature, but MGF1 with SHA-256.
        assert_eq!(
            refused(Some(&changed(16, 2))),
            "Unsupported mask generation function in the RSASSA-PSS parameters"
        );
        assert_eq!(
            refused(Some(&changed(53, 20))),
            "The salt length of the RSASSA-PSS signature is not the length of its hash"
        );
        assert!(refused(Some(&[5, 0])).starts_with("Invalid RSASSA-PSS parameters: "));
    }

    // Requirement (RFC 4055 sections 1.2 and 3.3): an RSASSA-PSS key verifies
    // only signatures that its own parameters allow.
    #[test]
    fn a_pss_key_restricts_its_signatures() {
        let mut issuer = RsaIssuer::new();
        let rsa_with_sha256 = issuer.certificate.signature_algorithm.clone();
        assert_eq!(issuer.verify(&RSA_PKCS1_SHA256, &rsa_with_sha256), Ok(()));

        let shorter_salt = changed(53, 20);
        let mut sha384 = changed(16, 2);
        *sha384.get_mut(46).unwrap() = 2;
        let refusal = "The parameters of the RSASSA-PSS key do not allow the signature";
        for (parameters, expected) in [
            (None, Ok(())),
            (Some(PSS_SHA256.as_slice()), Ok(())),
            (Some(&shorter_salt), Ok(())),
            (Some(&changed(53, 33)), Err(refusal.to_string())),
            (Some(&sha384), Err(refusal.to_string())),
        ] {
            issuer
                .certificate
                .tbs_certificate
                .subject_public_key_info
                .algorithm = pss(parameters);
            assert_eq!(
                issuer.verify(&RSA_PSS_SHA256, &pss(Some(&PSS_SHA256))),
                expected,
                "{parameters:?}"
            );
            assert_eq!(
                issuer.verify(&RSA_PKCS1_SHA256, &rsa_with_sha256),
                Err("The RSASSA-PSS key does not allow another kind of signature".to_string())
            );
        }
    }

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    fn at(time: SystemTime) -> GeneralizedTime {
        DateTime::<Utc>::from(time).fixed_offset()
    }

    fn not_current(this_update: SystemTime, next_update: Option<SystemTime>) -> String {
        check_current(&at(this_update), next_update.map(at).as_ref(), now())
            .unwrap_err()
            .to_string()
    }

    // Requirement: thisUpdate may be at most 60 seconds ahead of the local
    // clock.
    #[test]
    fn this_update_up_to_sixty_seconds_ahead_is_current() {
        let next_update = Some(at(now() + Duration::from_secs(3600)));
        for ahead in [0, 60] {
            let this_update = at(now() + Duration::from_secs(ahead));
            assert_eq!(
                check_current(&this_update, next_update.as_ref(), now()).unwrap(),
                now() + Duration::from_secs(3600)
            );
        }
    }

    #[test]
    fn this_update_more_than_sixty_seconds_ahead_is_refused() {
        assert_eq!(
            not_current(
                now() + Duration::from_secs(61),
                Some(now() + Duration::from_secs(3600))
            ),
            "OCSP response is not current"
        );
    }

    // Requirement (RFC 9919 section 5): a response without nextUpdate is
    // rejected.
    #[test]
    fn absent_next_update_is_refused() {
        assert_eq!(not_current(now(), None), "OCSP response has no nextUpdate");
    }

    // Requirement: a response whose nextUpdate has passed is expired.
    #[test]
    fn next_update_at_or_after_now_is_current() {
        let this_update = at(now() - Duration::from_secs(3600));
        check_current(&this_update, Some(&at(now())), now()).unwrap();
        check_current(
            &this_update,
            Some(&at(now() + Duration::from_secs(1))),
            now(),
        )
        .unwrap();
    }

    #[test]
    fn next_update_in_the_past_is_refused() {
        assert_eq!(
            not_current(
                now() - Duration::from_secs(3600),
                Some(now() - Duration::from_secs(1))
            ),
            "OCSP response is not current"
        );
    }

    // Requirement (RFC 6960 section 4.2.2.1): nextUpdate is after thisUpdate.
    #[test]
    fn next_update_before_this_update_is_refused() {
        let [this_update, next_update] = [40, 20].map(|ahead| now() + Duration::from_secs(ahead));
        assert_eq!(
            not_current(this_update, Some(next_update)),
            "OCSP response is not current"
        );
    }
}
