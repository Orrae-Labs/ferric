//! A CA with two leaf certificates that signs OCSP responses for tests.

use std::time::{Duration, SystemTime};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use chrono::{DateTime, Utc};
use rasn::prelude::*;
use rasn::types::{Any, BitString, GeneralizedTime, Integer, OctetString, Oid};
use rasn_ocsp::{
    CertId, CertStatus, OcspResponse, OcspResponseStatus, ResponderId, ResponseBytes, ResponseData,
    SingleResponse,
};
use rasn_pkix::{
    AccessDescription, AlgorithmIdentifier, Certificate, GeneralName, Name, SubjectPublicKeyInfo,
    Validity, Version,
};

use crate::crypto::CertIdHash;

const ECDSA_WITH_SHA256: &Oid = rasn::oid!("1.2.840.10045.4.3.2");
const ID_PKIX_OCSP_BASIC: &Oid = rasn::oid!("1.3.6.1.5.5.7.48.1.1");

/// A `BasicOcspResponse` that keeps the exact bytes of its certificates.
#[derive(AsnType, Encode)]
struct WireBasicResponse {
    tbs_response_data: ResponseData,
    signature_algorithm: AlgorithmIdentifier,
    signature: BitString,
    #[rasn(tag(explicit(context, 0)))]
    certs: Option<Vec<Any>>,
}

/// An extension that states `critical` also when it has its default value,
/// which some CAs do and a re-encoding leaves out.
#[derive(AsnType, Encode)]
struct WireExtension {
    extn_id: ObjectIdentifier,
    critical: bool,
    extn_value: OctetString,
}

#[derive(AsnType, Encode)]
struct WireTbsCertificate {
    #[rasn(tag(explicit(context, 0)))]
    version: Version,
    serial_number: Integer,
    signature: AlgorithmIdentifier,
    issuer: Name,
    validity: Validity,
    subject: Name,
    subject_public_key_info: SubjectPublicKeyInfo,
    #[rasn(tag(explicit(context, 3)))]
    extensions: Vec<WireExtension>,
}

#[derive(AsnType, Encode)]
struct WireCertificate {
    tbs_certificate: WireTbsCertificate,
    signature_algorithm: AlgorithmIdentifier,
    signature_value: BitString,
}

pub(crate) struct TestPki {
    issuer_params: rcgen::CertificateParams,
    issuer_key: rcgen::KeyPair,
    pub(crate) issuer: Certificate,
    pub(crate) leaf: Certificate,
    pub(crate) other_leaf: Certificate,
}

/// One `SingleResponse` to put into a response.
#[derive(Clone)]
pub(crate) struct Entry<'a> {
    pub(crate) certificate: &'a Certificate,
    pub(crate) hash: CertIdHash,
    pub(crate) status: CertStatus,
    /// How long before the current time `thisUpdate` is.
    pub(crate) age: Duration,
    /// The time from `thisUpdate` to `nextUpdate`.
    pub(crate) valid_for: Duration,
}

impl<'a> Entry<'a> {
    pub(crate) fn good(certificate: &'a Certificate) -> Self {
        Self {
            certificate,
            hash: CertIdHash::Sha256,
            status: CertStatus::Good,
            age: Duration::ZERO,
            valid_for: Duration::from_secs(3600),
        }
    }
}

fn algorithm(oid: &Oid) -> AlgorithmIdentifier {
    AlgorithmIdentifier {
        algorithm: oid.to_owned(),
        parameters: None,
    }
}

fn sign(key: &rcgen::KeyPair, message: &[u8]) -> BitString {
    let signature = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key.serialized_der())
        .unwrap()
        .sign(&aws_lc_rs::rand::SystemRandom::new(), message)
        .unwrap();
    BitString::from_slice(signature.as_ref())
}

fn generalized(time: SystemTime) -> GeneralizedTime {
    DateTime::<Utc>::from(time).fixed_offset()
}

impl TestPki {
    pub(crate) fn new() -> Self {
        Self::with_responder("http://ocsp.example")
    }

    /// Like [`Self::new`], with certificates that name the responder `url`.
    pub(crate) fn with_responder(url: &str) -> Self {
        let authority_information_access = rasn::der::encode(&vec![AccessDescription {
            access_method:
                Oid::ISO_IDENTIFIED_ORGANISATION_DOD_INTERNET_SECURITY_MECHANISMS_PKIX_AD_OCSP
                    .to_owned(),
            access_location: GeneralName::Uri(url.to_string().try_into().unwrap()),
        }])
        .unwrap();
        let issuer_key = rcgen::KeyPair::generate().unwrap();
        let mut issuer_params = rcgen::CertificateParams::default();
        issuer_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let issuer_der = issuer_params.self_signed(&issuer_key).unwrap();
        let issuer = rcgen::Issuer::from_params(&issuer_params, &issuer_key);
        let [leaf, other_leaf] = ["leaf.example", "other.example"].map(|name| {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
            params
                .custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 5, 5, 7, 1, 1],
                    authority_information_access.clone(),
                ));
            let certificate = params.signed_by(&key, &issuer).unwrap();
            rasn::der::decode(certificate.der()).unwrap()
        });
        Self {
            issuer: rasn::der::decode(issuer_der.der()).unwrap(),
            leaf,
            other_leaf,
            issuer_params,
            issuer_key,
        }
    }

    /// The key and certificate of a responder that the CA authorized from
    /// `not_before` to `not_after`.
    pub(crate) fn delegate(
        &self,
        not_before: SystemTime,
        not_after: SystemTime,
    ) -> (rcgen::KeyPair, Certificate) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::OcspSigning];
        params.not_before = not_before.into();
        params.not_after = not_after.into();
        let issuer = rcgen::Issuer::from_params(&self.issuer_params, &self.issuer_key);
        let certificate = params.signed_by(&key, &issuer).unwrap();
        (key, rasn::der::decode(certificate.der()).unwrap())
    }

    /// The DER of `certificate` with explicit default values, signed by the CA.
    pub(crate) fn with_explicit_defaults(&self, certificate: &Certificate) -> Vec<u8> {
        let tbs = certificate.tbs_certificate.clone();
        let tbs_certificate = WireTbsCertificate {
            version: tbs.version,
            serial_number: tbs.serial_number,
            signature: tbs.signature,
            issuer: tbs.issuer,
            validity: tbs.validity,
            subject: tbs.subject,
            subject_public_key_info: tbs.subject_public_key_info,
            extensions: tbs
                .extensions
                .unwrap()
                .iter()
                .map(|extension| WireExtension {
                    extn_id: extension.extn_id.clone(),
                    critical: extension.critical,
                    extn_value: extension.extn_value.clone(),
                })
                .collect(),
        };
        let signature = sign(
            &self.issuer_key,
            &rasn::der::encode(&tbs_certificate).unwrap(),
        );
        rasn::der::encode(&WireCertificate {
            tbs_certificate,
            signature_algorithm: algorithm(ECDSA_WITH_SHA256),
            signature_value: signature,
        })
        .unwrap()
    }

    /// A successful `OCSPResponse` with `entries`, signed by the CA.
    pub(crate) fn response(&self, entries: &[Entry<'_>], now: SystemTime) -> Vec<u8> {
        self.response_signed_by(&self.issuer_key, None, entries, now)
    }

    /// Like [`Self::response`], signed with `signer_key` and with
    /// the DER `signer_certificate` in the `certs` field.
    pub(crate) fn response_signed_by(
        &self,
        signer_key: &rcgen::KeyPair,
        signer_certificate: Option<Vec<u8>>,
        entries: &[Entry<'_>],
        now: SystemTime,
    ) -> Vec<u8> {
        let tbs_response_data = ResponseData {
            version: Integer::from(0),
            responder_id: ResponderId::ByKey(OctetString::from(vec![0; 20])),
            produced_at: generalized(now),
            responses: entries
                .iter()
                .map(|entry| self.single_response(entry, now))
                .collect(),
            response_extensions: None,
        };
        let signature = sign(signer_key, &rasn::der::encode(&tbs_response_data).unwrap());
        let basic_response = WireBasicResponse {
            tbs_response_data,
            signature_algorithm: algorithm(ECDSA_WITH_SHA256),
            signature,
            certs: signer_certificate.map(|certificate| vec![Any::new(certificate)]),
        };
        rasn::der::encode(&OcspResponse {
            status: OcspResponseStatus::Successful,
            bytes: Some(ResponseBytes {
                r#type: ID_PKIX_OCSP_BASIC.to_owned(),
                response: OctetString::from(rasn::der::encode(&basic_response).unwrap()),
            }),
        })
        .unwrap()
    }

    fn single_response(&self, entry: &Entry<'_>, now: SystemTime) -> SingleResponse {
        let issuer = &self.issuer.tbs_certificate;
        let this_update = now - entry.age;
        SingleResponse {
            cert_id: CertId {
                hash_algorithm: algorithm(entry.hash.oid()),
                issuer_name_hash: entry
                    .hash
                    .digest(&rasn::der::encode(&issuer.subject).unwrap())
                    .into(),
                issuer_key_hash: entry
                    .hash
                    .digest(
                        issuer
                            .subject_public_key_info
                            .subject_public_key
                            .as_raw_slice(),
                    )
                    .into(),
                serial_number: entry.certificate.tbs_certificate.serial_number.clone(),
            },
            cert_status: entry.status.clone(),
            this_update: generalized(this_update),
            next_update: Some(generalized(this_update + entry.valid_for)),
            single_extensions: None,
        }
    }
}
