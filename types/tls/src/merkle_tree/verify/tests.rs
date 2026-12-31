use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustls::pki_types::{PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig};

use super::super::standalone_properties;
use super::*;
use crate::builder::{client_config_builder, server_config_builder};
use crate::negotiation::{NegotiatedCertificate, NegotiatingResolver};
use crate::trust_anchors;

/// 32473.1
const CA_ID: [u8; 4] = [0x81, 0xfd, 0x59, 1];
const LOG_NUMBER: u64 = 3;
/// The entry in the last leaf of `4..7`.
const INDEX: u64 = 6;
const SERIAL: u64 = LOG_NUMBER << INDEX_BITS | INDEX;
const SUBTREE: Subtree = Subtree { start: 4, end: 7 };

fn name() -> Vec<u8> {
    let attribute = [
        der::write(OBJECT_IDENTIFIER, super::super::TRUST_ANCHOR_ID),
        der::write(der::RELATIVE_OID, &CA_ID),
    ]
    .concat();
    let set = der::write(der::SET, &der::write(SEQUENCE, &attribute));
    der::write(SEQUENCE, &set)
}

fn integer(value: u64) -> Vec<u8> {
    let digits = value.to_be_bytes();
    let first = digits.iter().position(|digit| *digit != 0).unwrap_or(7);
    let digits = &digits[first..];
    let sign: &[u8] = if digits[0] >= 0x80 { &[0] } else { &[] };
    der::write(INTEGER, &[sign, digits].concat())
}

/// A CA with all that a test can get wrong.
struct Authority {
    key: rcgen::KeyPair,
    signature_id: Vec<u8>,
    serials: (u64, u64),
    /// Extensions besides that of a Merkle Tree CA
    extensions: Vec<Vec<u8>>,
}

fn extension(id: &[u8], is_critical: bool, value: &[u8]) -> Vec<u8> {
    let critical = if is_critical {
        der::write(BOOLEAN, &[0xff])
    } else {
        Vec::new()
    };
    let content = [
        der::write(OBJECT_IDENTIFIER, id),
        critical,
        der::write(OCTET_STRING, value),
    ];
    der::write(SEQUENCE, &content.concat())
}

fn basic_constraints() -> Vec<u8> {
    let value = der::write(SEQUENCE, &der::write(BOOLEAN, &[0xff]));
    extension(BASIC_CONSTRAINTS, true, &value)
}

fn key_usage() -> Vec<u8> {
    extension(
        KEY_USAGE,
        true,
        &der::write(BIT_STRING, &[2, KEY_CERT_SIGN]),
    )
}

impl Authority {
    fn new(algorithm: &'static rcgen::SignatureAlgorithm) -> Self {
        let signature_id = if algorithm == &rcgen::PKCS_ML_DSA_44 {
            rustls_pki_types::alg_id::ML_DSA_44
        } else {
            rustls_pki_types::alg_id::ECDSA_SHA384
        };
        Self {
            key: rcgen::KeyPair::generate_for(algorithm).unwrap(),
            signature_id: signature_id.to_vec(),
            serials: (1 << INDEX_BITS, u64::MAX),
            extensions: vec![basic_constraints(), key_usage()],
        }
    }

    fn public_key(&self) -> Vec<u8> {
        rcgen::PublicKeyData::subject_public_key_info(&self.key)
    }

    /// An unsigned certificate (RFC 9925) of the CA.
    fn certificate(&self) -> CertificateDer<'static> {
        let parameters = [
            der::write(SEQUENCE, &self.signature_id),
            integer(self.serials.0),
            integer(self.serials.1),
        ]
        .concat();
        let authority = extension(
            CERTIFICATION_AUTHORITY,
            true,
            &der::write(SEQUENCE, &parameters),
        );
        let extensions = [authority, self.extensions.concat()].concat();
        let unsigned = der::write(
            SEQUENCE,
            &der::write(OBJECT_IDENTIFIER, &[0x2b, 6, 1, 5, 5, 7, 6, 36]),
        );
        let validity = [&b"\x17\x0d260101000000Z"[..], b"\x17\x0d360101000000Z"].concat();
        let tbs = [
            der::write(VERSION, &integer(2)),
            integer(1),
            unsigned.clone(),
            name(),
            der::write(SEQUENCE, &validity),
            name(),
            self.public_key(),
            der::write(EXTENSIONS, &der::write(SEQUENCE, &extensions)),
        ]
        .concat();
        let certificate = [
            der::write(SEQUENCE, &tbs),
            unsigned,
            der::write(BIT_STRING, &[0]),
        ];
        CertificateDer::from(der::write(SEQUENCE, &certificate.concat()))
    }

    fn roots(&self) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        trust_anchors::add(&mut roots, self.certificate()).unwrap();
        Arc::new(roots)
    }

    /// Issues a certificate for `localhost`.
    fn issue(&self, log_number: u64) -> Issued {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_44).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let now = SystemTime::now();
        params.not_before = (now - Duration::from_hours(1)).into();
        params.not_after = (now + Duration::from_hours(1)).into();
        let ordinary = params.self_signed(&key).unwrap();
        let content = der::read_only(ordinary.der(), SEQUENCE).unwrap();
        let (ordinary, _) = der::read(content, SEQUENCE).unwrap();
        let parsed = Tbs::parse(ordinary).unwrap();
        let algorithm = der::write(SEQUENCE, &PROOF_ALGORITHM);
        let tbs = [
            parsed.version,
            &integer(log_number << INDEX_BITS | INDEX),
            &algorithm,
            &name(),
            parsed.validity,
            parsed.subject,
            parsed.public_key,
            parsed.rest,
        ]
        .concat();

        let entry = Tbs::parse(&tbs).unwrap().entry_hash(&[0, 0]).unwrap();
        let sibling = [7; 32];
        let root = hash(&[&[1], &sibling, &entry]);
        let message = cosigned_subtree(&CA_ID, log_number, SUBTREE, &root).unwrap();
        let signature = rcgen::SigningKey::sign(&self.key, &message).unwrap();
        let length = u16::try_from(signature.len()).unwrap().to_be_bytes();
        let cosignatures = [
            // An unknown cosigner is ignored.
            &[1, 9, 0, 1, 7, 4][..],
            &CA_ID,
            &length,
            &signature,
        ]
        .concat();
        let length = u32::try_from(cosignatures.len()).unwrap().to_be_bytes();
        let proof = [
            &[0, 0][..],
            &SUBTREE.start.to_be_bytes()[2..],
            &SUBTREE.end.to_be_bytes()[2..],
            &[0, 32],
            &sibling,
            &length[1..],
            &cosignatures,
        ]
        .concat();
        Issued { key, tbs, proof }
    }
}

struct Issued {
    key: rcgen::KeyPair,
    tbs: Vec<u8>,
    proof: Vec<u8>,
}

impl Issued {
    fn certificate(&self) -> CertificateDer<'static> {
        let certificate = [
            der::write(SEQUENCE, &self.tbs),
            der::write(SEQUENCE, &PROOF_ALGORITHM),
            der::write(BIT_STRING, &[&[0], &*self.proof].concat()),
        ];
        CertificateDer::from(der::write(SEQUENCE, &certificate.concat()))
    }

    fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::try_from(self.key.serialize_der()).unwrap()
    }

    fn server(&self) -> ServerConfig {
        server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![self.certificate()], self.private_key())
            .unwrap()
    }
}

fn client(roots: Arc<RootCertStore>) -> ClientConfig {
    client_config_builder()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// Makes a handshake, and returns the certificate that the client got.
fn connect(client: ClientConfig, server: ServerConfig) -> Result<Vec<u8>, rustls::Error> {
    let name = ServerName::try_from("localhost").unwrap();
    let mut client = rustls::ClientConnection::new(Arc::new(client), name).unwrap();
    let mut server = rustls::ServerConnection::new(Arc::new(server)).unwrap();
    while client.wants_write() || server.wants_write() {
        let mut sent = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut sent).unwrap();
        }
        let mut sent = &*sent;
        while !sent.is_empty() {
            server.read_tls(&mut sent).unwrap();
            server.process_new_packets()?;
        }
        let mut sent = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut sent).unwrap();
        }
        let mut sent = &*sent;
        while !sent.is_empty() {
            client.read_tls(&mut sent).unwrap();
            client.process_new_packets()?;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    Ok(client.peer_certificates().unwrap()[0].to_vec())
}

// Requirement (section 7.2): a certificate is accepted with a proof and a signature of a trusted
// CA, whatever the type of its key.
#[test]
fn a_certificate_of_a_trusted_ca_is_accepted() {
    for algorithm in [&rcgen::PKCS_ML_DSA_44, &rcgen::PKCS_ECDSA_P384_SHA384] {
        let authority = Authority::new(algorithm);
        let issued = authority.issue(LOG_NUMBER);
        let received = connect(client(authority.roots()), issued.server());
        assert_eq!(received.as_deref(), Ok(&*issued.certificate()));

        let other = Authority::new(algorithm);
        assert!(connect(client(other.roots()), issued.server()).is_err());
    }
}

// Requirement: servers with `client_auth` accept such certificates too.
#[test]
fn a_client_certificate_of_a_trusted_ca_is_accepted() {
    let authority = Authority::new(&rcgen::PKCS_ML_DSA_44);
    let issued = authority.issue(LOG_NUMBER);
    let connect_to_server_with = |roots: Arc<RootCertStore>| {
        let provider = Arc::new(crate::builder::post_quantum_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(roots, provider)
            .build()
            .unwrap();
        let server = server_config_builder()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![issued.certificate()], issued.private_key())
            .unwrap();
        let client = client_config_builder()
            .unwrap()
            .with_root_certificates(authority.roots())
            .with_client_auth_cert(vec![issued.certificate()], issued.private_key())
            .unwrap();
        connect(client, server)
    };
    assert!(connect_to_server_with(authority.roots()).is_ok());
    let other = Authority::new(&rcgen::PKCS_ML_DSA_44);
    assert!(connect_to_server_with(other.roots()).is_err());
}

// Requirement (section 7.2): every bit of the certificate and of the used parts of the proof is
// covered. The unknown cosigner and the signature algorithm in the certificate are not part of
// the log entry; `webpki` checks the latter.
#[test]
fn a_changed_certificate_is_refused() {
    let authority = Authority::new(&rcgen::PKCS_ML_DSA_44);
    let issued = authority.issue(LOG_NUMBER);
    let anchor = trust_anchor(&authority.certificate()).unwrap().unwrap();
    let (_, key) = der::read(&anchor.subject_public_key_info, SEQUENCE).unwrap();
    let key = &der::read_only(key, BIT_STRING).unwrap()[1..];
    let is_accepted =
        |tbs: &[u8], proof: &[u8]| verify(key, &der::write(SEQUENCE, tbs), proof).is_some();
    assert!(is_accepted(&issued.tbs, &issued.proof));

    let algorithm = der::write(SEQUENCE, &PROOF_ALGORITHM);
    let algorithm_at = issued
        .tbs
        .windows(algorithm.len())
        .position(|window| window == algorithm)
        .unwrap();
    for position in 0..issued.tbs.len() {
        let mut tbs = issued.tbs.clone();
        tbs[position] ^= 1;
        let is_covered = !(algorithm_at..algorithm_at + algorithm.len()).contains(&position);
        assert!(
            !is_covered || !is_accepted(&tbs, &issued.proof),
            "{position}"
        );
    }
    let unknown_signature_at = 2 + 6 + 6 + 2 + 32 + 3 + 4;
    for position in 0..issued.proof.len() {
        let mut proof = issued.proof.clone();
        proof[position] ^= 1;
        let is_covered = !(unknown_signature_at - 3..=unknown_signature_at).contains(&position);
        assert!(
            !is_covered || !is_accepted(&issued.tbs, &proof),
            "{position}"
        );
    }
}

// Requirement (sections 5.5 and 7.5): serial numbers outside of the range of the CA certificate
// are revoked, and log 0 does not exist.
#[test]
fn serial_numbers_outside_of_the_range_are_refused() {
    let mut authority = Authority::new(&rcgen::PKCS_ML_DSA_44);
    for (serials, is_accepted) in [
        ((SERIAL, SERIAL), true),
        ((SERIAL + 1, u64::MAX), false),
        ((1 << INDEX_BITS, SERIAL - 1), false),
    ] {
        authority.serials = serials;
        let server = authority.issue(LOG_NUMBER).server();
        let received = connect(client(authority.roots()), server);
        assert_eq!(received.is_ok(), is_accepted, "{serials:?}");
    }
    authority.serials = (0, u64::MAX);
    assert!(connect(client(authority.roots()), authority.issue(0).server()).is_err());
}

// Requirement (section 5.5): the key of the CA must not be used for certificates that it signed
// directly.
#[test]
fn a_directly_signed_certificate_is_refused() {
    let authority = Authority::new(&rcgen::PKCS_ML_DSA_44);
    let mut issued = authority.issue(LOG_NUMBER);
    let algorithm = der::write(SEQUENCE, &authority.signature_id);
    let tbs = Tbs::parse(&issued.tbs).unwrap();
    issued.tbs = [
        tbs.version,
        &der::write(INTEGER, tbs.serial),
        &algorithm,
        tbs.issuer,
        tbs.validity,
        tbs.subject,
        tbs.public_key,
        tbs.rest,
    ]
    .concat();
    let tbs = der::write(SEQUENCE, &issued.tbs);
    let signature = rcgen::SigningKey::sign(&authority.key, &tbs).unwrap();
    let signature = der::write(BIT_STRING, &[&[0], &*signature].concat());
    let certificate = der::write(SEQUENCE, &[tbs, algorithm, signature].concat());
    let server = server_config_builder()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.into()], issued.private_key())
        .unwrap();
    assert!(connect(client(authority.roots()), server).is_err());
}

// Requirement (section 5.5): what the certificate of a CA has to be.
#[test]
fn only_certificates_of_authorities_are_trusted() {
    let authority = |change: fn(&mut Authority)| {
        let mut authority = Authority::new(&rcgen::PKCS_ML_DSA_44);
        change(&mut authority);
        trust_anchor(&authority.certificate()).map(|anchor| anchor.is_some())
    };
    assert_eq!(authority(|_| {}), Ok(true));
    assert_eq!(
        authority(|it| it.extensions = vec![basic_constraints()]),
        Err(UnusableAuthority::NotAnAuthority)
    );
    assert_eq!(
        authority(|it| it.extensions = vec![key_usage()]),
        Err(UnusableAuthority::NotAnAuthority)
    );
    assert_eq!(
        authority(|it| it.extensions.push(extension(&[0x55, 0x1d, 30], true, &[]))),
        Err(UnusableAuthority::UnknownCriticalExtension)
    );
    assert_eq!(
        authority(|it| it.extensions.push(extension(&[0x55, 0x1d, 30], false, &[]))),
        Ok(true)
    );
    assert_eq!(
        authority(|it| it.signature_id = rustls_pki_types::alg_id::ED25519.to_vec()),
        Err(UnusableAuthority::UnsupportedSignatureAlgorithm)
    );

    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().unwrap();
    let ordinary = params.self_signed(&key).unwrap();
    assert_eq!(trust_anchor(ordinary.der()).unwrap(), None);
}

// Requirement: a client gets the Merkle Tree Certificate of a server that has an ordinary one too
// when it requests the trust anchors that it needs.
#[test]
fn a_client_gets_the_certificate_that_it_requests() {
    let authority = Authority::new(&rcgen::PKCS_ML_DSA_44);
    let (first, second) = (authority.issue(LOG_NUMBER), authority.issue(LOG_NUMBER));
    let certified_key = |issued: &Issued| {
        let key = aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(issued.private_key())
            .unwrap();
        Arc::new(CertifiedKey::new(vec![issued.certificate()], key))
    };
    let resolver = || NegotiatingResolver {
        candidates: vec![NegotiatedCertificate {
            properties: standalone_properties(
                ca_id(der::read_only(&name(), SEQUENCE).unwrap()).unwrap(),
            )
            .unwrap(),
            certified_key: certified_key(&second),
        }],
        fallback: Arc::new(rustls::sign::SingleCertAndKey::from(certified_key(&first))),
    };
    let server = || {
        server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver()))
    };
    let roots = authority.roots();
    let mut requesting = client(Arc::clone(&roots));
    requesting.trust_anchors = Some(trust_anchors::requested(&roots));
    assert_eq!(
        connect(requesting, server()).unwrap(),
        &*second.certificate()
    );
    assert_eq!(
        connect(client(roots), server()).unwrap(),
        &*first.certificate()
    );
}

// Requirement: certificates of other implementations are understood. These are of the public test
// CA `insecure.exp.magnolia-ca.dev`, which issues for every name without validation.
#[test]
fn a_certificate_of_a_public_test_ca_is_accepted() {
    use rustls::client::danger::ServerCertVerifier as _;
    use rustls_pki_types::pem::PemObject as _;

    let leaf = include_bytes!("leaf.pem");
    let mut roots = RootCertStore::empty();
    let authority = CertificateDer::from_pem_slice(include_bytes!("ca.pem")).unwrap();
    trust_anchors::add(&mut roots, authority).unwrap();
    let requested = trust_anchors::requested(&roots);
    let provider = Arc::new(crate::builder::post_quantum_provider());
    let verifier =
        rustls::client::WebPkiServerVerifier::builder_with_provider(roots.into(), provider)
            .build()
            .unwrap();
    let certificate = CertificateDer::from_pem_slice(leaf).unwrap();
    let verify = |name: &'static str, days: u32| {
        // 2027-01-01 and later
        let now = Duration::from_hours(24) * (20_819 + days);
        let name = ServerName::try_from(name).unwrap();
        let now = rustls_pki_types::UnixTime::since_unix_epoch(now);
        verifier.verify_server_cert(&certificate, &[], &name, &[], now)
    };
    assert!(verify("mtc-test.example.com", 0).is_ok());
    assert!(verify("other.example.com", 0).is_err());
    assert!(verify("mtc-test.example.com", 30).is_err());

    // The properties that the CA sent are the ones that Ferric gives such a certificate.
    let path = crate::certification_path::CertificationPath::parse_pem_list(leaf).unwrap();
    let issuer = super::super::issuer_id(&certificate).unwrap();
    assert_eq!(requested, std::slice::from_ref(&issuer));
    assert_eq!(
        Some(&path[0].properties),
        standalone_properties(issuer).as_ref()
    );
}

// Requirement (section 5.3.1): the text form of the example ID in the draft, and components that
// are not encoded as X.690 requires are refused.
#[test]
fn ids_have_a_dotted_form() {
    assert_eq!(dotted(&CA_ID).as_deref(), Some("32473.1"));
    let largest = [&[0x83][..], &[0xff; 17], &[0x7f]].concat();
    assert_eq!(dotted(&largest), Some(u128::MAX.to_string()));
    for invalid in [
        &[0x80, 1][..],
        &[0x81],
        &[1, 0x81],
        &[&[0x84][..], &[0x80; 17], &[0]].concat(),
    ] {
        assert_eq!(dotted(invalid), None, "{invalid:?}");
    }
}
