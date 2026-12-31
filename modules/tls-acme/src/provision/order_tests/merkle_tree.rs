//! Orders of Merkle Tree Certificates.

use std::sync::atomic::{AtomicBool, Ordering};

use ferric_tls::certification_path::CertificateProperties;
use rustls::TrustAnchorId;

use super::*;
use crate::config::{
    AcmeProviderConfig, AcmeSharedHandles, HostConfigs, NonRsaAlgorithm, ServedCertificate,
};
use crate::merkle_tree::MerkleTreeConfig;

const SEQUENCE: u8 = 0x30;
/// The ID 32473.1 of the CA.
const CA_ID: [u8; 4] = [0x81, 0xfd, 0x59, 1];
/// The standalone certificate matches this landmark group, and the landmark-relative one too.
const UP_TO_DATE: [u8; 3] = [2, 1, 42];
/// The ID 32473.1.1.1.42 and the group 32473.1.2.1.{42-}
const LANDMARK_PROPERTIES: [u8; 34] = [
    0, 32, 0, 0, 0, 7, 0x81, 0xfd, 0x59, 1, 1, 1, 42, 0, 1, 0, 17, 0, 15, 14, 0x81, 0xfd, 0x59,
    0x81, 0xfd, 0x59, 1, 1, 2, 2, 1, 1, 42, 0x80,
];

fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = u16::try_from(content.len()).unwrap().to_be_bytes();
    let length: &[u8] = match length {
        [0, short @ 0..0x80] => &[short],
        [0, long] => &[0x81, long],
        [high, low] => &[0x82, high, low],
    };
    [&[tag], length, content].concat()
}

/// The elements in the content of the element at the start of `der`.
fn elements(der: &[u8]) -> Vec<&[u8]> {
    fn split(der: &[u8]) -> (usize, usize) {
        match der {
            [_, 0x81, length, ..] => (3, usize::from(*length)),
            [_, 0x82, high, low, ..] => (4, usize::from(u16::from_be_bytes([*high, *low]))),
            [_, length, ..] => (2, usize::from(*length)),
            _ => panic!("cut off"),
        }
    }
    let (header, length) = split(der);
    let mut content = &der[header..header + length];
    let mut elements = Vec::new();
    while !content.is_empty() {
        let (header, length) = split(content);
        let (element, rest) = content.split_at(header + length);
        elements.push(element);
        content = rest;
    }
    elements
}

/// A certificate of the CA [`CA_ID`] for six days, with `proof` in place of the signature.
fn merkle_tree_certificate(proof: &[u8]) -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap();
    params.not_before = (std::time::SystemTime::now() - DAY).into();
    params.not_after = params.not_before + DAY * 6;
    let ordinary = params.self_signed(&key).unwrap();

    let oid = |last_components: [u8; 2]| {
        element(6, &[&[0x2b, 6, 1, 5, 5, 7][..], &last_components].concat())
    };
    let algorithm = element(SEQUENCE, &oid([6, 67]));
    let attribute = [oid([25, 3]), element(13, &CA_ID)].concat();
    let issuer = element(SEQUENCE, &element(0x31, &element(SEQUENCE, &attribute)));
    let certificate = elements(ordinary.der());
    let mut tbs = elements(certificate[0]);
    tbs[2] = &algorithm;
    tbs[3] = &issuer;
    let tbs = element(SEQUENCE, &tbs.concat());
    let signature = element(3, &[&[0], proof].concat());
    let certificate = element(SEQUENCE, &[tbs, algorithm, signature].concat());
    pem("CERTIFICATE", &certificate)
}

fn pem(label: &str, content: &[u8]) -> String {
    let content = base64::engine::general_purpose::STANDARD.encode(content);
    format!("-----BEGIN {label}-----\n{content}\n-----END {label}-----\n")
}

/// Answers one order with `certificate`. `is_finalized` is the state of the order.
fn answer_order(request: &Received, certificate: &str, is_finalized: &AtomicBool) -> Answer {
    let order = |status: &str| {
        json!({
            "status": status,
            "identifiers": [{"type": "dns", "value": "example.com"}],
            "authorizations": ["SERVER_URL/authorization/1"],
            "finalize": "SERVER_URL/finalize",
            "certificate": "SERVER_URL/certificate",
        })
    };
    let body = match request.path.as_str() {
        "/authorization/1" => json!({
            "status": "valid",
            "identifier": {"type": "dns", "value": "example.com"},
            "challenges": [],
        }),
        "/finalize" => {
            is_finalized.store(true, Ordering::Relaxed);
            order("valid")
        }
        "/order/1" if is_finalized.load(Ordering::Relaxed) => order("valid"),
        "/order" | "/order/1" => order("ready"),
        "/certificate" => Value::String(certificate.to_string()),
        _ => return problem(500, "serverInternal"),
    };
    Answer { status: 200, body }
}

/// The configuration of a host with a `merkle_tree` block for `server`, and what the host serves.
async fn host(server: &AcmeServer) -> (AcmeConfig, ServedCertificate) {
    let ordinary = server.config().await;
    let merkle_tree = MerkleTreeConfig {
        provider: AcmeProviderConfig {
            directory: ordinary.directory.clone(),
            contact: Vec::new(),
            eab_key: None,
            profile: Some("mtc".to_string()),
        },
        cert_key: CertKeySpec::NonRsa(NonRsaAlgorithm::MlDsa44),
    };
    let shared = AcmeSharedHandles {
        memory_account_cache: Arc::default(),
        tls_alpn_01_resolvers: Arc::default(),
        http_01_resolvers: Arc::default(),
    };
    let configs = HostConfigs::new(ordinary, Some(&merkle_tree), &shared);
    let certificate = configs.certificate();
    (configs.merkle_tree.unwrap(), certificate)
}

/// The number of chains that a client gets one of when it requests 32473.1 with `suffix`.
fn matching(certificate: &ServedCertificate, suffix: &[u8]) -> usize {
    let id = TrustAnchorId::new([&CA_ID, suffix].concat()).unwrap();
    let negotiated = Arc::clone(&certificate.negotiated.read());
    let properties = negotiated.iter().map(|candidate| &candidate.properties);
    properties
        .filter(|properties| properties.matches(std::slice::from_ref(&id)))
        .count()
}

// Requirement (sections 6, 8 and 9 of the draft): the standalone certificate is in use at once,
// also from a CA that sends no properties. The landmark-relative one is preferred once it exists,
// and both are there after a restart. The ordinary certificate of the host stays as it is.
#[tokio::test]
async fn a_landmark_certificate_follows_the_standalone_one() {
    assert!(CertificateProperties::try_from(LANDMARK_PROPERTIES.as_slice()).is_ok());
    let standalone = merkle_tree_certificate(&[1; 300]);
    let landmark = [
        pem("CERTIFICATE PROPERTIES", &LANDMARK_PROPERTIES),
        merkle_tree_certificate(&[2; 30]),
    ]
    .concat();
    let is_available = Arc::new(AtomicBool::new(false));
    let server = AcmeServer::start(Box::new({
        let is_available = Arc::clone(&is_available);
        let is_finalized = AtomicBool::new(false);
        move |request| match request.path.as_str() {
            "/landmark" if is_available.load(Ordering::Relaxed) => Answer {
                status: 200,
                body: Value::String(landmark.clone()),
            },
            "/landmark" => Answer {
                status: 202,
                body: Value::Null,
            },
            _ => answer_order(request, &standalone, &is_finalized),
        }
    }))
    .await;
    let (mut config, certificate) = host(&server).await;
    let provision =
        async |config: &mut AcmeConfig| provision_certificate(config, &event_sink()).await.unwrap();

    assert_eq!(provision(&mut config).await, ProvisionOutcome::Issued);
    assert_eq!(matching(&certificate, &[]), 1);
    assert_eq!(matching(&certificate, &UP_TO_DATE), 1);
    let order = &server.requests("/order")[0].payload;
    assert_eq!(order["profile"], "mtc");
    let accept = server.requests("/certificate")[0].accept.clone().unwrap();
    assert!(accept.starts_with(ferric_tls::certification_path::MEDIA_TYPE));

    // The CA asks for a delay, so the next cycle sends no request.
    for _cycle in 0..2 {
        assert_eq!(provision(&mut config).await, ProvisionOutcome::AlreadyValid);
    }
    assert_eq!(server.requests("/landmark").len(), 1);

    is_available.store(true, Ordering::Relaxed);
    let state = config.merkle_tree.as_ref().unwrap();
    state.delay_landmark(Duration::ZERO);
    provision(&mut config).await;
    assert_eq!(matching(&certificate, &[]), 1);
    assert_eq!(matching(&certificate, &UP_TO_DATE), 2);
    let first = certificate.negotiated.read()[0].certified_key.cert[0].clone();
    assert!(first.ends_with(&[2; 30]));
    assert!(certificate.key.read().is_none());

    let (mut restarted, certificate) = host(&server).await;
    restarted.certificate_cache = config.certificate_cache.clone();
    assert_eq!(
        provision(&mut restarted).await,
        ProvisionOutcome::AlreadyValid
    );
    assert_eq!(matching(&certificate, &UP_TO_DATE), 2);
    provision(&mut restarted).await;
    assert_eq!(server.requests("/landmark").len(), 2);
}

// Requirement: an ordinary certificate has no use in a `merkle_tree` block. The error says so, and
// it is not kept, so that a later order can get the right one.
#[tokio::test]
async fn an_ordinary_certificate_is_refused() {
    let key = rcgen::KeyPair::generate().unwrap();
    let ordinary = rcgen::CertificateParams::default()
        .self_signed(&key)
        .unwrap()
        .pem();
    let is_finalized = AtomicBool::new(false);
    let server = AcmeServer::start(Box::new(move |request| {
        answer_order(request, &ordinary, &is_finalized)
    }))
    .await;
    let (mut config, certificate) = host(&server).await;

    let error = provision_certificate(&mut config, &event_sink())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("not a Merkle Tree"), "{error}");
    assert!(certificate.negotiated.read().is_empty());
    let cache_key = get_certificate_cache_key(&config);
    assert_eq!(
        config.certificate_cache.get(&cache_key).await.unwrap(),
        None
    );
}
