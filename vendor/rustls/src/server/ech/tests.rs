use std::io::{Read, Write};

use pki_types::pem::PemObject;
use pki_types::{CertificateDer, PrivateKeyDer, ServerName};

use super::*;
use crate::client::{EchConfig, EchGreaseConfig, EchMode};
use crate::common_state::HandshakeKind;
use crate::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
use crate::crypto::aws_lc_rs::hpke::{
    DH_KEM_P256_HKDF_SHA256_AES_128, DH_KEM_P256_HKDF_SHA256_AES_256,
};
#[cfg(not(feature = "fips"))]
use crate::crypto::aws_lc_rs::hpke::{
    DH_KEM_X25519_HKDF_SHA256_AES_128, X_WING_HKDF_SHA256_AES_128,
};
use crate::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs as provider};
use crate::error::PeerIncompatible;
use crate::quic;
use crate::server::{Acceptor, ServerConfig, ServerConnection};
use crate::{ClientConfig, ClientConnection, RootCertStore};

/// The only name in the test certificate.
const CERTIFIED: &str = "localhost";
const OTHER: &str = "other.example";

fn name(name: &'static str) -> DnsName<'static> {
    DnsName::try_from(name).unwrap()
}

fn key(config_id: u8, public_name: &'static str, suite: &'static dyn Hpke) -> EchKey {
    EchKey::generate(config_id, name(public_name), 32, &[suite]).unwrap()
}

fn keys(current: Vec<EchKey>) -> Arc<EchKeys> {
    Arc::new(EchKeys::new(current, vec![]).unwrap())
}

#[derive(Debug)]
struct Fixed(Arc<EchKeys>);

impl ProvidesEchKeys for Fixed {
    fn ech_keys(&self) -> Option<Arc<EchKeys>> {
        Some(Arc::clone(&self.0))
    }
}

fn enable(keys: &EchKeys) -> EchMode {
    EchConfig::new(keys.config_list(), ALL_SUPPORTED_SUITES)
        .unwrap()
        .into()
}

fn crypto(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: groups.to_vec(),
        ..provider::default_provider()
    })
}

const BOTH_GROUPS: &[&dyn SupportedKxGroup] =
    &[provider::kx_group::SECP384R1, provider::kx_group::SECP256R1];
/// Clients with [`BOTH_GROUPS`] have no key share for this one at first.
const NEEDS_RETRY: &[&dyn SupportedKxGroup] = &[provider::kx_group::SECP256R1];

fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_slice(include_bytes!(
            "../../testdata/test-ca/rsa-2048/ca.der"
        )))
        .unwrap();
    roots
}

fn client_config(mode: EchMode) -> ClientConfig {
    ClientConfig::builder_with_provider(crypto(BOTH_GROUPS))
        .with_ech(mode)
        .unwrap()
        .with_root_certificates(roots())
        .with_no_client_auth()
}

fn server_config(groups: &[&'static dyn SupportedKxGroup]) -> ServerConfig {
    let chain = [
        &include_bytes!("../../testdata/test-ca/rsa-2048/end.der")[..],
        &include_bytes!("../../testdata/test-ca/rsa-2048/inter.der")[..],
    ];
    ServerConfig::builder_with_provider(crypto(groups))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            chain.map(CertificateDer::from).to_vec(),
            PrivateKeyDer::from_pem_slice(include_bytes!(
                "../../testdata/test-ca/rsa-2048/end.key"
            ))
            .unwrap(),
        )
        .unwrap()
}

fn server_with(keys: &Arc<EchKeys>, groups: &[&'static dyn SupportedKxGroup]) -> ServerConnection {
    let mut config = server_config(groups);
    config.ech_keys = Some(Arc::new(Fixed(Arc::clone(keys))));
    ServerConnection::new(Arc::new(config)).unwrap()
}

fn client(config: ClientConfig, name: &'static str) -> ClientConnection {
    ClientConnection::new(Arc::new(config), ServerName::try_from(name).unwrap()).unwrap()
}

/// Passes messages on until both sides are done, or one fails.
fn handshake(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), Error> {
    while client.wants_write() || server.wants_write() {
        let mut to_server = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut to_server).unwrap();
        }
        let mut to_server = to_server.as_slice();
        while !to_server.is_empty() {
            server.read_tls(&mut to_server).unwrap();
            server.process_new_packets()?;
        }

        let mut to_client = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut to_client).unwrap();
        }
        let mut to_client = to_client.as_slice();
        while !to_client.is_empty() {
            client.read_tls(&mut to_client).unwrap();
            client.process_new_packets()?;
        }
    }
    Ok(())
}

/// RFC 9849 section 7.2: the client checks the confirmation in the `ServerHello`, and
/// section 7.2.1: the one in the `HelloRetryRequest`.
#[test]
fn offers_are_accepted_with_every_kem() {
    for suite in ALL_SUPPORTED_SUITES {
        for (groups, kind) in [
            (BOTH_GROUPS, HandshakeKind::Full),
            (NEEDS_RETRY, HandshakeKind::FullWithHelloRetryRequest),
        ] {
            let keys = keys(vec![key(7, OTHER, *suite)]);
            let mut client = client(client_config(enable(&keys)), CERTIFIED);
            let mut server = server_with(&keys, groups);
            handshake(&mut client, &mut server).unwrap();

            assert!(!client.is_handshaking() && !server.is_handshaking());
            assert_eq!(client.ech_status(), EchStatus::Accepted, "{suite:?}");
            assert_eq!(server.ech_status(), EchStatus::Accepted);
            assert_eq!(server.server_name(), Some(CERTIFIED));
            assert_eq!(server.handshake_kind(), Some(kind));
        }
    }
}

#[test]
fn the_real_name_is_not_sent_in_the_clear() {
    let keys = keys(vec![key(7, OTHER, DH_KEM_P256_HKDF_SHA256_AES_128)]);
    let mut client = client(client_config(enable(&keys)), CERTIFIED);
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();

    let contains = |name: &str| hello.windows(name.len()).any(|w| w == name.as_bytes());
    assert!(contains(OTHER));
    assert!(!contains(CERTIFIED));
}

/// The lengths of the content of the encrypted records in the first answer of `server`.
fn encrypted_lengths(client: &mut ClientConnection, server: &mut ServerConnection) -> Vec<usize> {
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    let mut hello = hello.as_slice();
    while !hello.is_empty() {
        server.read_tls(&mut hello).unwrap();
        server.process_new_packets().unwrap();
    }
    let mut answer = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut answer).unwrap();
    }
    let mut unread = answer.as_slice();
    while !unread.is_empty() {
        client.read_tls(&mut unread).unwrap();
        client.process_new_packets().unwrap();
    }
    assert!(
        !client.is_handshaking(),
        "the client understands the padding"
    );

    let mut lengths = Vec::new();
    let mut records = answer.as_slice();
    while let [content_type, _, _, high, low, rest @ ..] = records {
        let len = usize::from(u16::from_be_bytes([*high, *low]));
        if *content_type == 23 {
            // without the content type and the tag
            lengths.push(len - 17);
        }
        records = &rest[len..];
    }
    lengths
}

/// RFC 9849 section 6.1.3: the length of the answer could tell the name.
#[test]
fn the_answer_to_a_hidden_name_is_padded() {
    let keys = keys(vec![key(7, OTHER, DH_KEM_P256_HKDF_SHA256_AES_128)]);
    let padded = encrypted_lengths(
        &mut client(client_config(enable(&keys)), CERTIFIED),
        &mut server_with(&keys, BOTH_GROUPS),
    );
    assert_eq!(padded, [4096]);

    // control: the length is exact without ECH
    let plain = ClientConfig::builder_with_provider(crypto(BOTH_GROUPS))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots())
        .with_no_client_auth();
    let exact = encrypted_lengths(
        &mut client(plain, CERTIFIED),
        &mut server_with(&keys, BOTH_GROUPS),
    );
    assert!(
        matches!(exact[..], [len] if len < 4096 && len % 32 != 0),
        "{exact:?}"
    );
}

#[test]
fn padding_stays_within_the_largest_record() {
    let keys = keys(vec![key(7, OTHER, DH_KEM_P256_HKDF_SHA256_AES_128)]);
    let mut config = server_config(BOTH_GROUPS);
    config.ech_keys = Some(Arc::new(Fixed(Arc::clone(&keys))));
    config.max_fragment_size = Some(1005);
    let lengths = encrypted_lengths(
        &mut client(client_config(enable(&keys)), CERTIFIED),
        &mut ServerConnection::new(Arc::new(config)).unwrap(),
    );
    assert!(lengths.len() > 1);
    assert!(lengths.iter().all(|len| *len == 1000), "{lengths:?}");
}

#[test]
fn an_acceptor_gives_the_decrypted_hello() {
    let keys = keys(vec![key(7, OTHER, DH_KEM_P256_HKDF_SHA256_AES_128)]);
    for (groups, mut acceptor, name, status) in [
        (
            BOTH_GROUPS,
            Acceptor::with_ech_keys(Arc::clone(&keys)),
            CERTIFIED,
            EchStatus::Accepted,
        ),
        (
            NEEDS_RETRY,
            Acceptor::with_ech_keys(Arc::clone(&keys)),
            CERTIFIED,
            EchStatus::Accepted,
        ),
        // control: without keys, only the outer hello is seen
        (
            BOTH_GROUPS,
            Acceptor::default(),
            OTHER,
            EchStatus::NotOffered,
        ),
    ] {
        let mut client = client(client_config(enable(&keys)), CERTIFIED);
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        let mut hello = hello.as_slice();
        let accepted = loop {
            acceptor.read_tls(&mut hello).unwrap();
            if let Some(accepted) = acceptor.accept().unwrap() {
                break accepted;
            }
        };
        assert_eq!(accepted.client_hello().server_name(), Some(name));
        assert_eq!(accepted.ech_status(), status);

        let mut server = accepted
            .into_connection(Arc::new(server_config(groups)))
            .unwrap();
        let result = handshake(&mut client, &mut server);
        assert_eq!(result.is_ok(), status == EchStatus::Accepted);
        assert_eq!(client.ech_status() == EchStatus::Accepted, result.is_ok());
    }
}

/// RFC 9849 section 7.1: the server goes on with the outer hello and sends its current keys.
#[test]
fn a_client_with_an_unknown_key_gets_the_current_ones() {
    let stale = keys(vec![key(7, CERTIFIED, DH_KEM_P256_HKDF_SHA256_AES_128)]);
    // one with the same identifier, and one with another
    for config_id in [7, 8] {
        for groups in [BOTH_GROUPS, NEEDS_RETRY] {
            let current = keys(vec![
                key(config_id, CERTIFIED, DH_KEM_P256_HKDF_SHA256_AES_256),
                key(9, CERTIFIED, DH_KEM_P256_HKDF_SHA256_AES_128),
            ]);
            let mut rejected = client(client_config(enable(&stale)), OTHER);
            let mut server = server_with(&current, groups);
            let error = handshake(&mut rejected, &mut server).unwrap_err();

            assert_eq!(server.ech_status(), EchStatus::Rejected);
            assert_eq!(server.server_name(), Some(CERTIFIED));
            assert_eq!(rejected.ech_status(), EchStatus::Rejected);
            let Error::PeerIncompatible(PeerIncompatible::ServerRejectedEncryptedClientHello(
                Some(retry_configs),
            )) = error
            else {
                panic!("{error:?}");
            };
            assert_eq!(
                retry_configs.get_encoding(),
                current.config_list().as_ref(),
                "all current keys, in order"
            );

            // the client can use them
            let config_list = EchConfigListBytes::from(retry_configs.get_encoding());
            let mode = EchConfig::new(config_list, ALL_SUPPORTED_SUITES).unwrap();
            let mut second = client(client_config(mode.into()), CERTIFIED);
            let mut server = server_with(&current, groups);
            handshake(&mut second, &mut server).unwrap();
            assert_eq!(second.ech_status(), EchStatus::Accepted);
        }
    }
}

#[test]
fn previous_keys_are_accepted_but_not_published() {
    let published = key(7, OTHER, DH_KEM_P256_HKDF_SHA256_AES_128);
    let config_list = published.config_list();
    let rotated = Arc::new(
        EchKeys::new(
            vec![key(8, OTHER, DH_KEM_P256_HKDF_SHA256_AES_128)],
            vec![published],
        )
        .unwrap(),
    );
    assert_eq!(rotated.retry_configs().len(), 1);

    let mode = EchConfig::new(config_list, ALL_SUPPORTED_SUITES).unwrap();
    let mut client = client(client_config(mode.into()), CERTIFIED);
    handshake(&mut client, &mut server_with(&rotated, BOTH_GROUPS)).unwrap();
    assert_eq!(client.ech_status(), EchStatus::Accepted);
}

/// RFC 9849 section 10.4: several keys can have the same identifier.
#[test]
fn keys_with_the_same_identifier_are_all_tried() {
    let second = key(7, OTHER, DH_KEM_P256_HKDF_SHA256_AES_128);
    let config_list = second.config_list();
    let both = keys(vec![key(7, OTHER, DH_KEM_P256_HKDF_SHA256_AES_128), second]);

    let mode = EchConfig::new(config_list, ALL_SUPPORTED_SUITES).unwrap();
    let mut client = client(client_config(mode.into()), CERTIFIED);
    handshake(&mut client, &mut server_with(&both, BOTH_GROUPS)).unwrap();
    assert_eq!(client.ech_status(), EchStatus::Accepted);
}

/// RFC 9849 section 6.2: GREASE looks like an offer, and the handshake goes on.
#[test]
fn grease_does_not_disturb_the_handshake() {
    let suite = DH_KEM_P256_HKDF_SHA256_AES_128;
    let (placeholder, _) = suite.generate_key_pair().unwrap();
    let grease = EchGreaseConfig::new(suite, placeholder).unwrap();
    let keys = keys(vec![key(7, OTHER, suite)]);
    for groups in [BOTH_GROUPS, NEEDS_RETRY] {
        let mut client = client(client_config(grease.clone().into()), CERTIFIED);
        let mut server = server_with(&keys, groups);
        handshake(&mut client, &mut server).unwrap();
        assert_eq!(client.ech_status(), EchStatus::Grease);
        assert_eq!(server.ech_status(), EchStatus::Rejected);
        assert_eq!(server.server_name(), Some(CERTIFIED));
    }
}

#[test]
fn sessions_are_resumed_with_early_data() {
    let keys = keys(vec![key(7, OTHER, DH_KEM_P256_HKDF_SHA256_AES_128)]);
    let mut client_config = client_config(enable(&keys));
    client_config.enable_early_data = true;
    let client_config = Arc::new(client_config);
    let mut server_config = server_config(BOTH_GROUPS);
    server_config.ech_keys = Some(Arc::new(Fixed(keys)));
    server_config.max_early_data_size = 100;
    let server_config = Arc::new(server_config);

    for (kind, early) in [(HandshakeKind::Full, false), (HandshakeKind::Resumed, true)] {
        let name = ServerName::try_from(CERTIFIED).unwrap();
        let mut client = ClientConnection::new(Arc::clone(&client_config), name).unwrap();
        let mut server = ServerConnection::new(Arc::clone(&server_config)).unwrap();
        assert_eq!(client.early_data().is_some(), early);
        if let Some(mut early_data) = client.early_data() {
            early_data.write_all(b"early").unwrap();
        }
        handshake(&mut client, &mut server).unwrap();

        assert_eq!(server.handshake_kind(), Some(kind));
        assert_eq!(server.ech_status(), EchStatus::Accepted);
        assert_eq!(client.is_early_data_accepted(), early);
        if let Some(mut early_data) = server.early_data() {
            let mut received = Vec::new();
            early_data.read_to_end(&mut received).unwrap();
            assert_eq!(received, b"early");
        }
    }
}

#[test]
fn quic_connections_accept_offers() {
    let keys = keys(vec![key(7, OTHER, DH_KEM_P256_HKDF_SHA256_AES_128)]);
    for groups in [BOTH_GROUPS, NEEDS_RETRY] {
        let mut server_config = server_config(groups);
        server_config.ech_keys = Some(Arc::new(Fixed(Arc::clone(&keys))));
        let mut client = quic::ClientConnection::new(
            Arc::new(client_config(enable(&keys))),
            quic::Version::V1,
            ServerName::try_from(CERTIFIED).unwrap(),
            b"client params".to_vec(),
        )
        .unwrap();
        let mut server = quic::ServerConnection::new(
            Arc::new(server_config),
            quic::Version::V1,
            b"server params".to_vec(),
        )
        .unwrap();

        let mut client_space = quic::Space::Initial;
        let mut server_space = quic::Space::Initial;
        while client.is_handshaking() || server.is_handshaking() {
            let mut data = Vec::new();
            let change = client.write_hs(&mut data);
            server.read_hs_in_space(&data, client_space).unwrap();
            client_space = after(change.as_ref(), client_space);

            let mut data = Vec::new();
            let change = server.write_hs(&mut data);
            client.read_hs_in_space(&data, server_space).unwrap();
            server_space = after(change.as_ref(), server_space);
        }
        assert_eq!(server.ech_status(), EchStatus::Accepted);
        assert_eq!(server.server_name(), Some(CERTIFIED));
        assert_eq!(
            server.quic_transport_parameters(),
            Some(&b"client params"[..])
        );
    }
}

const fn after(change: Option<&quic::KeyChange>, space: quic::Space) -> quic::Space {
    match change {
        Some(quic::KeyChange::Handshake { .. }) => quic::Space::Handshake,
        Some(quic::KeyChange::OneRtt { .. }) => quic::Space::ApplicationData,
        None => space,
    }
}

const ECH: u16 = 0xfe0d;
const OUTER_EXTENSIONS: u16 = 0xfd00;
const SUPPORTED_VERSIONS: u16 = 43;
const OUTER_SESSION_ID: [u8; 32] = [9; 32];

type Extension<'a> = (u16, &'a [u8]);

const INNER: Extension<'_> = (ECH, &[1]);
const TLS13: Extension<'_> = (SUPPORTED_VERSIONS, &[2, 3, 4]);
/// Extensions that this crate does not know, in the outer hello.
const UNKNOWN: [Extension<'_>; 3] = [(0x7001, b"one"), (0x7002, b"two"), (0x7003, b"")];

/// The body of a `ClientHello`.
fn hello_body(session_id: &[u8], extensions: &[Extension<'_>]) -> Vec<u8> {
    let mut encoded = Vec::new();
    for (extension_type, body) in extensions {
        extension_type.encode(&mut encoded);
        encode_u16_prefixed(body, &mut encoded).unwrap();
    }
    let mut hello = vec![3, 3];
    hello.extend([5; 32]);
    hello.push(u8::try_from(session_id.len()).unwrap());
    hello.extend(session_id);
    hello.extend([0, 2, 0x13, 0x01, 1, 0]);
    encode_u16_prefixed(&encoded, &mut hello).unwrap();
    hello
}

fn message(body: &[u8]) -> Message<'static> {
    let mut encoded = vec![1];
    u24(u32::try_from(body.len()).unwrap()).encode(&mut encoded);
    encoded.extend(body);
    let parsed = HandshakeMessagePayload::read_version(
        &mut Reader::init(&encoded),
        ProtocolVersion::TLSv1_3,
    )
    .unwrap()
    .into_owned();
    Message {
        version: ProtocolVersion::TLSv1_2,
        payload: MessagePayload::Handshake {
            parsed,
            encoded: Payload::Owned(encoded),
        },
    }
}

/// A client that sends what it is told to.
struct RawClient {
    sealer: Box<dyn crate::crypto::hpke::HpkeSealer>,
    enc: Vec<u8>,
    cipher_suite: HpkeSymmetricCipherSuite,
    config_id: u8,
}

impl RawClient {
    fn new(key: &EchKey) -> Self {
        let public_key = HpkePublicKey(key.contents.key_config.public_key.0.clone());
        let (enc, sealer) = key.suites[0]
            .setup_sealer(&key.info(), &public_key)
            .unwrap();
        Self {
            sealer,
            enc: enc.0,
            cipher_suite: key.suites[0].suite().sym,
            config_id: key.config_id(),
        }
    }

    /// An outer hello with the [`UNKNOWN`] extensions around the offer.
    fn outer(&mut self, encoded_inner: &[u8]) -> Message<'static> {
        let build = |payload: Vec<u8>| {
            let offer = EncryptedClientHello::Outer(EncryptedClientHelloOuter {
                cipher_suite: self.cipher_suite,
                config_id: self.config_id,
                enc: PayloadU16::new(self.enc.clone()),
                payload: PayloadU16::new(payload),
            })
            .get_encoding();
            let [one, two, three] = UNKNOWN;
            hello_body(&OUTER_SESSION_ID, &[one, two, (ECH, &offer), three, TLS13])
        };
        let aad = build(vec![0; encoded_inner.len() + 16]);
        let sealed = self.sealer.seal(&aad, encoded_inner).unwrap();
        message(&build(sealed))
    }
}

fn raw_pair() -> (RawClient, EchState) {
    let key = key(7, OTHER, DH_KEM_P256_HKDF_SHA256_AES_128);
    let client = RawClient::new(&key);
    (client, EchState::from(Some(keys(vec![key]))))
}

fn receive_inner(encoded_inner: &[u8]) -> Result<Option<Message<'static>>, Refusal> {
    let (mut client, mut state) = raw_pair();
    state.receive_client_hello(&client.outer(encoded_inner))
}

fn encoded(message: &Message<'_>) -> Vec<u8> {
    let MessagePayload::Handshake { encoded, .. } = &message.payload else {
        panic!("not a handshake message");
    };
    encoded.bytes().to_vec()
}

/// RFC 9849 section 5.1, with the example of its text: the outer hello has more extensions
/// than the ones that are referenced, and in between them.
#[test]
fn referenced_extensions_are_put_in_place() {
    let [one, _, three] = UNKNOWN;
    let mut inner = hello_body(
        &[],
        &[
            (0x7004, b"inner only"),
            (OUTER_EXTENSIONS, &[4, 0x70, 0x01, 0x70, 0x03]),
            INNER,
            TLS13,
        ],
    );
    inner.extend([0; 50]);

    let received = receive_inner(&inner).unwrap().unwrap();
    let expected = hello_body(
        &OUTER_SESSION_ID,
        &[(0x7004, b"inner only"), one, three, INNER, TLS13],
    );
    assert_eq!(encoded(&received), encoded(&message(&expected)));
}

#[test]
fn malformed_inner_hellos_are_illegal() {
    let with = |extensions: &[Extension<'_>]| hello_body(&[], extensions);
    let control = with(&[INNER, TLS13, (OUTER_EXTENSIONS, &[2, 0x70, 0x01])]);
    assert!(receive_inner(&control).unwrap().is_some());

    let mut padded = control.clone();
    padded.extend([0, 0, 1, 0]);
    let mut truncated = control;
    truncated.pop();

    for (what, inner) in [
        ("padding that is not zero", padded),
        ("truncated", truncated),
        ("a session ID", hello_body(&[1], &[INNER, TLS13])),
        ("no inner extension", with(&[TLS13])),
        ("no versions", with(&[INNER])),
        (
            "TLS 1.2 also",
            with(&[INNER, (SUPPORTED_VERSIONS, &[4, 3, 4, 3, 3])]),
        ),
        (
            "a missing extension",
            with(&[INNER, TLS13, (OUTER_EXTENSIONS, &[2, 0x70, 0x09])]),
        ),
        (
            "a repeated reference",
            with(&[
                INNER,
                TLS13,
                (OUTER_EXTENSIONS, &[4, 0x70, 0x01, 0x70, 0x01]),
            ]),
        ),
        (
            "the wrong order",
            with(&[
                INNER,
                TLS13,
                (OUTER_EXTENSIONS, &[4, 0x70, 0x02, 0x70, 0x01]),
            ]),
        ),
        (
            "a reference to the offer",
            with(&[INNER, TLS13, (OUTER_EXTENSIONS, &[2, 0xfe, 0x0d])]),
        ),
        (
            "two lists of references",
            with(&[
                INNER,
                TLS13,
                (OUTER_EXTENSIONS, &[2, 0x70, 0x01]),
                (OUTER_EXTENSIONS, &[2, 0x70, 0x02]),
            ]),
        ),
        (
            "no references",
            with(&[INNER, TLS13, (OUTER_EXTENSIONS, &[0])]),
        ),
        (
            "half a reference",
            with(&[INNER, TLS13, (OUTER_EXTENSIONS, &[3, 0x70, 0x01, 0x70])]),
        ),
        (
            "a wrong length of references",
            with(&[INNER, TLS13, (OUTER_EXTENSIONS, &[2, 0x70, 0x01, 0x70])]),
        ),
        ("empty", vec![]),
    ] {
        let (alert, error) = receive_inner(&inner).unwrap_err();
        assert_eq!(alert, ILLEGAL, "{what}");
        assert_eq!(error, PeerMisbehaved::InvalidEchInnerHello.into(), "{what}");
    }

    // RFC 9849 section 7.1: also if the extension is there, but not well-formed.
    for body in [&[][..], &[1, 0]] {
        let (alert, _) = receive_inner(&with(&[(ECH, body), TLS13])).unwrap_err();
        assert_eq!(alert, ILLEGAL, "{body:?}");
    }

    // GREASE values among the versions are ignored.
    let grease = with(&[INNER, (SUPPORTED_VERSIONS, &[4, 0x7a, 0x7a, 3, 4])]);
    assert!(receive_inner(&grease).unwrap().is_some());

    // An extension that is both inside and referenced is there twice in the result.
    let duplicate = with(&[
        INNER,
        TLS13,
        (0x7001, b"inside"),
        (OUTER_EXTENSIONS, &[2, 0x70, 0x01]),
    ]);
    let (alert, error) = receive_inner(&duplicate).unwrap_err();
    assert_eq!(alert, ILLEGAL);
    assert_eq!(error, InvalidMessage::DuplicateExtension(0x7001).into());
}

const ILLEGAL: AlertDescription = AlertDescription::IllegalParameter;

/// RFC 9849 section 7: "such a `ClientHello` should never be received directly from the
/// network". Section 5.1: `ech_outer_extensions` "MUST NOT appear in [...] `ClientHelloOuter`".
#[test]
fn inner_extensions_are_illegal_outside() {
    for extension in [INNER, (OUTER_EXTENSIONS, &[2, 0x70, 0x01])] {
        let hello = message(&hello_body(&[], &[extension, TLS13]));
        let (_, mut state) = raw_pair();
        let (alert, error) = state.receive_client_hello(&hello).unwrap_err();
        assert_eq!(alert, ILLEGAL);
        assert_eq!(error, PeerMisbehaved::UnexpectedInnerEchExtension.into());

        // A server without keys does not know these extensions.
        let mut state = EchState::NotConfigured;
        assert!(state.receive_client_hello(&hello).unwrap().is_none());
    }
}

#[test]
fn an_unknown_type_of_offer_is_illegal() {
    let mut encoded = vec![1];
    let body = hello_body(&[], &[(ECH, &[2]), TLS13]);
    u24(u32::try_from(body.len()).unwrap()).encode(&mut encoded);
    encoded.extend(body);
    let mut record = vec![22, 3, 1];
    encode_u16_prefixed(&encoded, &mut record).unwrap();

    let error = InvalidMessage::InvalidEchClientHelloType.into();
    let alert = [21, 3, 3, 0, 2, 2, u8::from(ILLEGAL)];

    let mut server = ServerConnection::new(Arc::new(server_config(BOTH_GROUPS))).unwrap();
    server.read_tls(&mut record.as_slice()).unwrap();
    assert_eq!(server.process_new_packets().unwrap_err(), error);
    let mut sent = Vec::new();
    server.write_tls(&mut sent).unwrap();
    assert_eq!(sent, alert);

    let mut acceptor = Acceptor::default();
    acceptor.read_tls(&mut record.as_slice()).unwrap();
    let (actual, mut accepted_alert) = acceptor.accept().unwrap_err();
    assert_eq!(actual, error);
    let mut sent = Vec::new();
    accepted_alert.write_all(&mut sent).unwrap();
    assert_eq!(sent, alert);
}

/// A changed byte outside the payload is noticed, because it is authenticated. RFC 9849
/// section 5.2.
#[test]
fn a_changed_outer_hello_is_rejected() {
    let inner = hello_body(&[], &[INNER, TLS13]);
    let (mut client, mut state) = raw_pair();
    let mut body = encoded(&client.outer(&inner)).split_off(4);
    body[10] ^= 1;
    assert!(
        state
            .receive_client_hello(&message(&body))
            .unwrap()
            .is_none()
    );
    assert_eq!(state.status(), EchStatus::Rejected);
}

/// RFC 9849 section 7.1.1.
#[test]
fn the_second_hello_has_to_go_on_with_the_offer() {
    let inner = hello_body(&[], &[INNER, TLS13]);
    let after_first = || {
        let (mut client, mut state) = raw_pair();
        assert!(
            state
                .receive_client_hello(&client.outer(&inner))
                .unwrap()
                .is_some()
        );
        client.enc.clear();
        (client, state)
    };

    let (mut client, mut state) = after_first();
    assert!(
        state
            .receive_client_hello(&client.outer(&inner))
            .unwrap()
            .is_some()
    );

    let (_, mut state) = after_first();
    let without_offer = message(&hello_body(&OUTER_SESSION_ID, &[TLS13]));
    assert_eq!(
        state.receive_client_hello(&without_offer).unwrap_err(),
        (
            AlertDescription::MissingExtension,
            PeerMisbehaved::MissingEchAfterRetry.into()
        )
    );

    let changes: [fn(&mut RawClient); 3] = [
        |client| client.config_id = 8,
        |client| client.enc.push(1),
        |client| {
            client.cipher_suite = DH_KEM_P256_HKDF_SHA256_AES_256.suite().sym;
        },
    ];
    for change in changes {
        let (mut client, mut state) = after_first();
        change(&mut client);
        assert_eq!(
            state
                .receive_client_hello(&client.outer(&inner))
                .unwrap_err(),
            illegal(PeerMisbehaved::EchOfferVariedAfterRetry)
        );
    }

    let (mut client, mut state) = after_first();
    // The messages of a context are numbered, so the third one is not the second.
    client.outer(&inner);
    assert_eq!(
        state
            .receive_client_hello(&client.outer(&inner))
            .unwrap_err(),
        (
            AlertDescription::DecryptError,
            PeerMisbehaved::UndecryptableEchAfterRetry.into()
        )
    );
}

/// RFC 9849 section 7.1.1: "The server does not decrypt the second `ClientHello`'s
/// `ECHClientHello.payload` value", but it sends its keys.
#[test]
fn an_offer_in_the_second_hello_only_is_not_accepted() {
    let (mut client, mut state) = raw_pair();
    let without_offer = message(&hello_body(&OUTER_SESSION_ID, &[TLS13]));
    assert!(
        state
            .receive_client_hello(&without_offer)
            .unwrap()
            .is_none()
    );
    let offer = client.outer(&hello_body(&[], &[INNER, TLS13]));
    assert!(state.receive_client_hello(&offer).unwrap().is_none());
    assert_eq!(state.status(), EchStatus::NotOffered);

    for (message, sends_keys) in [(&without_offer, false), (&offer, true)] {
        let MessagePayload::Handshake {
            parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(hello)),
            ..
        } = &message.payload
        else {
            panic!("not a hello");
        };
        assert_eq!(state.encrypted_extension(hello).is_some(), sends_keys);
    }
}

#[test]
fn a_key_is_found_in_its_config_list() {
    let suites: &[&'static dyn Hpke] = &[DH_KEM_P256_HKDF_SHA256_AES_128];
    let other = key(1, OTHER, DH_KEM_P256_HKDF_SHA256_AES_128);
    let first = key(2, OTHER, DH_KEM_P256_HKDF_SHA256_AES_128);
    let mut second = first.contents.clone();
    second.key_config.config_id = 3;
    let config_list = |contents: &[&EchConfigContents]| {
        let configs: Vec<_> = contents
            .iter()
            .map(|&contents| EchConfigPayload::V18(contents.clone()))
            .collect();
        EchConfigListBytes::from(configs.get_encoding())
    };
    let private_key = || HpkePrivateKey::from(first.private_key().secret_bytes().to_vec());

    let list = config_list(&[&other.contents, &first.contents, &second]);
    let found = EchKey::from_config_list(&list, private_key(), suites).unwrap();
    assert_eq!(
        found.iter().map(EchKey::config_id).collect::<Vec<_>>(),
        [2, 3]
    );
    assert_eq!(found[0].contents, first.contents);
    assert_eq!(found[0].public_name(), &name(OTHER));

    let error = |list: &EchConfigListBytes<'_>| {
        EchKey::from_config_list(list, private_key(), suites).unwrap_err()
    };
    assert_eq!(
        error(&config_list(&[&other.contents])),
        EncryptedClientHelloError::NoConfigForKey.into()
    );

    let mut unsupported = first.contents.clone();
    let sym = DH_KEM_P256_HKDF_SHA256_AES_256.suite().sym;
    unsupported.key_config.symmetric_cipher_suites.push(sym);
    assert_eq!(
        error(&config_list(&[&unsupported])),
        EncryptedClientHelloError::NoCompatibleConfig.into()
    );

    let mut trailing = config_list(&[&first.contents]).to_vec();
    trailing.push(0);
    assert_eq!(
        error(&EchConfigListBytes::from(trailing)),
        EncryptedClientHelloError::InvalidConfigList.into()
    );
}

#[test]
fn a_config_with_unread_bytes_is_refused() {
    let suite = DH_KEM_P256_HKDF_SHA256_AES_128;
    let key = key(1, OTHER, suite);
    let mut contents = key.contents.get_encoding();
    let read = |contents: &[u8]| {
        let mut config = vec![0xfe, 0x0d];
        encode_u16_prefixed(contents, &mut config).unwrap();
        let mut list = Vec::new();
        encode_u16_prefixed(&config, &mut list).unwrap();
        let private_key = HpkePrivateKey::from(key.private_key().secret_bytes().to_vec());
        EchKey::from_config_list(&EchConfigListBytes::from(list), private_key, &[suite])
    };
    assert_eq!(read(&contents).unwrap().len(), 1);
    contents.push(0);
    assert_eq!(
        read(&contents).unwrap_err(),
        EncryptedClientHelloError::InvalidConfigList.into()
    );
}

#[test]
fn keys_that_no_client_could_use_are_refused() {
    let refused = Error::from(EncryptedClientHelloError::NoCompatibleConfig);
    assert_eq!(EchKeys::new(vec![], vec![]).unwrap_err(), refused);
    assert_eq!(
        EchKey::generate(1, name(OTHER), 0, &[]).unwrap_err(),
        refused
    );
    #[cfg(not(feature = "fips"))]
    assert_eq!(
        EchKey::generate(
            1,
            name(OTHER),
            0,
            &[
                X_WING_HKDF_SHA256_AES_128,
                DH_KEM_X25519_HKDF_SHA256_AES_128
            ]
        )
        .unwrap_err(),
        refused
    );
}

/// A client that knows X-Wing takes the first key, and one that does not takes the second.
#[cfg(not(feature = "fips"))]
#[test]
fn clients_take_the_first_key_they_support() {
    let keys = keys(vec![
        key(1, OTHER, X_WING_HKDF_SHA256_AES_128),
        key(2, OTHER, DH_KEM_X25519_HKDF_SHA256_AES_128),
    ]);
    let only_x25519: &[&'static dyn Hpke] = &[DH_KEM_X25519_HKDF_SHA256_AES_128];
    for (suites, config_id) in [(ALL_SUPPORTED_SUITES, 1), (only_x25519, 2)] {
        let mode = EchConfig::new(keys.config_list(), suites).unwrap();
        let mut client = client(client_config(mode.into()), CERTIFIED);
        let mut server = server_with(&keys, BOTH_GROUPS);
        handshake(&mut client, &mut server).unwrap();
        assert_eq!(server.ech_status(), EchStatus::Accepted);

        // The first hello again, to see which key opens it.
        let mode = EchConfig::new(keys.config_list(), suites).unwrap();
        let mut client = self::client(client_config(mode.into()), CERTIFIED);
        let mut record = Vec::new();
        client.write_tls(&mut record).unwrap();
        // without the header of the record, and of the message
        let hello = message(record.get(5 + 4..).unwrap());
        let mut state = EchState::from(Some(Arc::clone(&keys)));
        state.receive_client_hello(&hello).unwrap();
        let EchState::Accepted(acceptance) = &state else {
            panic!("not accepted");
        };
        assert_eq!(acceptance.config_id, config_id);
    }
}
