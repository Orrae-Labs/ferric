use std::sync::Arc;

use pki_types::{CertificateDer, ServerName};

use crate::client::{ClientConfig, ClientConnection, KeyShareSelection, hs, tls13};
use crate::crypto::CryptoProvider;
use crate::enums::{AlertDescription, CipherSuite, ContentType, ProtocolVersion, SignatureScheme};
use crate::msgs::base::PayloadU16;
use crate::msgs::codec::Reader;
use crate::msgs::enums::{AlertLevel, Compression, NamedGroup};
use crate::msgs::handshake::{
    ClientHelloPayload, HandshakeMessagePayload, HandshakePayload, HelloRetryRequest, Random,
    ServerHelloPayload, SessionId,
};
use crate::msgs::message::{Message, MessagePayload, OutboundOpaqueMessage};
use crate::{Error, PeerIncompatible, PeerMisbehaved, RootCertStore};

mod tests {
    use std::sync::OnceLock;

    use crate::crypto::aws_lc_rs as provider;

    #[cfg(not(feature = "fips"))]
    use super::key_shares::fixed;
    use super::*;
    #[cfg(not(feature = "fips"))]
    use crate::HandshakeKind;
    use crate::client::AlwaysResolvesClientRawPublicKeys;
    use crate::crypto::cipher::MessageEncrypter;
    use crate::crypto::tls13::OkmBlock;
    use crate::enums::CertificateType;
    use crate::msgs::ccs::ChangeCipherSpecPayload;
    use crate::msgs::codec::Codec;
    use crate::msgs::handshake::{HelloRetryRequestExtensions, KeyShareEntry, ServerExtensions};
    use crate::msgs::message::PlainMessage;
    use crate::pki_types::pem::PemObject;
    use crate::pki_types::{PrivateKeyDer, UnixTime};
    use crate::server::ProducesTickets;
    use crate::sign::CertifiedKey;
    use crate::tls13::key_schedule::{derive_traffic_iv, derive_traffic_key};
    use crate::verify::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use crate::{
        CommonState, ConnectionCommon, DigitallySignedStruct, DistinguishedName, KeyLog,
        ServerConfig, ServerConnection, Side, SideData, version,
    };

    /// The answer of a TLS 1.3 server to the record `client_hello`.
    fn server_hello(client_hello: &[u8]) -> ServerHelloPayload {
        // after the headers of the record and the message, the version and the random
        let session_id = SessionId::read(&mut Reader::init(&client_hello[43..])).unwrap();
        ServerHelloPayload {
            random: Random([0; 32]),
            compression_method: Compression::Null,
            cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
            legacy_version: ProtocolVersion::TLSv1_2,
            session_id,
            extensions: Box::new(ServerExtensions {
                key_share: Some(KeyShareEntry {
                    group: NamedGroup::X25519,
                    payload: PayloadU16::new(vec![0xaa; 32]),
                }),
                selected_version: Some(ProtocolVersion::TLSv1_3),
                ..ServerExtensions::default()
            }),
        }
    }

    /// RFC 8446 section 4.2.1: the version of the "`supported_versions`" extension counts, and
    /// `legacy_version` is ignored then.
    #[test]
    fn client_accepts_a_server_that_selects_tls13() {
        for legacy_version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_1] {
            let (result, sent) =
                answer_to_server_hello(|hello| hello.legacy_version = legacy_version);
            assert_eq!(result, Ok(()));
            assert_ne!(sent.first(), Some(&u8::from(ContentType::Alert)));
        }
    }

    /// RFC 8446 section 4.1.2 and 4.2.1: the client sends a "`protocol_version`" alert if the
    /// server negotiates an older version, and an "`illegal_parameter`" alert if it does so in
    /// the "`supported_versions`" extension.  The random does not matter, so a server that
    /// asserts a downgrade (section 4.1.3) is refused alike.
    #[test]
    fn client_refuses_servers_that_do_not_select_tls13() {
        use AlertDescription::{IllegalParameter, ProtocolVersion as VersionAlert};
        use PeerIncompatible::{
            ServerDoesNotSupportTls12Or13, ServerTlsVersionIsDisabledByOurConfig,
        };
        use ProtocolVersion::{TLSv1_1, TLSv1_2, TLSv1_3};

        let mut tls12_sentinel = [0; 32];
        tls12_sentinel[24..].copy_from_slice(b"DOWNGRD\x01");

        for (legacy_version, selected_version, random, reason, alert) in [
            (
                TLSv1_2,
                None,
                [0; 32],
                ServerTlsVersionIsDisabledByOurConfig,
                VersionAlert,
            ),
            (
                TLSv1_2,
                None,
                tls12_sentinel,
                ServerTlsVersionIsDisabledByOurConfig,
                VersionAlert,
            ),
            (
                TLSv1_1,
                None,
                [0; 32],
                ServerDoesNotSupportTls12Or13,
                VersionAlert,
            ),
            (
                TLSv1_3,
                None,
                [0; 32],
                ServerDoesNotSupportTls12Or13,
                VersionAlert,
            ),
            (
                TLSv1_2,
                Some(TLSv1_2),
                [0; 32],
                ServerTlsVersionIsDisabledByOurConfig,
                IllegalParameter,
            ),
        ] {
            let (result, sent) = answer_to_server_hello(|hello| {
                hello.legacy_version = legacy_version;
                hello.extensions.selected_version = selected_version;
                hello.random = Random(random);
            });
            assert_eq!(result, Err(reason.into()));
            assert_eq!(sent, fatal_alert(alert));
        }
    }

    /// RFC 8446 section 4.1.3: a session ID that is not that of the `ClientHello`, and a cipher
    /// suite that was not offered, end the handshake with "`illegal_parameter`".
    #[test]
    fn client_refuses_a_server_hello_that_does_not_fit_its_hello() {
        let other_session_id = SessionId::read(&mut Reader::init(
            &[[32; 1].as_slice(), &[0x55; 32]].concat(),
        ))
        .unwrap();
        for session_id in [SessionId::empty(), other_session_id] {
            let (result, sent) = answer_to_server_hello(|hello| hello.session_id = session_id);
            assert_eq!(
                result,
                Err(PeerMisbehaved::ServerHelloWithWrongSessionId.into())
            );
            assert_eq!(sent, fatal_alert(AlertDescription::IllegalParameter));
        }

        let (result, sent) = answer_to_server_hello(|hello| {
            hello.cipher_suite = CipherSuite::TLS13_AES_128_CCM_SHA256;
        });
        assert_eq!(
            result,
            Err(PeerMisbehaved::SelectedUnofferedCipherSuite.into())
        );
        assert_eq!(sent, fatal_alert(AlertDescription::IllegalParameter));
    }

    /// RFC 8446 section 4.2: an extension of the `ClientHello` that has no place in a `ServerHello`
    /// ends the handshake, also one that no message of a server has.
    #[test]
    fn client_refuses_an_extension_that_is_not_for_a_server_hello() {
        let mut conn = connection();
        let mut client_hello = Vec::new();
        conn.write_tls(&mut client_hello).unwrap();
        let mut answer = server_hello_record(server_hello(&client_hello));
        // an empty "signature_algorithms", in the lengths of the record, message and extensions
        answer.extend([0x00, 0x0d, 0x00, 0x00]);
        let session_id_len = usize::from(answer[43]);
        for length_at in [3, 7, 44 + session_id_len + 3] {
            let length = u16::from_be_bytes([answer[length_at], answer[length_at + 1]]) + 4;
            answer[length_at..length_at + 2].copy_from_slice(&length.to_be_bytes());
        }

        let (result, sent) = receive(&mut conn, &answer);
        assert_eq!(
            result,
            Err(PeerMisbehaved::UnexpectedCleartextExtension.into())
        );
        assert_eq!(sent, fatal_alert(AlertDescription::UnsupportedExtension));
    }

    fn fatal_alert(alert: AlertDescription) -> [u8; 7] {
        [
            u8::from(ContentType::Alert),
            0x03,
            0x03,
            0x00,
            0x02,
            u8::from(AlertLevel::Fatal),
            u8::from(alert),
        ]
    }

    /// The outcome of a `ServerHello` that `change` changed, and the bytes the client sends in
    /// reply.
    fn answer_to_server_hello(
        change: impl FnOnce(&mut ServerHelloPayload),
    ) -> (Result<(), Error>, Vec<u8>) {
        let mut conn = connection();
        let mut client_hello = Vec::new();
        conn.write_tls(&mut client_hello).unwrap();
        let mut hello = server_hello(&client_hello);
        change(&mut hello);
        receive(&mut conn, &server_hello_record(hello))
    }

    fn connection() -> ClientConnection {
        let config = ClientConfig::builder_with_provider(x25519_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots())
            .with_no_client_auth();
        ClientConnection::new(config.into(), ServerName::try_from("localhost").unwrap()).unwrap()
    }

    fn server_hello_record(hello: ServerHelloPayload) -> Vec<u8> {
        Message {
            version: ProtocolVersion::TLSv1_2,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(hello),
            )),
        }
        .into_wire_bytes()
    }

    fn receive<D: SideData>(
        conn: &mut ConnectionCommon<D>,
        mut records: &[u8],
    ) -> (Result<(), Error>, Vec<u8>) {
        let mut result = Ok(());
        while !records.is_empty() && result.is_ok() {
            conn.read_tls(&mut records).unwrap();
            result = conn.process_new_packets().map(|_| ());
        }
        (result, sent_by(conn))
    }

    /// Two records under the same key never have the same nonce, also when the server asks
    /// for a retry, resumes the session, and the client closes before the next message.
    #[cfg(not(feature = "fips"))] // `fixed` is not there otherwise
    #[test]
    fn client_does_not_use_a_nonce_again_after_a_retry() {
        let mut server_config = x25519_server_config();
        server_config.max_early_data_size = 1024;
        let server_config = Arc::new(server_config);

        let provider = CryptoProvider {
            cipher_suites: vec![provider::cipher_suite::TLS13_AES_128_GCM_SHA256],
            kx_groups: vec![provider::kx_group::SECP256R1, provider::kx_group::X25519],
            ..provider::default_provider()
        };
        let mut client_config = ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots())
            .with_no_client_auth();
        client_config.enable_early_data = true;
        client_config.kx_selector = &const { fixed(&[0]) };
        let client_config = Arc::new(client_config);
        let name = ServerName::try_from("localhost").unwrap();

        // the first connection gets a ticket
        let mut client = ClientConnection::new(client_config.clone(), name.clone()).unwrap();
        let mut server = ServerConnection::new(server_config.clone()).unwrap();
        finish_handshake(&mut client, &mut server);

        let mut client = ClientConnection::new(client_config, name).unwrap();
        assert!(client.early_data().is_some());
        let mut server = ServerConnection::new(server_config).unwrap();
        let (result, retry) = receive(&mut server, &sent_by(&mut client));
        result.unwrap();
        let (result, second_hello) = receive(&mut client, &retry);
        result.unwrap();

        // the ServerHello alone, then the other messages
        let (result, flight) = receive(&mut server, &second_hello);
        result.unwrap();
        let server_hello_len = 5 + usize::from(u16::from_be_bytes([flight[3], flight[4]]));
        let (server_hello, rest) = flight.split_at(server_hello_len);
        receive(&mut client, server_hello).0.unwrap();
        client.send_close_notify();
        let close_notify = sent_by(&mut client);
        let (result, finished) = receive(&mut client, rest);
        result.unwrap();
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));

        // With the same key and nonce, the ciphertexts differ by just what the plaintexts do:
        // 01 00 15 for the alert, and 14 00 00 for the Finished message.
        let difference: Vec<u8> = close_notify[5..8]
            .iter()
            .zip(&finished[5..8])
            .map(|(a, b)| a ^ b)
            .collect();
        assert_ne!(difference, [0x15, 0x00, 0x15]);
    }

    #[test]
    fn no_fatal_alert_follows_a_close_notify() {
        let mut common = CommonState::new(Side::Client);
        common.send_close_notify();
        let error = common.send_fatal_alert(AlertDescription::DecodeError, Error::DecryptError);
        assert_eq!(error, Error::DecryptError);

        let mut sent = Vec::new();
        while common.wants_write() {
            common.sendable_tls.write_to(&mut sent).unwrap();
        }
        assert_eq!(
            sent,
            [21, 3, 3, 0, 2, 1, 0],
            "a close_notify and nothing else"
        );
    }

    #[test]
    fn client_refuses_alpn_names_that_do_not_fit() {
        let config: Arc<ClientConfig> =
            ClientConfig::builder_with_provider(x25519_provider().into())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots())
                .with_no_client_auth()
                .into();
        let name = ServerName::try_from("localhost").unwrap();
        for (len, accepted) in [(0, false), (1, true), (255, true), (256, false)] {
            let result = ClientConnection::new_with_alpn(
                config.clone(),
                name.clone(),
                vec![b"h2".to_vec(), vec![b'a'; len]],
            );
            assert_eq!(result.is_ok(), accepted, "{len} bytes");
        }
    }

    #[test]
    fn client_refuses_a_cookie_that_is_too_long() {
        for (len, accepted) in [(hs::MAX_COOKIE_LEN, true), (hs::MAX_COOKIE_LEN + 1, false)] {
            let config = ClientConfig::builder_with_provider(x25519_provider().into())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots())
                .with_no_client_auth();
            let mut client =
                ClientConnection::new(config.into(), ServerName::try_from("localhost").unwrap())
                    .unwrap();
            let hello = sent_by(&mut client);
            let retry = Message {
                version: ProtocolVersion::TLSv1_3,
                payload: MessagePayload::handshake(HandshakeMessagePayload(
                    HandshakePayload::HelloRetryRequest(HelloRetryRequest {
                        cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                        legacy_version: ProtocolVersion::TLSv1_2,
                        session_id: server_hello(&hello).session_id,
                        extensions: HelloRetryRequestExtensions {
                            cookie: Some(PayloadU16::new(vec![1; len])),
                            supported_versions: Some(ProtocolVersion::TLSv1_3),
                            ..HelloRetryRequestExtensions::default()
                        },
                    }),
                )),
            };
            let (result, answer) = receive(&mut client, &retry.into_wire_bytes());
            assert_eq!(result.is_ok(), accepted, "{result:?}");
            assert_eq!(answer.len() > len, accepted);
        }
    }

    /// Makes tickets of this many bytes, which it cannot decrypt.
    #[derive(Debug)]
    struct TicketsOfLength(usize);

    impl ProducesTickets for TicketsOfLength {
        fn enabled(&self) -> bool {
            true
        }

        fn lifetime(&self) -> u32 {
            60
        }

        fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
            Some(vec![0; self.0])
        }

        fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
            None
        }
    }

    #[test]
    fn long_session_tickets_are_not_sent_or_kept() {
        for (len, is_sent, is_kept) in [
            (tls13::MAX_TICKET_LEN, true, true),
            (tls13::MAX_TICKET_LEN + 1, true, false),
            (usize::from(u16::MAX) + 1, false, false),
        ] {
            let mut server_config = x25519_server_config();
            server_config.ticketer = Arc::new(TicketsOfLength(len));
            let mut server = ServerConnection::new(server_config.into()).unwrap();
            let client_config: Arc<ClientConfig> =
                ClientConfig::builder_with_provider(x25519_provider().into())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots())
                    .with_no_client_auth()
                    .into();
            let name = ServerName::try_from("localhost").unwrap();
            let mut client = ClientConnection::new(client_config.clone(), name.clone()).unwrap();
            finish_handshake(&mut client, &mut server);
            assert_eq!(client.tls13_tickets_received() > 0, is_sent, "{len} bytes");

            let mut next = ClientConnection::new(client_config, name).unwrap();
            assert_eq!(sent_by(&mut next).len() > len, is_kept, "{len} bytes");
        }
    }

    fn finish_handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
        let mut to_server = sent_by(client);
        while !to_server.is_empty() {
            let (result, to_client) = receive(server, &to_server);
            result.unwrap();
            let (result, answer) = receive(client, &to_client);
            result.unwrap();
            to_server = answer;
        }
        assert!(!client.is_handshaking());
    }

    fn x25519_server_config() -> ServerConfig {
        let key =
            PrivateKeyDer::from_pem_slice(include_bytes!("../testdata/test-ca/rsa-2048/end.key"))
                .unwrap();
        let cert = vec![
            CertificateDer::from(&include_bytes!("../testdata/test-ca/rsa-2048/end.der")[..]),
            CertificateDer::from(&include_bytes!("../testdata/test-ca/rsa-2048/inter.der")[..]),
        ];
        ServerConfig::builder_with_provider(x25519_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(cert, key)
            .unwrap()
    }

    fn sent_by<D: SideData>(conn: &mut ConnectionCommon<D>) -> Vec<u8> {
        let mut sent = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut sent).unwrap();
        }
        sent
    }

    #[test]
    fn test_no_renegotiation_scsv_on_tls_1_3() {
        let ch = client_hello_sent_for_config(
            ClientConfig::builder_with_provider(provider::default_provider().into())
                .with_protocol_versions(&[&version::TLS13])
                .unwrap()
                .with_root_certificates(roots())
                .with_no_client_auth(),
        )
        .unwrap();
        assert!(
            !ch.cipher_suites
                .contains(&CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV)
        );
    }

    #[test]
    fn test_client_does_not_offer_sha1() {
        for version in crate::ALL_VERSIONS {
            let config = ClientConfig::builder_with_provider(provider::default_provider().into())
                .with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(roots())
                .with_no_client_auth();
            let ch = client_hello_sent_for_config(config).unwrap();
            assert!(
                !ch.extensions
                    .signature_schemes
                    .as_ref()
                    .unwrap()
                    .contains(&SignatureScheme::RSA_PKCS1_SHA1),
                "sha1 unexpectedly offered"
            );
        }
    }

    #[test]
    fn test_client_rejects_hrr_with_varied_session_id() {
        let config = ClientConfig::builder_with_provider(provider::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots())
            .with_no_client_auth();
        let mut conn =
            ClientConnection::new(config.into(), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut sent = Vec::new();
        conn.write_tls(&mut sent).unwrap();

        // server replies with HRR, but does not echo `session_id` as required.
        let hrr = Message {
            version: ProtocolVersion::TLSv1_3,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::HelloRetryRequest(HelloRetryRequest {
                    cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                    legacy_version: ProtocolVersion::TLSv1_2,
                    session_id: SessionId::empty(),
                    extensions: HelloRetryRequestExtensions {
                        cookie: Some(PayloadU16::new(vec![1, 2, 3, 4])),
                        ..HelloRetryRequestExtensions::default()
                    },
                }),
            )),
        };

        conn.read_tls(&mut hrr.into_wire_bytes().as_slice())
            .unwrap();
        assert_eq!(
            conn.process_new_packets().unwrap_err(),
            PeerMisbehaved::IllegalHelloRetryRequestWithWrongSessionId.into()
        );
    }

    #[test]
    fn cas_extension_in_client_hello_if_server_verifier_requests_it() {
        let cas_sending_server_verifier =
            ServerVerifierWithAuthorityNames(vec![DistinguishedName::from(b"hello".to_vec())]);

        let client_hello = client_hello_sent_for_config(
            ClientConfig::builder_with_provider(provider::default_provider().into())
                .with_safe_default_protocol_versions()
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(cas_sending_server_verifier))
                .with_no_client_auth(),
        )
        .unwrap();
        assert!(
            client_hello
                .extensions
                .certificate_authority_names
                .is_some()
        );
    }

    #[test]
    fn test_client_requiring_rpk_rejects_server_that_only_offers_x509_id_by_omission() {
        assert_eq!(
            client_requiring_rpk_receives_server_ee(ServerExtensions::default()),
            Err(PeerIncompatible::IncorrectCertificateTypeExtension.into())
        );
    }

    #[test]
    fn test_client_requiring_rpk_rejects_server_that_only_offers_x509_id() {
        assert_eq!(
            client_requiring_rpk_receives_server_ee(ServerExtensions {
                server_certificate_type: Some(CertificateType::X509),
                ..ServerExtensions::default()
            }),
            Err(PeerIncompatible::IncorrectCertificateTypeExtension.into())
        );
    }

    #[test]
    fn test_client_requiring_rpk_rejects_server_that_only_demands_x509_by_omission() {
        assert_eq!(
            client_requiring_rpk_receives_server_ee(ServerExtensions {
                server_certificate_type: Some(CertificateType::RawPublicKey),
                ..ServerExtensions::default()
            }),
            Err(PeerIncompatible::IncorrectCertificateTypeExtension.into())
        );
    }

    #[test]
    fn test_client_requiring_rpk_rejects_server_that_only_demands_x509() {
        assert_eq!(
            client_requiring_rpk_receives_server_ee(ServerExtensions {
                client_certificate_type: Some(CertificateType::X509),
                server_certificate_type: Some(CertificateType::RawPublicKey),
                ..ServerExtensions::default()
            }),
            Err(PeerIncompatible::IncorrectCertificateTypeExtension.into())
        );
    }

    #[test]
    fn test_client_requiring_rpk_accepts_rpk_server() {
        assert_eq!(
            client_requiring_rpk_receives_server_ee(ServerExtensions {
                client_certificate_type: Some(CertificateType::RawPublicKey),
                server_certificate_type: Some(CertificateType::RawPublicKey),
                ..ServerExtensions::default()
            }),
            Ok(())
        );
    }

    fn client_requiring_rpk_receives_server_ee(
        encrypted_extensions: ServerExtensions<'_>,
    ) -> Result<(), Error> {
        let fake_server_crypto = Arc::new(FakeServerCrypto::new());
        let mut conn = ClientConnection::new(
            client_config_for_rpk(fake_server_crypto.clone()).into(),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut sent = Vec::new();
        conn.write_tls(&mut sent).unwrap();

        let sh = Message {
            version: ProtocolVersion::TLSv1_3,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(server_hello(&sent)),
            )),
        };
        conn.read_tls(&mut sh.into_wire_bytes().as_slice()).unwrap();
        conn.process_new_packets().unwrap();

        let ee = Message {
            version: ProtocolVersion::TLSv1_3,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::EncryptedExtensions(Box::new(encrypted_extensions)),
            )),
        };

        let mut encrypter = fake_server_crypto.server_handshake_encrypter();
        let enc_ee = encrypter
            .encrypt(PlainMessage::from(ee).borrow_outbound(), 0)
            .unwrap();
        conn.read_tls(&mut enc_ee.encode().as_slice()).unwrap();
        conn.process_new_packets().map(|_| ())
    }

    #[test]
    fn test_client_rejects_protected_change_cipher_spec() {
        let fake_server_crypto = Arc::new(FakeServerCrypto::new());
        let mut config = ClientConfig::builder_with_provider(x25519_provider().into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_root_certificates(roots())
            .with_no_client_auth();
        config.key_log = fake_server_crypto.clone();
        let mut conn =
            ClientConnection::new(config.into(), ServerName::try_from("localhost").unwrap())
                .unwrap();
        let mut sent = Vec::new();
        conn.write_tls(&mut sent).unwrap();

        let sh = Message {
            version: ProtocolVersion::TLSv1_3,
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(server_hello(&sent)),
            )),
        };
        conn.read_tls(&mut sh.into_wire_bytes().as_slice()).unwrap();
        conn.process_new_packets().unwrap();

        // A change_cipher_spec protected under the handshake keys is not a
        // compatibility-mode CCS, and must not be dropped like one.
        let ccs = Message {
            version: ProtocolVersion::TLSv1_3,
            payload: MessagePayload::ChangeCipherSpec(ChangeCipherSpecPayload),
        };

        let mut encrypter = fake_server_crypto.server_handshake_encrypter();
        let enc_ccs = encrypter
            .encrypt(PlainMessage::from(ccs).borrow_outbound(), 0)
            .unwrap();
        conn.read_tls(&mut enc_ccs.encode().as_slice()).unwrap();
        assert_eq!(
            conn.process_new_packets().unwrap_err(),
            PeerMisbehaved::IllegalMiddleboxChangeCipherSpec.into()
        );
    }

    fn client_config_for_rpk(key_log: Arc<dyn KeyLog>) -> ClientConfig {
        let mut config = ClientConfig::builder_with_provider(x25519_provider().into())
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ServerVerifierRequiringRpk))
            .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(Arc::new(
                client_certified_key(),
            ))));
        config.key_log = key_log;
        config
    }

    fn client_certified_key() -> CertifiedKey {
        let key = provider::default_provider()
            .key_provider
            .load_private_key(client_key())
            .unwrap();
        let public_key_as_cert = vec![CertificateDer::from(
            key.public_key().unwrap().as_ref().to_vec(),
        )];
        CertifiedKey::new(public_key_as_cert, key)
    }

    fn client_key() -> PrivateKeyDer<'static> {
        PrivateKeyDer::from_pem_reader(
            &mut include_bytes!("../testdata/test-ca/rsa-2048/client.key").as_slice(),
        )
        .unwrap()
    }

    fn x25519_provider() -> CryptoProvider {
        // ensures X25519 is offered irrespective of cfg(feature = "fips"), which eases
        // creation of fake server messages.
        CryptoProvider {
            kx_groups: vec![provider::kx_group::X25519],
            ..provider::default_provider()
        }
    }

    #[derive(Clone, Debug)]
    struct ServerVerifierWithAuthorityNames(Vec<DistinguishedName>);

    impl ServerCertVerifier for ServerVerifierWithAuthorityNames {
        fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
            Some(self.0.as_slice())
        }

        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            panic!("not used by this test")
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            panic!("not used by this test")
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::RSA_PKCS1_SHA1]
        }
    }

    #[derive(Debug)]
    struct ServerVerifierRequiringRpk;

    impl ServerCertVerifier for ServerVerifierRequiringRpk {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            panic!("not used by this test")
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            panic!("not used by this test")
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::RSA_PKCS1_SHA1]
        }

        fn requires_raw_public_keys(&self) -> bool {
            true
        }
    }

    #[derive(Debug)]
    struct FakeServerCrypto {
        server_handshake_secret: OnceLock<Vec<u8>>,
    }

    impl FakeServerCrypto {
        fn new() -> Self {
            Self {
                server_handshake_secret: OnceLock::new(),
            }
        }

        fn server_handshake_encrypter(&self) -> Box<dyn MessageEncrypter> {
            let cipher_suite = provider::cipher_suite::TLS13_AES_128_GCM_SHA256
                .tls13()
                .unwrap();

            let secret = self.server_handshake_secret.get().unwrap();

            let expander = cipher_suite
                .hkdf_provider
                .expander_for_okm(&OkmBlock::new(secret));

            // Derive Encrypter
            let key = derive_traffic_key(expander.as_ref(), cipher_suite.aead_alg);
            let iv = derive_traffic_iv(expander.as_ref());
            cipher_suite.aead_alg.encrypter(key, iv)
        }
    }

    impl KeyLog for FakeServerCrypto {
        fn will_log(&self, _label: &str) -> bool {
            true
        }

        fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
            if label == "SERVER_HANDSHAKE_TRAFFIC_SECRET" {
                self.server_handshake_secret.set(secret.to_vec()).unwrap();
            }
        }
    }
}

#[test]
fn only_an_ml_kem_share_is_offered_by_default() {
    let ch = client_hello_sent_for_config(
        ClientConfig::builder_with_provider(crate::crypto::aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots())
            .with_no_client_auth(),
    )
    .unwrap();

    let key_shares = ch.extensions.key_shares.as_ref().unwrap();
    assert_eq!(key_shares.len(), 1);
    assert_eq!(key_shares[0].group, NamedGroup::X25519MLKEM768);
}

#[test]
fn hybrid_kx_component_share_not_offered_unless_supported_separately() {
    use crate::crypto::aws_lc_rs;
    let provider = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    };
    let ch = client_hello_sent_for_config(
        ClientConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots())
            .with_no_client_auth(),
    )
    .unwrap();

    let key_shares = ch.extensions.key_shares.as_ref().unwrap();
    assert_eq!(key_shares.len(), 1);
    assert_eq!(key_shares[0].group, NamedGroup::X25519MLKEM768);
}

#[test]
fn test_key_share_selection() {
    let last = KeyShareSelection::CAPACITY - 1;
    let mut selection = KeyShareSelection::new()
        .with(0)
        .with(last)
        .with(KeyShareSelection::CAPACITY);
    selection.insert(usize::MAX);
    assert_eq!(selection.len(), 2);
    assert!(selection.contains(0));
    assert!(selection.contains(last));
    assert!(!selection.contains(1));
    assert!(!selection.contains(KeyShareSelection::CAPACITY));
    assert!(KeyShareSelection::default().iter().next().is_none());
}

#[cfg(not(feature = "fips"))]
mod key_shares {
    use super::*;
    use crate::client::{KeyShareSelection, KeyShareSelector};
    use crate::crypto::SupportedKxGroup;
    use crate::crypto::aws_lc_rs::{self, kx_group};

    #[test]
    fn selected_key_shares_are_sent_in_supported_groups_order() {
        const HYBRID: NamedGroup = NamedGroup::X25519MLKEM768;
        const COMPONENT: NamedGroup = NamedGroup::X25519;
        const OTHER: NamedGroup = NamedGroup::secp256r1;

        for (selector, expected) in [
            (&const { fixed(&[]) }, &[][..]),
            (&const { fixed(&[2]) }, &[OTHER]),
            (&const { fixed(&[0]) }, &[HYBRID]),
            (&const { fixed(&[2, 0]) }, &[HYBRID, OTHER]),
            (&const { fixed(&[1, 2]) }, &[COMPONENT, OTHER]),
            (&const { fixed(&[0, 1]) }, &[HYBRID, COMPONENT]),
            (&const { fixed(&[3, 2]) }, &[OTHER]),
            (
                &const { fixed(&[KeyShareSelection::CAPACITY, 2]) },
                &[OTHER],
            ),
        ] {
            assert_eq!(
                key_shares_sent(
                    &[
                        kx_group::X25519MLKEM768,
                        kx_group::X25519,
                        kx_group::SECP256R1
                    ],
                    selector
                ),
                expected
            );
        }
    }

    #[test]
    fn hybrid_component_share_not_repeated_when_selected_first() {
        assert_eq!(
            key_shares_sent(
                &[kx_group::X25519, kx_group::X25519MLKEM768],
                &const { fixed(&[0, 1]) }
            ),
            &[NamedGroup::X25519, NamedGroup::X25519MLKEM768]
        );
    }

    fn key_shares_sent(
        groups: &[&'static dyn SupportedKxGroup],
        selector: &'static dyn KeyShareSelector,
    ) -> Vec<NamedGroup> {
        let mut config = ClientConfig::builder_with_provider(
            CryptoProvider {
                kx_groups: groups.to_vec(),
                ..aws_lc_rs::default_provider()
            }
            .into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots())
        .with_no_client_auth();
        config.kx_selector = selector;

        client_hello_sent_for_config(config)
            .unwrap()
            .extensions
            .key_shares
            .as_ref()
            .unwrap()
            .iter()
            .map(|share| share.group)
            .collect()
    }

    pub(super) const fn fixed(selected: &[usize]) -> FixedKeyShares {
        let mut selection = KeyShareSelection::new();
        let mut i = 0;
        while i < selected.len() {
            selection = selection.with(selected[i]);
            i += 1;
        }
        FixedKeyShares(selection)
    }

    #[derive(Debug)]
    pub(super) struct FixedKeyShares(KeyShareSelection);

    impl KeyShareSelector for FixedKeyShares {
        fn select_key_shares(
            &self,
            _hint: Option<usize>,
            _supported: &[&'static dyn SupportedKxGroup],
        ) -> KeyShareSelection {
            self.0
        }
    }
}

fn client_hello_sent_for_config(config: ClientConfig) -> Result<ClientHelloPayload, Error> {
    let mut conn =
        ClientConnection::new(config.into(), ServerName::try_from("localhost").unwrap())?;
    let mut bytes = Vec::new();
    conn.write_tls(&mut bytes).unwrap();

    let message = OutboundOpaqueMessage::read(&mut Reader::init(&bytes))
        .unwrap()
        .into_plain_message();

    match Message::try_from(message).unwrap() {
        Message {
            payload:
                MessagePayload::Handshake {
                    parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(ch)),
                    ..
                },
            ..
        } => Ok(ch),
        other => panic!("unexpected message {other:?}"),
    }
}

fn roots() -> RootCertStore {
    let mut r = RootCertStore::empty();
    r.add(CertificateDer::from_slice(include_bytes!(
        "../testdata/test-ca/rsa-2048/ca.der"
    )))
    .unwrap();
    r
}
