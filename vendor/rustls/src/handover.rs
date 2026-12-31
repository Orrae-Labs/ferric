//! Encryption by someone else than this library, such as the kernel.
//!
//! [`ServerConnection::hand_over_encryption`] gives the keys of the sending direction away. From
//! then on, the connection only decrypts. What it has to send itself, it gives to the caller as
//! [`Outgoing`], in the order in which the peer must get it.
//!
//! [`ServerConnection::hand_over_encryption`]: crate::ServerConnection::hand_over_encryption

use core::fmt;
use std::collections::VecDeque;

use crate::crypto::cipher::{AeadKey, Iv, OutboundPlainMessage};
use crate::enums::{CipherSuite, ContentType};

/// What encrypts the records of the sending direction from now on.
pub struct EncryptionKeys {
    /// Says which algorithm the key is for.
    pub cipher_suite: CipherSuite,
    /// The key of the algorithm.
    pub key: AeadKey,
    /// The value that gives a nonce together with the sequence number of a record.
    pub iv: Iv,
    /// The sequence number of the next record.
    pub sequence: u64,
    /// How many records the key may encrypt at most.
    ///
    /// Call [`refresh_traffic_keys`](crate::ConnectionCommon::refresh_traffic_keys) before that,
    /// because this library does not see the records.
    pub max_records: u64,
}

impl fmt::Debug for EncryptionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptionKeys")
            .field("cipher_suite", &self.cipher_suite)
            .field("sequence", &self.sequence)
            .field("max_records", &self.max_records)
            .finish_non_exhaustive()
    }
}

/// Something that whoever encrypts has to do for the connection.
#[derive(Debug)]
pub enum Outgoing {
    /// Send this as a record of its own.
    Record {
        /// The type of the content.
        typ: ContentType,
        /// The content, which is not encrypted.
        payload: Vec<u8>,
    },
    /// Use these keys for everything after this.
    Keys(EncryptionKeys),
}

/// What a connection has to send since it handed the encryption over.
#[derive(Default)]
pub(crate) struct Outbox {
    items: VecDeque<Outgoing>,
    /// Whether the answer to a request for new keys is in `items`. It answers later ones too.
    has_key_update: bool,
}

impl Outbox {
    pub(crate) fn push_record(&mut self, message: &OutboundPlainMessage<'_>) {
        self.items.push_back(Outgoing::Record {
            typ: message.typ,
            payload: message.payload.to_vec(),
        });
    }

    pub(crate) fn push_key_update(&mut self, message: &OutboundPlainMessage<'_>) {
        self.push_record(message);
        self.has_key_update = true;
    }

    pub(crate) fn push_keys(&mut self, keys: EncryptionKeys) {
        self.items.push_back(Outgoing::Keys(keys));
    }

    pub(crate) const fn has_key_update(&self) -> bool {
        self.has_key_update
    }

    pub(crate) fn pop(&mut self) -> Option<Outgoing> {
        let item = self.items.pop_front();
        if self.items.is_empty() {
            self.has_key_update = false;
        }
        item
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::sync::Arc;

    use pki_types::pem::PemObject as _;
    use pki_types::{CertificateDer, PrivateKeyDer, ServerName};

    use super::*;
    use crate::crypto::aws_lc_rs::kx_group::SECP256R1;
    use crate::crypto::aws_lc_rs::{cipher_suite, default_provider};
    use crate::crypto::cipher::MessageEncrypter;
    use crate::crypto::{CryptoProvider, SupportedKxGroup};
    use crate::{
        AlertDescription, ClientConfig, ClientConnection, Error, ProtocolVersion, RootCertStore,
        ServerConfig, ServerConnection, SupportedCipherSuite,
    };

    const GROUPS: &[&dyn SupportedKxGroup] = &[SECP256R1];

    /// Encrypts what the server sends, as the kernel would.
    struct Sealer {
        suite: SupportedCipherSuite,
        encrypter: Box<dyn MessageEncrypter>,
        sequence: u64,
    }

    impl Sealer {
        fn new(suite: SupportedCipherSuite, keys: &EncryptionKeys) -> Self {
            assert_eq!(keys.cipher_suite, suite.suite());
            let mut key = [0; 32];
            let bytes = keys.key.as_ref();
            key[..bytes.len()].copy_from_slice(bytes);
            let iv = Iv::from(<[u8; 12]>::try_from(keys.iv.as_ref()).unwrap());
            let aead = suite.tls13().unwrap().aead_alg;
            Self {
                suite,
                encrypter: aead.encrypter(AeadKey::from(key).with_length(bytes.len()), iv),
                sequence: keys.sequence,
            }
        }

        fn seal(&mut self, typ: ContentType, payload: &[u8]) -> Vec<u8> {
            let message = OutboundPlainMessage {
                typ,
                version: ProtocolVersion::TLSv1_3,
                payload: payload.into(),
            };
            let record = self.encrypter.encrypt(message, self.sequence).unwrap();
            self.sequence += 1;
            record.encode()
        }

        /// Everything that `server` has to send, encrypted.
        fn drain(&mut self, server: &mut ServerConnection) -> Vec<u8> {
            let mut sent = Vec::new();
            while let Some(outgoing) = server.next_outgoing() {
                match outgoing {
                    Outgoing::Record { typ, payload } => sent.extend(self.seal(typ, &payload)),
                    Outgoing::Keys(keys) => *self = Self::new(self.suite, &keys),
                }
            }
            sent
        }
    }

    fn connected(suite: SupportedCipherSuite) -> (ClientConnection, ServerConnection) {
        let crypto = Arc::new(CryptoProvider {
            cipher_suites: vec![suite],
            kx_groups: GROUPS.to_vec(),
            ..default_provider()
        });
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_slice(include_bytes!(
                "testdata/test-ca/rsa-2048/ca.der"
            )))
            .unwrap();
        let client = ClientConfig::builder_with_provider(Arc::clone(&crypto))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let chain = [
            &include_bytes!("testdata/test-ca/rsa-2048/end.der")[..],
            &include_bytes!("testdata/test-ca/rsa-2048/inter.der")[..],
        ];
        let key =
            PrivateKeyDer::from_pem_slice(include_bytes!("testdata/test-ca/rsa-2048/end.key"));
        let server = ServerConfig::builder_with_provider(crypto)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain.map(CertificateDer::from).to_vec(), key.unwrap())
            .unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = ClientConnection::new(Arc::new(client), name).unwrap();
        let mut server = ServerConnection::new(Arc::new(server)).unwrap();
        while client.is_handshaking() || server.is_handshaking() {
            to_server(&mut client, &mut server).unwrap();
            let mut sent = Vec::new();
            while server.is_handshaking() && server.wants_write() {
                server.write_tls(&mut sent).unwrap();
            }
            to_client(&sent, &mut client).unwrap();
        }
        (client, server)
    }

    fn to_server(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), Error> {
        let mut sent = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut sent).unwrap();
        }
        let mut sent = &sent[..];
        while !sent.is_empty() {
            server.read_tls(&mut sent).unwrap();
            server.process_new_packets()?;
        }
        Ok(())
    }

    fn to_client(mut sent: &[u8], client: &mut ClientConnection) -> Result<(), Error> {
        while !sent.is_empty() {
            client.read_tls(&mut sent).unwrap();
            client.process_new_packets()?;
        }
        Ok(())
    }

    fn received(client: &mut ClientConnection) -> Vec<u8> {
        let mut data = vec![0; 100];
        let read = client.reader().read(&mut data).unwrap();
        data.truncate(read);
        data
    }

    /// Hands the encryption of `server` over, once it has sent its session tickets.
    fn handed_over(
        suite: SupportedCipherSuite,
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Sealer {
        let mut tickets = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut tickets).unwrap();
        }
        to_client(&tickets, client).unwrap();
        let mut sealer = None;
        server
            .hand_over_encryption::<Error>(|keys| {
                sealer = Some(Sealer::new(suite, keys));
                Ok(())
            })
            .unwrap();
        sealer.unwrap()
    }

    const SUITES: [SupportedCipherSuite; 3] = [
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];

    // Requirement: the peer cannot tell who encrypts, also when either side asks for new keys and
    // when the connection ends.
    #[test]
    fn someone_else_can_encrypt() {
        for suite in SUITES {
            let (mut client, mut server) = connected(suite);
            let mut sealer = handed_over(suite, &mut client, &mut server);
            assert!(sealer.sequence > 0, "the tickets were records");
            let mut send = |sealer: &mut Sealer, server: &mut ServerConnection, data: &[u8]| {
                let mut sent = sealer.drain(server);
                sent.extend(sealer.seal(ContentType::ApplicationData, data));
                to_client(&sent, &mut client).unwrap();
                assert_eq!(received(&mut client), data);
                client.writer().write_all(b"answer").unwrap();
                client.refresh_traffic_keys().unwrap();
                to_server(&mut client, server).unwrap();
                let mut answer = [0; 6];
                server.reader().read_exact(&mut answer).unwrap();
                assert_eq!(&answer, b"answer");
            };
            send(&mut sealer, &mut server, b"old keys");
            assert!(!server.wants_write());
            send(&mut sealer, &mut server, b"keys that the client wanted");
            assert_eq!(sealer.sequence, 1);
            server.refresh_traffic_keys().unwrap();
            send(&mut sealer, &mut server, b"keys that the server wanted");

            server.send_close_notify();
            let end = sealer.drain(&mut server);
            to_client(&end, &mut client).unwrap();
            assert_eq!(received(&mut client), b"");
        }
    }

    // Requirement: the peer learns why the server gives up.
    #[test]
    fn alerts_reach_the_peer() {
        let suite = SUITES[0];
        let (mut client, mut server) = connected(suite);
        let mut sealer = handed_over(suite, &mut client, &mut server);
        let mut garbage = &[
            23, 3, 3, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ][..];
        server.read_tls(&mut garbage).unwrap();
        server.process_new_packets().unwrap_err();
        let alert = sealer.drain(&mut server);
        assert_eq!(
            to_client(&alert, &mut client),
            Err(Error::AlertReceived(AlertDescription::BadRecordMac))
        );
    }

    // Requirement: many requests for new keys that come before the answer get one answer, so that
    // a peer that does not read cannot fill the memory.
    #[test]
    fn requests_for_keys_share_an_answer() {
        let suite = SUITES[0];
        let (mut client, mut server) = connected(suite);
        let _sealer = handed_over(suite, &mut client, &mut server);
        for _ in 0..5 {
            client.refresh_traffic_keys().unwrap();
            to_server(&mut client, &mut server).unwrap();
        }
        assert!(matches!(
            server.next_outgoing(),
            Some(Outgoing::Record { .. })
        ));
        assert!(matches!(server.next_outgoing(), Some(Outgoing::Keys(_))));
        assert!(server.next_outgoing().is_none());
    }

    // Requirement: a connection goes on by itself if nobody takes the encryption, and the keys are
    // not given away while records that use them are waiting.
    #[test]
    fn a_failed_handover_changes_nothing() {
        let suite = SUITES[0];
        let (mut client, mut server) = connected(suite);
        assert!(server.wants_write(), "the tickets are waiting");
        server
            .hand_over_encryption::<Error>(|_| panic!("the keys are in use"))
            .unwrap_err();
        let mut sent = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut sent).unwrap();
        }
        let refused = server.hand_over_encryption(|_| Err(Error::General("refused".into())));
        assert_eq!(refused, Err(Error::General("refused".into())));
        server.writer().write_all(b"still here").unwrap();
        server.write_tls(&mut sent).unwrap();
        to_client(&sent, &mut client).unwrap();
        assert_eq!(received(&mut client), b"still here");
    }
}
