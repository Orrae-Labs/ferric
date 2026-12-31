//! The TLS handshake of HTTP/3 connections.
//!
//! As over TCP, the address and the server name of the client choose a host,
//! and the TLS settings of that host do the whole handshake. quinn takes one TLS
//! configuration for a connection before it knows the server name. So this one
//! starts sessions that wait for the complete `ClientHello`.

use std::any::Any;
use std::net::IpAddr;
use std::sync::Arc;

use ferric_core::config::ServerConfigurationBlock;
use ferric_tls::config::{TlsClientAuthConfig, TlsCryptoConfig};
use ferric_tls::ech::StoredEchKeys;
use quinn::crypto::rustls::{NoInitialCipherSuite, QuicServerConfig};
use quinn::crypto::{
    ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, ServerConfig, Session,
    UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectionId, Side, SpaceId, TransportError, TransportErrorCode};
use rustls::server::Accepted;
use rustls::{AlertDescription, CipherSuite};

use crate::client_auth::ClientAuthPolicy;
use crate::server::common::NoCertResolver;
use crate::server::tls_resolve::HostMap;

/// The largest `ClientHello` in bytes, with its header. `BoringSSL` has the same
/// limit.
const MAX_CLIENT_HELLO: usize = 16 * 1024;

const CLIENT_HELLO_TYPE: u8 = 1;

/// The type and version of the TLS record that a TCP client puts its first
/// `ClientHello` in (RFC 8446 section 5.1).
const HANDSHAKE_RECORD: [u8; 3] = [22, 3, 1];

pub(super) type QuicHostMap = HostMap<Arc<QuicHost>>;

/// The TLS settings of a host for HTTP/3.
pub(super) struct QuicHost {
    tls: Arc<QuicServerConfig>,
    /// The suites that the host allows. `tls` can have one more.
    cipher_suites: Vec<CipherSuite>,
    client_auth: Arc<ClientAuthPolicy>,
}

impl QuicHost {
    /// `tls` is what the host uses over TCP. It was built from the directives
    /// in `config`, whose `client_auth` policy is given too. `ech` has to be the keys
    /// that the [`HostSelector`] has, as both read the first message of the client.
    ///
    /// # Errors
    ///
    /// Returns an error if a directive is invalid, or if the CA of the client
    /// certificates can no longer be read.
    pub(super) fn new(
        tls: &rustls::ServerConfig,
        config: &ServerConfigurationBlock,
        client_auth: Arc<ClientAuthPolicy>,
        ech: Option<&StoredEchKeys>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let cipher_suites = tls
            .crypto_provider()
            .cipher_suites
            .iter()
            .map(rustls::SupportedCipherSuite::suite)
            .collect();
        let mut quic = ferric_tls::builder::quic_server_config(
            tls,
            &TlsCryptoConfig::from_config(config)?,
            &TlsClientAuthConfig::from_config(config)?,
        )?;
        quic.ech_keys = ech.map(|keys| Arc::new(keys.clone()) as _);
        Ok(Self {
            tls: Arc::new(http3_tls(quic)?),
            cipher_suites,
            client_auth,
        })
    }

    pub(super) const fn client_auth(&self) -> &Arc<ClientAuthPolicy> {
        &self.client_auth
    }
}

/// The TLS for a client that names no host with a certificate. It gets the same
/// alert as over TCP.
///
/// # Errors
///
/// Returns an error if rustls refuses the settings.
pub(super) fn tls_without_certificate() -> Result<QuicServerConfig, Box<dyn std::error::Error>> {
    let tls = ferric_tls::builder::server_config_builder()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(NoCertResolver));
    Ok(http3_tls(tls)?)
}

fn http3_tls(mut tls: rustls::ServerConfig) -> Result<QuicServerConfig, NoInitialCipherSuite> {
    // A request in 0-RTT data could be replayed (RFC 9001 section 9.2).
    tls.max_early_data_size = 0;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.try_into()
}

/// Lets the host that a client names do the handshake, for connections to one
/// local address, or to any address without entries of its own.
pub(super) struct HostSelector {
    hosts: Arc<QuicHostMap>,
    ip: Option<IpAddr>,
    without_certificate: Arc<QuicServerConfig>,
    ech: Option<StoredEchKeys>,
}

impl HostSelector {
    pub(super) const fn new(
        hosts: Arc<QuicHostMap>,
        ip: Option<IpAddr>,
        without_certificate: Arc<QuicServerConfig>,
        ech: Option<StoredEchKeys>,
    ) -> Self {
        Self {
            hosts,
            ip,
            without_certificate,
            ech,
        }
    }
}

impl ServerConfig for HostSelector {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        self.without_certificate.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.without_certificate.retry_tag(orig_dst_cid, packet)
    }

    fn start_session(self: Arc<Self>, params: &TransportParameters) -> Box<dyn Session> {
        Box::new(HostSession {
            tls: Arc::clone(&self.without_certificate).start_session(params),
            phase: Phase::ClientHello(Box::new(PendingHello {
                received: Vec::new(),
                selector: self,
                params: *params,
            })),
        })
    }
}

/// What a handshake was done with. This is the handshake data of the
/// connections.
#[derive(Clone)]
pub(super) struct HostHandshake {
    /// The SNI hostname.
    pub(super) server_name: Option<String>,
    pub(super) client_auth: Arc<ClientAuthPolicy>,
}

struct HostSession {
    /// The session of the host. Before one is chosen, this is a session without
    /// a certificate that has got no data.
    tls: Box<dyn Session>,
    phase: Phase,
}

enum Phase {
    ClientHello(Box<PendingHello>),
    HostChosen(HostHandshake),
}

struct ChosenHost {
    session: Box<dyn Session>,
    handshake: HostHandshake,
}

struct PendingHello {
    /// The bytes of the CRYPTO stream so far. quinn puts them in order.
    received: Vec<u8>,
    selector: Arc<HostSelector>,
    params: TransportParameters,
}

impl PendingHello {
    /// Starts the session of the host once the `ClientHello` is complete.
    fn receive(&mut self, bytes: &[u8]) -> Result<Option<ChosenHost>, TransportError> {
        self.received.extend_from_slice(bytes);
        let Some(accepted) = read_client_hello(&self.received, self.selector.ech.as_ref())? else {
            return Ok(None);
        };
        let client_hello = accepted.client_hello();
        let server_name = client_hello.server_name();
        let host = self.selector.hosts.lookup(self.selector.ip, server_name);
        let (tls, client_auth) = match host {
            Some(host) => {
                let offered = client_hello.cipher_suites();
                if !host.cipher_suites.iter().any(|own| offered.contains(own)) {
                    return Err(alert(
                        AlertDescription::HandshakeFailure,
                        "the client has none of the cipher suites of the host",
                    ));
                }
                (&host.tls, Arc::clone(&host.client_auth))
            }
            None => (&self.selector.without_certificate, Arc::default()),
        };
        let handshake = HostHandshake {
            server_name: server_name.map(ToOwned::to_owned),
            client_auth,
        };
        let session = Arc::clone(tls).start_session(&self.params);
        Ok(Some(ChosenHost { session, handshake }))
    }
}

/// Reads the `ClientHello` at the start of `received` with the same rules as
/// over TCP. Returns `None` while it is incomplete.
fn read_client_hello(
    received: &[u8],
    ech: Option<&StoredEchKeys>,
) -> Result<Option<Accepted>, TransportError> {
    let Some((&[message_type, high, middle, low], _)) = received.split_first_chunk::<4>() else {
        return Ok(None);
    };
    if message_type != CLIENT_HELLO_TYPE {
        return Err(alert(
            AlertDescription::UnexpectedMessage,
            "the client did not start with a ClientHello",
        ));
    }
    let body_length = usize::from(high) << 16 | usize::from(middle) << 8 | usize::from(low);
    let length = 4 + body_length;
    if length > MAX_CLIENT_HELLO {
        return Err(TransportError {
            code: TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
            frame: None,
            reason: "the ClientHello is too large".to_owned(),
        });
    }
    let Some(message) = received.get(..length) else {
        return Ok(None);
    };

    let unreadable = || alert(AlertDescription::DecodeError, "the ClientHello is invalid");
    let record_length = u16::try_from(length).map_err(|_| unreadable())?;
    let record = [
        HANDSHAKE_RECORD.as_slice(),
        &record_length.to_be_bytes(),
        message,
    ]
    .concat();
    let mut unread = record.as_slice();
    let mut acceptor = ferric_tls::ech::acceptor(ech);
    while !unread.is_empty() {
        acceptor.read_tls(&mut unread).map_err(|_| unreadable())?;
        match acceptor.accept() {
            Ok(Some(accepted)) => return Ok(Some(accepted)),
            Ok(None) => {}
            Err((error, mut tls_alert)) => {
                let mut record = Vec::new();
                tls_alert.write_all(&mut record).map_err(|_| unreadable())?;
                // The description is the last byte of an alert (RFC 8446 section 6).
                let description = record
                    .last()
                    .map_or(AlertDescription::DecodeError, |code| (*code).into());
                return Err(alert(description, &error.to_string()));
            }
        }
    }
    Err(unreadable())
}

/// A TLS alert as QUIC sends it (RFC 9001 section 4.8).
fn alert(description: AlertDescription, reason: &str) -> TransportError {
    TransportError {
        code: TransportErrorCode::crypto(description.into()),
        frame: None,
        reason: reason.to_owned(),
    }
}

impl Session for HostSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.tls.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.tls.handshake_data()?;
        match &self.phase {
            Phase::ClientHello(_) => None,
            Phase::HostChosen(handshake) => Some(Box::new(handshake.clone())),
        }
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.tls.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.tls.early_crypto()
    }

    fn early_data_accepted(&self) -> Option<bool> {
        self.tls.early_data_accepted()
    }

    fn is_handshaking(&self) -> bool {
        self.tls.is_handshaking()
    }

    fn is_server_name_hidden(&self) -> bool {
        self.tls.is_server_name_hidden()
    }

    fn read_handshake(&mut self, space: SpaceId, buf: &[u8]) -> Result<bool, TransportError> {
        let pending = match &mut self.phase {
            Phase::HostChosen(_) => return self.tls.read_handshake(space, buf),
            Phase::ClientHello(pending) => pending,
        };
        let Some(chosen) = pending.receive(buf)? else {
            return Ok(false);
        };
        let received = std::mem::take(&mut pending.received);
        self.tls = chosen.session;
        self.phase = Phase::HostChosen(chosen.handshake);
        self.tls.read_handshake(space, &received)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.tls.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        self.tls.write_handshake(buf)
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.tls.next_1rtt_keys()
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.tls.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.tls.export_keying_material(output, label, context)
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use ferric_tls::config::{TlsClientAuthCaSource, TlsKxGroup};
    use quinn::crypto::ClientConfig;
    use quinn::crypto::rustls::QuicClientConfig;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::sign::CertifiedKey;
    use rustls::sign::SingleCertAndKey;

    use super::*;
    use crate::client_auth::PolicyReader;

    const QUIC_V1: u32 = 1;
    const LISTENER_IP: &str = "192.0.2.1";

    /// A host with the `cipher_suite` directives in `suites`. Its policy is that
    /// of the CA file `ca`, which does not exist and tells hosts apart.
    fn host(suites: &[&str], ca: Option<&str>) -> Arc<QuicHost> {
        let mut config = String::from("{\n");
        for suite in suites {
            writeln!(config, "cipher_suite {suite}").unwrap();
        }
        let config = crate::config::testing::parse(&(config + "}"));
        let config = &config.global_config;
        let certificate = rcgen::generate_simple_self_signed(vec!["host.test".into()]).unwrap();
        let key = PrivateKeyDer::try_from(certificate.signing_key.serialize_der()).unwrap();
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let chain = vec![certificate.cert.der().clone()];
        let certified = CertifiedKey::from_der(chain, key, &provider).unwrap();
        let tls = ferric_tls::builder::build_server_config_builder(
            &TlsCryptoConfig::from_config(config).unwrap(),
            &TlsClientAuthConfig::Disabled,
        )
        .unwrap()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
        let client_auth = ca.map_or(TlsClientAuthConfig::Disabled, |path| {
            TlsClientAuthConfig::Enabled {
                required: true,
                ca_source: TlsClientAuthCaSource::SingleCaCert(path.to_owned()),
                crl_file: None,
            }
        });
        let policy = PolicyReader::default().policy(client_auth, String::new);
        Arc::new(QuicHost::new(&tls, config, policy, None).unwrap())
    }

    fn transport_parameters() -> TransportParameters {
        TransportParameters::read(Side::Client, &mut [].as_slice()).unwrap()
    }

    fn session(hosts: QuicHostMap, ip: &str) -> Box<dyn Session> {
        let selector = HostSelector::new(
            Arc::new(hosts),
            Some(ip.parse().unwrap()),
            Arc::new(tls_without_certificate().unwrap()),
            None,
        );
        Arc::new(selector).start_session(&transport_parameters())
    }

    fn one_host() -> QuicHostMap {
        let mut hosts = QuicHostMap::new();
        hosts.insert(None, Some("host.test"), host(&[], Some("/a.pem")));
        hosts
    }

    /// What a client with only these suites and groups sends first.
    fn client_hello(server_name: &str, crypto: &TlsCryptoConfig) -> Vec<u8> {
        let provider = ferric_tls::builder::build_crypto_provider(crypto).unwrap();
        let initial = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .unwrap()
            .quic_suite()
            .unwrap();
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(ferric_tls::builder::PROTOCOL_VERSIONS)
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let client = QuicClientConfig::with_initial(Arc::new(tls), initial).unwrap();
        let mut session = Arc::new(client)
            .start_session(QUIC_V1, server_name, &transport_parameters())
            .unwrap();
        let mut hello = Vec::new();
        assert!(session.write_handshake(&mut hello).is_none());
        hello
    }

    fn handshake(session: &dyn Session) -> Option<HostHandshake> {
        let data = session.handshake_data()?;
        Some(*data.downcast::<HostHandshake>().unwrap())
    }

    fn alert_code(description: AlertDescription) -> TransportErrorCode {
        TransportErrorCode::crypto(description.into())
    }

    // Requirement: a `ClientHello` can arrive in any number of parts. The host
    // answers once all of it is there, and never before.
    #[test]
    fn a_split_client_hello_is_read_as_a_whole() {
        let hello = client_hello("host.test", &TlsCryptoConfig::default());
        for part_length in [1, 3, 1000, hello.len() - 1, hello.len()] {
            let mut session = session(one_host(), LISTENER_IP);
            let mut parts = hello.chunks(part_length).peekable();
            while let Some(part) = parts.next() {
                let is_last = parts.peek().is_none();
                assert_eq!(
                    session.read_handshake(SpaceId::Initial, part),
                    Ok(is_last),
                    "{part_length}"
                );
                let mut answer = Vec::new();
                let keys = session.write_handshake(&mut answer);
                assert_eq!(keys.is_some(), is_last, "{part_length}");
                assert_eq!(answer.is_empty(), !is_last, "{part_length}");
                assert_eq!(handshake(&*session).is_some(), is_last, "{part_length}");
                assert!(session.is_handshaking());
            }
            let handshake = handshake(&*session).unwrap();
            assert_eq!(handshake.server_name.as_deref(), Some("host.test"));
            assert!(handshake.client_auth.requires_certificate());
        }
    }

    // Requirement: the policy that a connection counts with is that of the host
    // whose settings did the handshake, by address and server name. A name
    // without a host, and no name, get the default host of the address, or the
    // alert that they get over TCP.
    #[test]
    fn the_recorded_policy_is_that_of_the_chosen_host() {
        let ip = LISTENER_IP.parse().unwrap();
        for (local_ip, server_name, expected) in [
            (LISTENER_IP, "a.test", Some("/a.pem")),
            (LISTENER_IP, "both.test", Some("/both.pem")),
            (LISTENER_IP, "other.test", Some("/ip.pem")),
            (LISTENER_IP, "192.0.2.1", Some("/ip.pem")),
            ("192.0.2.2", "a.test", Some("/a.pem")),
            ("192.0.2.2", "both.test", None),
            ("192.0.2.2", "192.0.2.1", None),
        ] {
            let mut hosts = QuicHostMap::new();
            hosts.insert(None, Some("a.test"), host(&[], Some("/a.pem")));
            hosts.insert(Some(ip), None, host(&[], Some("/ip.pem")));
            hosts.insert(Some(ip), Some("both.test"), host(&[], Some("/both.pem")));
            let mut session = session(hosts, local_ip);
            let hello = client_hello(server_name, &TlsCryptoConfig::default());
            let result = session
                .read_handshake(SpaceId::Initial, &hello)
                .map_err(|error| error.code);
            let policy = handshake(&*session).map(|handshake| handshake.client_auth.to_string());
            let context = format!("{local_ip} {server_name}");
            if let Some(ca) = expected {
                assert!(result.is_ok(), "{context}");
                assert!(policy.unwrap().contains(ca), "{context}");
            } else {
                let denied = alert_code(AlertDescription::AccessDenied);
                assert_eq!((result, policy), (Err(denied), None), "{context}");
            }
        }
    }

    // Requirement: bytes that are no usable `ClientHello` end the handshake with
    // the alert for the problem, as soon as it is known. What a client can make
    // the server store is limited.
    #[test]
    fn unusable_client_hellos_are_refused() {
        let valid = client_hello("host.test", &TlsCryptoConfig::default());
        let mut server_hello = valid.clone();
        server_hello[0] = 2;
        let mut bad_extensions = valid.clone();
        *bad_extensions.last_mut().unwrap() ^= 0xff;
        bad_extensions.truncate(valid.len() - 1);
        let body_length = u16::try_from(bad_extensions.len() - 4).unwrap();
        bad_extensions[2..4].copy_from_slice(&body_length.to_be_bytes());
        let mut two_messages = valid.clone();
        two_messages.extend_from_slice(&valid);
        let largest = [&[1, 0, 0x3f, 0xfc][..], &[0; 0x3ffb]].concat();

        for (name, bytes, expected) in [
            ("valid", valid.as_slice(), Ok(true)),
            ("nothing", &[], Ok(false)),
            ("a part of the header", &[1, 0, 0], Ok(false)),
            ("the largest one, without its end", &largest, Ok(false)),
            (
                "a larger one",
                &[1, 0, 0x3f, 0xfd],
                Err(TransportErrorCode::CRYPTO_BUFFER_EXCEEDED),
            ),
            (
                "the largest length",
                &[1, 0xff, 0xff, 0xff],
                Err(TransportErrorCode::CRYPTO_BUFFER_EXCEEDED),
            ),
            (
                "another message",
                &server_hello,
                Err(alert_code(AlertDescription::UnexpectedMessage)),
            ),
            (
                "no content",
                &[1, 0, 0, 0],
                Err(alert_code(AlertDescription::DecodeError)),
            ),
            (
                "a cut extension",
                &bad_extensions,
                Err(alert_code(AlertDescription::DecodeError)),
            ),
            (
                "two messages",
                &two_messages,
                Err(alert_code(AlertDescription::UnexpectedMessage)),
            ),
        ] {
            let mut session = session(one_host(), LISTENER_IP);
            let result = session
                .read_handshake(SpaceId::Initial, bytes)
                .map_err(|error| error.code);
            assert_eq!(result, expected, "{name}");
        }
    }

    /// The suite in a `ServerHello` that has no session ID (RFC 8446 section
    /// 4.1.3).
    fn negotiated_suite(server_hello: &[u8]) -> CipherSuite {
        let suite = server_hello[39..41].try_into().unwrap();
        u16::from_be_bytes(suite).into()
    }

    // Requirement: `cipher_suite` and `ecdh_curve` of a host apply to HTTP/3 as
    // they do to TCP, also if they leave out the suite of the first packets.
    #[test]
    fn a_host_uses_only_its_cipher_suites() {
        use ferric_tls::config::TlsCipherSuite::{Tls13Aes128GcmSha256, Tls13Aes256GcmSha384};

        let refused = Err(alert_code(AlertDescription::HandshakeFailure));
        let both = vec![Tls13Aes128GcmSha256, Tls13Aes256GcmSha384];
        for (own, offered, expected) in [
            (
                vec!["TLS_AES_256_GCM_SHA384"],
                both.clone(),
                Ok(CipherSuite::TLS13_AES_256_GCM_SHA384),
            ),
            (
                vec!["TLS_AES_256_GCM_SHA384"],
                vec![Tls13Aes128GcmSha256],
                refused,
            ),
            (
                vec!["TLS_AES_128_GCM_SHA256"],
                both,
                Ok(CipherSuite::TLS13_AES_128_GCM_SHA256),
            ),
        ] {
            let mut hosts = QuicHostMap::new();
            hosts.insert(None, None, host(&own, None));
            let mut session = session(hosts, LISTENER_IP);
            let context = format!("{own:?} {offered:?}");
            let crypto = TlsCryptoConfig {
                cipher_suites: offered,
                kx_groups: vec![TlsKxGroup::X25519Mlkem768],
            };
            let hello = client_hello("host.test", &crypto);
            let result = session
                .read_handshake(SpaceId::Initial, &hello)
                .map_err(|error| error.code);
            let suite = result.map(|_| {
                let mut answer = Vec::new();
                assert!(session.write_handshake(&mut answer).is_some());
                negotiated_suite(&answer)
            });
            assert_eq!(suite, expected, "{context}");
        }
    }
}
