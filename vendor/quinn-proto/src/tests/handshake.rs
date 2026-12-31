use rustls::{
    client::EchConfig,
    crypto::aws_lc_rs::hpke::DH_KEM_P256_HKDF_SHA256_AES_128,
    pki_types::DnsName,
    server::{EchKey, EchKeys, ProvidesEchKeys},
};

use super::*;
use crate::{
    QUIC_V1,
    crypto::rustls::QuicClientConfig,
    packet::{FixedLengthConnectionIdParser, PartialDecode, SpaceId},
};

#[test]
fn export_keying_material() {
    const LABEL: &[u8] = b"test_label";
    const CONTEXT: &[u8] = b"test_context";

    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();

    // client keying material
    let mut client_buf = [0u8; 64];
    pair.client_conn_mut(client_ch)
        .crypto_session()
        .export_keying_material(&mut client_buf, LABEL, CONTEXT)
        .unwrap();

    // server keying material
    let mut server_buf = [0u8; 64];
    pair.server_conn_mut(server_ch)
        .crypto_session()
        .export_keying_material(&mut server_buf, LABEL, CONTEXT)
        .unwrap();

    assert_eq!(&client_buf[..], &server_buf[..]);
}

#[test]
fn reject_self_signed_server_cert() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    info!("connecting");

    // Create a self-signed certificate with a different distinguished name than the default one,
    // such that path building cannot confuse the default root the server is using and the one
    // the client is trusting (in which case we'd get a different error).
    let mut cert = rcgen::CertificateParams::new(["localhost".into()]).unwrap();
    let mut issuer = rcgen::DistinguishedName::new();
    issuer.push(
        rcgen::DnType::OrganizationName,
        "Crazy Quinn's House of Certificates",
    );
    cert.distinguished_name = issuer;
    let cert = cert
        .self_signed(&rcgen::KeyPair::generate().unwrap())
        .unwrap();
    let client_ch = pair.begin_connect(client_config_with_certs(vec![cert.into()]));

    pair.drive();

    assert_matches!(pair.client_conn_mut(client_ch).poll(),
                    Some(Event::ConnectionLost { reason: ConnectionError::TransportError(ref error)})
                    if error.code == TransportErrorCode::crypto(AlertDescription::UnknownCA.into()));
}

#[test]
fn reject_missing_client_cert() {
    let _guard = subscribe();

    let mut store = RootCertStore::empty();
    // `WebPkiClientVerifier` requires a non-empty store, so we stick our own certificate into it
    // because it's convenient.
    store.add(CERTIFIED_KEY.cert.der().clone()).unwrap();

    let key = PrivatePkcs8KeyDer::from(CERTIFIED_KEY.signing_key.serialize_der());
    let cert = CERTIFIED_KEY.cert.der().clone();

    let provider = Arc::new(default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(Arc::new(store), provider)
                .build()
                .unwrap(),
        )
        .with_single_cert(vec![cert], PrivateKeyDer::from(key))
        .unwrap();
    let config = QuicServerConfig::try_from(config).unwrap();

    let mut pair = Pair::new(Arc::default(), ServerConfig::with_crypto(Arc::new(config)));

    info!("connecting");
    let client_ch = pair.begin_connect(client_config());
    pair.drive();

    // The client completes the connection, but finds it immediately closed
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Connected)
    );
    assert_matches!(pair.client_conn_mut(client_ch).poll(),
                    Some(Event::ConnectionLost { reason: ConnectionError::ConnectionClosed(ref close)})
                    if close.error_code == TransportErrorCode::crypto(AlertDescription::CertificateRequired.into()));

    // The server never completes the connection
    let server_ch = pair.server.assert_accept();
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(pair.server_conn_mut(server_ch).poll(),
                    Some(Event::ConnectionLost { reason: ConnectionError::TransportError(ref error)})
                    if error.code == TransportErrorCode::crypto(AlertDescription::CertificateRequired.into()));
}

#[test]
fn high_latency_handshake() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    pair.latency = Duration::from_millis(200);
    let (client_ch, server_ch) = pair.connect();
    assert_eq!(pair.client_conn_mut(client_ch).bytes_in_flight(), 0);
    assert_eq!(pair.server_conn_mut(server_ch).bytes_in_flight(), 0);
    assert!(pair.client_conn_mut(client_ch).using_ecn());
    assert!(pair.server_conn_mut(server_ch).using_ecn());
}

#[test]
fn alpn_success() {
    let _guard = subscribe();
    let server_config = ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(vec![
        "foo".into(),
        "bar".into(),
        "baz".into(),
    ])));

    let mut pair = Pair::new(Arc::new(EndpointConfig::default()), server_config);
    let client_config = ClientConfig::new(Arc::new(client_crypto_with_alpn(vec![
        "bar".into(),
        "quux".into(),
        "corge".into(),
    ])));

    // Establish normal connection
    let client_ch = pair.begin_connect(client_config);
    pair.drive();
    let server_ch = pair.server.assert_accept();
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Connected)
    );

    let hd = pair
        .client_conn_mut(client_ch)
        .crypto_session()
        .handshake_data()
        .unwrap()
        .downcast::<crate::crypto::rustls::HandshakeData>()
        .unwrap();
    assert_eq!(hd.protocol.unwrap(), &b"bar"[..]);
}

#[test]
fn server_alpn_unset() {
    let _guard = subscribe();
    let mut pair = Pair::new(Arc::new(EndpointConfig::default()), server_config());
    let client_config = ClientConfig::new(Arc::new(client_crypto_with_alpn(vec!["foo".into()])));

    let client_ch = pair.begin_connect(client_config);
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::ConnectionLost { reason: ConnectionError::ConnectionClosed(err) }) if err.error_code == TransportErrorCode::crypto(0x78)
    );
}

#[test]
fn client_alpn_unset() {
    let _guard = subscribe();
    let server_config = ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(vec![
        "foo".into(),
        "bar".into(),
        "baz".into(),
    ])));

    let mut pair = Pair::new(Arc::new(EndpointConfig::default()), server_config);
    let client_ch = pair.begin_connect(client_config());
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::ConnectionLost { reason: ConnectionError::ConnectionClosed(err) }) if err.error_code == TransportErrorCode::crypto(0x78)
    );
}

#[test]
fn alpn_mismatch() {
    let _guard = subscribe();
    let server_config = ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(vec![
        "foo".into(),
        "bar".into(),
        "baz".into(),
    ])));

    let mut pair = Pair::new(Arc::new(EndpointConfig::default()), server_config);
    let client_ch = pair.begin_connect(ClientConfig::new(Arc::new(client_crypto_with_alpn(vec![
        "quux".into(),
        "corge".into(),
    ]))));

    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::ConnectionLost { reason: ConnectionError::ConnectionClosed(err) }) if err.error_code == TransportErrorCode::crypto(0x78)
    );
}

#[test]
fn initial_retransmit() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let client_ch = pair.begin_connect(client_config());
    pair.client.drive(pair.time, pair.server.addr);
    pair.client.outbound.clear(); // Drop initial
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Connected)
    );
}

#[test]
fn server_hs_retransmit() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let client_ch = pair.begin_connect(client_config());
    pair.step();
    assert!(!pair.client.inbound.is_empty()); // Initial + Handshakes
    pair.client.inbound.clear();
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Connected)
    );
}

#[test]
fn handshake_1rtt_handling() {
    const MSG: &[u8] = b"hello";

    let _guard = subscribe();
    let mut pair = Pair::default();
    let client_ch = pair.begin_connect(client_config());
    pair.drive_client();
    pair.drive_server();
    let server_ch = pair.server.assert_accept();
    // Server now has 1-RTT keys, but remains in Handshake state until the TLS CFIN has
    // authenticated the client. Delay the final client handshake flight so that doesn't happen yet.
    pair.client.drive(pair.time, pair.server.addr);
    pair.client.delay_outbound();

    // Send some 1-RTT data which will be received first.
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, s).write(MSG).unwrap();
    pair.client_send(client_ch, s).finish().unwrap();
    pair.client.drive(pair.time, pair.server.addr);
    let early = pair.client.outbound.len();

    // Add the handshake flight back on, and deliver only the 1-RTT data first.
    pair.client.finish_delay();
    pair.drive_client();
    let rest = pair.server.inbound.split_off(early);
    let received = pair.server_conn_mut(server_ch).stats().udp_rx.datagrams;
    pair.drive_server();
    // The client is not authenticated yet, so its data must not be used (RFC 9001 section 5.7)
    let server = pair.server_conn_mut(server_ch);
    assert_eq!(server.stats().udp_rx.datagrams, received + early as u64);
    assert!(server.is_handshaking());
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Uni), None);

    pair.server.inbound.extend(rest);
    pair.drive();

    // Nothing had to be sent again
    assert_eq!(pair.client_conn_mut(client_ch).stats().path.lost_packets, 0);
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read().unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MSG
    );
    drop(chunks);
}

#[test]
fn large_initial() {
    let _guard = subscribe();
    let server_config =
        ServerConfig::with_crypto(Arc::new(server_crypto_with_alpn(vec![vec![0, 0, 0, 42]])));

    let mut pair = Pair::new(Arc::new(EndpointConfig::default()), server_config);
    let client_crypto =
        client_crypto_with_alpn((0..1000u32).map(|x| x.to_be_bytes().to_vec()).collect());
    let cfg = ClientConfig::new(Arc::new(client_crypto));
    let client_ch = pair.begin_connect(cfg);
    pair.drive();
    let server_ch = pair.server.assert_accept();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Connected)
    );
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Connected)
    );
}

/// Ensures that the client sends an anti-deadlock probe after an incomplete server's first flight
#[test]
fn handshake_anti_deadlock_probe() {
    let _guard = subscribe();

    let (cert, key) = big_cert_and_key();
    let server = server_config_with_cert(cert.clone(), key);
    let client = client_config_with_certs(vec![cert]);
    let mut pair = Pair::new(Arc::default(), server);

    let client_ch = pair.begin_connect(client);
    // Client sends initial
    pair.drive_client();
    // Server sends first flight, gets blocked on anti-amplification
    pair.drive_server();
    // Client acks...
    pair.drive_client();
    // ...but it's lost, so the server doesn't get anti-amplification credit from it
    pair.server.inbound.clear();
    // Client sends an anti-deadlock probe, and the handshake completes as usual.
    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Connected)
    );
}

/// Ensures that the server can respond with 3 initial packets during the handshake
/// before the anti-amplification limit kicks in when MTUs are similar.
#[test]
fn server_can_send_3_initial_packets() {
    let _guard = subscribe();

    let (cert, key) = big_cert_and_key();
    let server = server_config_with_cert(cert.clone(), key);
    let client = client_config_with_small_hello(Some(cert));
    let mut pair = Pair::new(Arc::default(), server);

    let client_ch = pair.begin_connect(client);
    // Client sends initial
    pair.drive_client();
    // Server sends first flight, gets blocked on anti-amplification
    pair.drive_server();
    // Server should have queued 3 packets at this time
    assert_eq!(pair.client.inbound.len(), 3);

    pair.drive();
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Connected)
    );
}

#[test]
fn alpn_after_hello_retry() {
    const ALPN: &[u8] = b"foo";

    let _guard = subscribe();
    // A server without the group the client sent a key share for asks for a new
    // ClientHello, and picks the protocol only from that one
    let mut provider = default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768];
    let key = PrivatePkcs8KeyDer::from(CERTIFIED_KEY.signing_key.serialize_der());
    let cert = CERTIFIED_KEY.cert.der().clone();
    let mut crypto = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], PrivateKeyDer::from(key))
        .unwrap();
    crypto.alpn_protocols = vec![ALPN.into()];
    let server_config =
        ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(crypto).unwrap()));

    let mut pair = Pair::new(Arc::new(EndpointConfig::default()), server_config);
    let client_config = ClientConfig::new(Arc::new(client_crypto_with_alpn(vec![ALPN.into()])));
    pair.begin_connect(client_config);

    let mut ready = false;
    while pair.step() {
        for conn in pair.server.connections.values_mut() {
            while let Some(event) = conn.poll() {
                if matches!(event, Event::HandshakeDataReady) {
                    let hd = conn
                        .crypto_session()
                        .handshake_data()
                        .unwrap()
                        .downcast::<crypto::rustls::HandshakeData>()
                        .unwrap();
                    assert_eq!(hd.protocol.as_deref(), Some(ALPN));
                    ready = true;
                }
            }
        }
    }
    assert!(ready);
}

/// RFC 9000 section 5.2.1: a client can keep packets that overtook the ones with their keys
#[test]
fn first_datagram_of_server_arrives_last() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let client_ch = pair.begin_connect(client_config());
    pair.drive_client();
    pair.drive_server();
    let server_ch = pair.server.assert_accept();

    assert!(pair.client.inbound.len() > 1);
    pair.client.inbound.rotate_left(1);
    pair.drive_client();

    // Nothing had to be sent again
    assert!(!pair.client_conn_mut(client_ch).is_handshaking());
    pair.drive();
    assert!(!pair.server_conn_mut(server_ch).is_handshaking());
}

/// RFC 9002, section 6.2.2.1: a client whose packets are all acknowledged still has to probe until it
/// knows that the server has validated its address, as the server could be blocked by the
/// anti-amplification limit
#[test]
fn client_probes_when_only_the_hello_is_acknowledged() {
    let _guard = subscribe();
    let mut server = server_config();
    let mut transport = TransportConfig::default();
    // The server repeats its lost flight later than the client probes
    transport.initial_rtt(Duration::from_secs(5));
    server.transport = Arc::new(transport);
    let mut pair = Pair::new(Arc::default(), server);

    pair.begin_connect(client_config());
    pair.drive_client();
    pair.drive_server();
    // The first flight of the server is lost
    pair.client.inbound.clear();
    pair.time = pair.client.next_wakeup().unwrap();
    pair.drive_client();
    pair.drive_server();
    assert!(!pair.client.inbound.is_empty());
    pair.drive_client();

    let probe_in = pair.client.next_wakeup().unwrap() - pair.time;
    assert!(probe_in < Duration::from_secs(10), "{probe_in:?}");
}

/// RFC 9002, section 6.2.2.1: a client with a confirmed handshake and nothing in flight does not probe
#[test]
fn idle_client_does_not_probe_after_the_handshake() {
    let _guard = subscribe();
    let mut endpoint = EndpointConfig::default();
    // Without connection IDs and probes of the MTU, the client sends nothing that needs an
    // acknowledgement
    endpoint.cid_generator(|| Box::new(RandomConnectionIdGenerator::new(0)));
    let mut pair = Pair::new(Arc::new(endpoint), server_config());
    let mut client = client_config();
    let mut transport = TransportConfig::default();
    transport.mtu_discovery_config(None);
    client.transport_config(Arc::new(transport));

    let (client_ch, _) = pair.connect_with(client);
    assert!(!pair.drive_bounded());
    let idle_in = pair.client.next_wakeup().unwrap() - pair.time;
    assert!(idle_in > Duration::from_secs(20), "{idle_in:?}");
    assert!(!pair.client_conn_mut(client_ch).is_closed());
}

#[derive(Debug)]
struct FixedEchKeys(Arc<EchKeys>);

impl ProvidesEchKeys for FixedEchKeys {
    fn ech_keys(&self) -> Option<Arc<EchKeys>> {
        Some(Arc::clone(&self.0))
    }
}

/// Where the handshake packet of a datagram ends, which its header tells in the clear.
fn handshake_packet_end(datagram: BytesMut) -> Option<usize> {
    let mut end = 0;
    let mut rest = Some(datagram);
    while let Some(packets) = rest {
        let parser = FixedLengthConnectionIdParser::new(8);
        let (packet, after) = PartialDecode::new(packets, &parser, &[QUIC_V1], true).unwrap();
        end += packet.data().len();
        if packet.space() == Some(SpaceId::Handshake) {
            return Some(end);
        }
        rest = after;
    }
    None
}

/// RFC 9849 section 6.1.3: the lengths of the handshake packets could tell a hidden name.
#[test]
fn handshake_packets_are_padded_for_a_hidden_name() {
    let _guard = subscribe();
    let suite = DH_KEM_P256_HKDF_SHA256_AES_128;
    let public_name = DnsName::try_from("public.example").unwrap();
    let key = EchKey::generate(7, public_name, 32, &[suite]).unwrap();
    let keys = Arc::new(EchKeys::new(vec![key], vec![]).unwrap());
    // The first handshake packet has padding in any case, as it follows an initial one. So this
    // needs a certificate for two, but one that fits into the anti-amplification limit.
    let names: Vec<_> = iter::once("localhost".to_owned())
        .chain((10..70).map(|n| format!("host-{n}.example")))
        .collect();
    let certified = rcgen::generate_simple_self_signed(names).unwrap();
    let certificate = certified.cert.der();
    let private_key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let provider = Arc::new(default_provider());

    let first_answer = |config: ClientConfig| {
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], private_key.clone_key().into())
            .unwrap();
        server.ech_keys = Some(Arc::new(FixedEchKeys(Arc::clone(&keys))));
        let server: QuicServerConfig = server.try_into().unwrap();
        let mut pair = Pair::new(Arc::default(), ServerConfig::with_crypto(Arc::new(server)));
        let client = pair.begin_connect(config);
        pair.drive_client();
        pair.time += pair.latency;
        pair.drive_server();
        let answer: Vec<_> = pair
            .client
            .inbound
            .iter()
            .filter_map(|(_, _, datagram)| handshake_packet_end(datagram.clone()))
            .collect();
        pair.drive();
        assert!(!pair.client_conn_mut(client).is_handshaking());
        answer
    };

    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let ech = EchConfig::new(keys.config_list(), &[suite]).unwrap();
    let with_ech = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_ech(ech.into())
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let with_ech: QuicClientConfig = with_ech.try_into().unwrap();
    let padded = first_answer(ClientConfig::new(Arc::new(with_ech)));
    assert!(padded.len() > 1, "{padded:?}");
    assert!(padded.iter().all(|end| *end == 1200), "{padded:?}");

    // control: the last packet has the exact length without ECH
    let exact = first_answer(client_config_with_certs(vec![certificate.clone()]));
    assert!(exact.last().is_some_and(|end| *end < 1200), "{exact:?}");
}
