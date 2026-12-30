//! What a peer that breaks the rules, or somebody who only sees or sends packets, can do

use super::*;
use crate::packet::SpaceId;

const PING: &[u8] = &[0x01];
const SMALL: u16 = 40;

fn some_address(port: u16) -> SocketAddr {
    SocketAddr::new(Ipv4Addr::new(198, 51, 100, 7).into(), port)
}

/// Gives `datagram` to `endpoint`, and returns where it then sends datagrams of which size
fn deliver(
    endpoint: &mut TestEndpoint,
    now: Instant,
    from: SocketAddr,
    datagram: BytesMut,
) -> Vec<(SocketAddr, usize)> {
    endpoint.inbound.push_back((now, None, datagram));
    endpoint.drive(now, from);
    drain(endpoint)
}

fn drain(endpoint: &mut TestEndpoint) -> Vec<(SocketAddr, usize)> {
    endpoint
        .outbound
        .drain(..)
        .map(|(transmit, data)| (transmit.destination, data.len()))
        .collect()
}

fn bytes_to(address: SocketAddr, sent: &[(SocketAddr, usize)]) -> usize {
    sent.iter()
        .filter(|(destination, _)| *destination == address)
        .map(|(_, size)| size)
        .sum()
}

/// A connection whose server has much to send
fn connected_with_data() -> (Pair, ConnectionHandle, ConnectionHandle) {
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    let stream = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    pair.server_send(server_ch, stream)
        .write(&vec![0; 100_000])
        .unwrap();
    (pair, client_ch, server_ch)
}

/// RFC 9000 sections 8.1, 8.2.1 and 9.3: an address that is not validated gets at most three
/// times as many bytes as came from it, also from packet loss timers and the search for the MTU.
#[test]
fn migration_does_not_amplify() {
    let _guard = subscribe();
    for size in [SMALL, 100, 300, 500, 1200] {
        let (mut pair, client_ch, _) = connected_with_data();
        let (victim, now) = (some_address(1), pair.time);
        let packet = pair
            .client_conn_mut(client_ch)
            .encode_packet(now, SpaceId::Data, PING, size);
        let received = packet.len();
        let mut sent = deliver(&mut pair.server, now, victim, packet);
        while let Some(time) = pair.server.next_wakeup() {
            if time > now + Duration::from_secs(5) {
                break;
            }
            pair.server.drive(time, victim);
            sent.extend(drain(&mut pair.server));
        }
        let amount = bytes_to(victim, &sent);
        assert!(amount <= 3 * received, "{amount} bytes for {received}");
        if size >= 100 {
            assert!(amount > 0, "no validation of a path with {received} bytes");
        }
    }
}

/// RFC 9000 section 8.1: what arrives from another address does not count for the path.
#[test]
fn other_address_does_not_raise_amplification_limit() {
    let _guard = subscribe();
    let (mut pair, client_ch, _) = connected_with_data();
    let (victim, other) = (some_address(1), some_address(2));
    let now = pair.time;
    let packet = pair
        .client_conn_mut(client_ch)
        .encode_packet(now, SpaceId::Data, PING, SMALL);
    let received = packet.len();
    let mut sent = deliver(&mut pair.server, now, victim, packet);
    for token in 0..5 {
        let probe = pair.client_conn_mut(client_ch).encode_packet(
            now,
            SpaceId::Data,
            &[0x1a, 0, 0, 0, 0, 0, 0, 0, token],
            1200,
        );
        sent.extend(deliver(&mut pair.server, now, other, probe));
    }
    let amount = bytes_to(victim, &sent);
    assert!(amount <= 3 * received, "{amount} bytes for {received}");
}

/// RFC 9000 section 8.2.2: a `PATH_RESPONSE` goes out in a datagram of 1200 bytes, unless that
/// exceeds the amplification limit.
#[test]
fn path_response_does_not_amplify() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, _) = pair.connect();
    pair.drive();
    let now = pair.time;
    for (size, is_expanded) in [(SMALL, false), (1200, true)] {
        let address = some_address(size);
        let probe = pair.client_conn_mut(client_ch).encode_packet(
            now,
            SpaceId::Data,
            &[0x1a, 1, 2, 3, 4, 5, 6, 7, 8],
            size,
        );
        let received = probe.len();
        let sent = deliver(&mut pair.server, now, address, probe);
        let amount = bytes_to(address, &sent);
        assert!(amount > 0);
        assert!(amount <= 3 * received, "{amount} bytes for {received}");
        assert_eq!(amount == 1200, is_expanded);
    }
}

/// RFC 9000 section 8.1: the limit is on the bytes, not on the number of datagrams.
#[test]
fn handshake_does_not_exceed_amplification_limit() {
    let _guard = subscribe();
    let (cert, key) = big_cert_and_key();
    let mut pair = Pair::new(Arc::default(), server_config_with_cert(cert.clone(), key));
    let mut config = client_config_with_small_hello(Some(cert));
    let mut transport = TransportConfig::default();
    transport.min_mtu(1250).initial_mtu(1250);
    config.transport_config(Arc::new(transport));
    pair.begin_connect(config);
    pair.drive_client();
    let received: usize = pair
        .server
        .inbound
        .iter()
        .map(|(_, _, data)| data.len())
        .sum();
    assert_eq!(received, 1250);
    let client = pair.client.addr;
    pair.server.drive(pair.time, client);
    let amount = bytes_to(client, &drain(&mut pair.server));
    assert!(amount >= 2 * received);
    assert!(amount <= 3 * received, "{amount} bytes for {received}");
}
