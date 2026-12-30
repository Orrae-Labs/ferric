//! What a peer that breaks the rules, or somebody who only sees or sends packets, can do

use super::*;
use crate::{
    cast::from_usize, cid_queue::CidQueue, coding::BufMutExt as _, crypto::ServerConfig as _,
    packet::SpaceId,
};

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

/// A Version Negotiation packet in answer to `initial`, for a client of version 1
fn version_negotiation(initial: &[u8], versions: &[u8]) -> BytesMut {
    let (dst_cid, src_cid) = connection_ids(initial);
    let mut packet = BytesMut::from([0xc0, 0, 0, 0, 0].as_slice());
    push_id(&mut packet, src_cid);
    push_id(&mut packet, dst_cid);
    packet.extend_from_slice(versions);
    packet
}

/// The destination and the source connection ID of a packet with a long header
fn connection_ids(packet: &[u8]) -> (&[u8], &[u8]) {
    let id_at = |at: usize| &packet[at + 1..=at + usize::from(packet[at])];
    let dst_cid = id_at(5);
    (dst_cid, id_at(6 + dst_cid.len()))
}

fn push_id(packet: &mut BytesMut, id: &[u8]) {
    packet.extend_from_slice(&[u8::try_from(id.len()).unwrap()]);
    packet.extend_from_slice(id);
}

fn retry_packet(dst_cid: &[u8], src_cid: &[u8], rest: &[u8]) -> BytesMut {
    let mut packet = BytesMut::from([0xf0, 0, 0, 0, 1].as_slice());
    push_id(&mut packet, dst_cid);
    push_id(&mut packet, src_cid);
    packet.extend_from_slice(rest);
    packet
}

/// RFC 9000 sections 6.2 and 17.2.5: packets that anybody can send do not count as a sign of the
/// server, so that it can still ask for an address validation.
#[test]
fn unprotected_packets_do_not_hide_retry() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    pair.server.handle_incoming = Box::new(validate_incoming);
    let client_ch = pair.begin_connect(client_config());
    pair.drive_client();
    let initial = pair.server.inbound[0].2.clone();
    let (dst_cid, src_cid) = connection_ids(&initial);
    let (now, server) = (pair.time, pair.server.addr);
    for _ in 0..3 {
        // The version that the client uses is among them
        let packet = version_negotiation(&initial, &[0, 0, 0, 1]);
        deliver(&mut pair.client, now, server, packet);
        let packet = retry_packet(src_cid, dst_cid, &[7; 40]);
        deliver(&mut pair.client, now, server, packet);
    }
    pair.drive();
    let server_ch = pair.server.assert_accept();
    pair.finish_connect(client_ch, server_ch);
}

/// RFC 9000 section 17.2.1: a Version Negotiation packet echoes the connection IDs of the client.
#[test]
fn version_negotiation_needs_connection_ids_of_client() {
    let _guard = subscribe();
    for (is_echo, version) in [(false, [0, 0, 0, 2]), (true, [0, 0, 0, 2])] {
        let mut pair = Pair::default();
        let client_ch = pair.begin_connect(client_config());
        pair.drive_client();
        let mut initial = pair.server.inbound[0].2.clone();
        if !is_echo {
            // The first byte of the connection ID that the client chose for the server
            initial[6] ^= 1;
        }
        let packet = version_negotiation(&initial, &version);
        let (now, server) = (pair.time, pair.server.addr);
        deliver(&mut pair.client, now, server, packet);
        assert_eq!(pair.client_conn_mut(client_ch).is_closed(), is_echo);
    }
}

/// RFC 9000 section 10.1: only packets that were processed restart the idle timeout.
#[test]
fn unprotected_packets_do_not_keep_connection_alive() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let client_ch = pair.begin_connect(client_config());
    pair.drive_client();
    let initial = pair.server.inbound.pop_front().unwrap().2;
    let server = pair.server.addr;
    let start = pair.time;
    for second in (0..120).step_by(5) {
        let packet = version_negotiation(&initial, &[0, 0, 0, 1]);
        let now = start + Duration::from_secs(second);
        deliver(&mut pair.client, now, server, packet);
    }
    assert!(pair.client_conn_mut(client_ch).is_closed());
}

/// RFC 9000 section 17.2.5: only clients process Retry packets, and only during the handshake.
#[test]
fn unexpected_retry_is_discarded() {
    let _guard = subscribe();
    // A Retry for a server that is still in the handshake
    let mut pair = Pair::default();
    let client_ch = pair.begin_connect(client_config());
    pair.drive_client();
    let (now, client) = (pair.time, pair.client.addr);
    pair.server.drive(now, client);
    let server_ch = pair.server.assert_accept();
    let reply = pair.server.outbound[0].1.clone();
    let (_, server_cid) = connection_ids(&reply);
    let packet = retry_packet(server_cid, &[1; 8], &[7; 40]);
    pair.server.inbound.push_back((now, None, packet));
    pair.drive();
    pair.finish_connect(client_ch, server_ch);

    // One whose payload looks like a CONNECTION_CLOSE, for a server that is closing
    pair.server_conn_mut(server_ch)
        .close(now, VarInt(1), Bytes::new());
    pair.server.drive(now, client);
    assert_eq!(drain(&mut pair.server).len(), 1);
    let mut close = vec![0x1c, 0, 0, 0];
    close.resize(40, 0);
    let packet = retry_packet(server_cid, &[1; 8], &close);
    assert_eq!(deliver(&mut pair.server, now, client, packet), []);
    assert_eq!(
        pair.server_conn_mut(server_ch)
            .stats()
            .frame_rx
            .connection_close,
        0
    );
}

/// RFC 9000 section 17.2.5.1: a Retry packet brings another connection ID for the server.
#[test]
fn retry_needs_another_connection_id() {
    let _guard = subscribe();
    for is_same in [true, false] {
        let mut pair = Pair::default();
        pair.begin_connect(client_config());
        pair.drive_client();
        let initial = pair.server.inbound[0].2.clone();
        let (dst_cid, src_cid) = connection_ids(&initial);
        let new_cid = if is_same { dst_cid } else { &[1; 8] };
        let mut packet = retry_packet(src_cid, new_cid, b"token");
        let tag = server_crypto().retry_tag(&ConnectionId::new(dst_cid), &packet);
        packet.extend_from_slice(&tag);
        let (now, server) = (pair.time, pair.server.addr);
        let sent = deliver(&mut pair.client, now, server, packet);
        assert_eq!(sent.is_empty(), is_same);
    }
}

/// Two endpoints of which the client has a session ticket
pub(super) fn pair_with_ticket() -> (Pair, ClientConfig) {
    let mut pair = Pair::default();
    let config = client_config();
    let (client_ch, server_ch) = pair.connect_with(config.clone());
    let now = pair.time;
    pair.client_conn_mut(client_ch)
        .close(now, VarInt(0), Bytes::new());
    pair.drive();
    pair.client.connections.remove(&client_ch);
    pair.server.connections.remove(&server_ch);
    (pair, config)
}

/// An Initial packet that nobody can read, to start a datagram with
fn junk_packet(dst_cid: &[u8]) -> BytesMut {
    let mut packet = BytesMut::from([0xc0, 0, 0, 0, 1].as_slice());
    push_id(&mut packet, dst_cid);
    push_id(&mut packet, &[]);
    // No token, and the length
    packet.extend_from_slice(&[0, 40]);
    packet.extend_from_slice(&[7; 40]);
    packet
}

/// RFC 9287 section 3.1: that a server took packets without the QUIC Bit in an earlier connection
/// does not count without a token from there.
#[test]
fn early_data_has_quic_bit() {
    let _guard = subscribe();
    let (mut pair, config) = pair_with_ticket();
    let client_ch = pair.begin_connect(config);
    let now = pair.time;
    let conn = pair.client_conn_mut(client_ch);
    assert!(conn.has_0rtt());
    for _ in 0..20 {
        let packet = conn.encode_packet(now, SpaceId::Data, PING, SMALL);
        assert_ne!(packet[0] & crate::packet::FIXED_BIT, 0);
    }
}

/// RFC 9001 section 5.6: a client discards 0-RTT packets, also its own ones that come back.
#[test]
fn client_ignores_reflected_early_data() {
    let _guard = subscribe();
    let (mut pair, config) = pair_with_ticket();
    let client_ch = pair.begin_connect(config);
    assert!(pair.client_conn_mut(client_ch).has_0rtt());
    let now = pair.time;
    pair.client.drive(now, pair.server.addr);
    let initial = pair.client.outbound[0].1.clone();
    let (_, client_cid) = connection_ids(&initial);

    // Stream 0 with a request
    let early = pair.client_conn_mut(client_ch).encode_packet(
        now,
        SpaceId::Data,
        &[0x0a, 0, 5, b'h', b'e', b'l', b'l', b'o'],
        SMALL,
    );
    let mut datagram = junk_packet(client_cid);
    datagram.extend_from_slice(&early);
    let stream = pair.client_streams(client_ch).open(Dir::Bi).unwrap();
    deliver(&mut pair.client, now, pair.server.addr, datagram);
    let mut recv = pair.client_recv(client_ch, stream);
    let mut chunks = recv.read().unwrap();
    assert_matches!(chunks.next(usize::MAX), Err(ReadError::Blocked));
}

/// RFC 9000 section 12.2: all packets of a datagram have the connection ID of the first one.
#[test]
fn coalesced_packet_needs_connection_id_of_first() {
    let _guard = subscribe();
    for is_same in [false, true] {
        let mut pair = Pair::default();
        let client_ch = pair.begin_connect(client_config_with_small_hello(None));
        pair.drive_client();
        let now = pair.time;
        let conn = pair.client_conn_mut(client_ch);
        let second = conn.encode_packet(now, SpaceId::Initial, PING, 200);
        let (dst_cid, _) = connection_ids(&second);
        let mut datagram = junk_packet(if is_same { dst_cid } else { &[1; 8] });
        // The server has the connection under both IDs
        datagram.extend_from_slice(&second);
        datagram.resize(1200, 0);
        pair.server.drive(now, pair.client.addr);
        let server_ch = pair.server.assert_accept();
        if !is_same {
            let reply = pair.server.outbound[0].1.clone();
            let (_, server_cid) = connection_ids(&reply);
            datagram[6..14].copy_from_slice(server_cid);
        }
        let before = pair.server_conn_mut(server_ch).stats().frame_rx.ping;
        deliver(&mut pair.server, now, pair.client.addr, datagram);
        let after = pair.server_conn_mut(server_ch).stats().frame_rx.ping;
        assert_eq!(after - before, u64::from(is_same));
    }
}

/// RFC 9000 section 14.1: a server discards Initial packets in small datagrams, also those of a
/// connection that it already has.
#[test]
fn server_discards_small_initial() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let client_ch = pair.begin_connect(client_config());
    pair.drive_client();
    pair.server.drive(pair.time, pair.client.addr);
    let server_ch = pair.server.assert_accept();
    let (now, client) = (pair.time, pair.client.addr);
    for (size, count) in [(1199, 0), (1200, 1)] {
        let packet =
            pair.client_conn_mut(client_ch)
                .encode_packet(now, SpaceId::Initial, PING, size);
        deliver(&mut pair.server, now, client, packet);
        let stats = pair.server_conn_mut(server_ch).stats();
        assert_eq!(stats.frame_rx.ping, count);
    }
}

/// RFC 9001 section 4.9.3: a server discards the 0-RTT keys soon after the first 1-RTT packet,
/// however many follow.
#[test]
fn early_data_keys_do_not_stay() {
    let _guard = subscribe();
    let (mut pair, config) = pair_with_ticket();
    let client_ch = pair.begin_connect(config);
    let now = pair.time;
    let late = pair
        .client_conn_mut(client_ch)
        .encode_packet(now, SpaceId::Data, PING, SMALL);
    pair.latency = Duration::from_millis(10);
    let stream = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    for _ in 0..60 {
        pair.client_send(client_ch, stream).write(b"data").unwrap();
        pair.time += Duration::from_millis(20);
        pair.drive_client();
        pair.drive_server();
    }
    let server_ch = pair.server.assert_accept();
    let before = pair.server_conn_mut(server_ch).stats().frame_rx.ping;
    pair.server.inbound.clear();
    let (now, client) = (pair.time, pair.client.addr);
    deliver(&mut pair.server, now, client, late);
    let after = pair.server_conn_mut(server_ch).stats().frame_rx.ping;
    assert_eq!(after, before);
}

/// RFC 9000 section 8.2.1: a path that was validated with a small datagram is validated again
/// with one of 1200 bytes.
#[test]
fn small_path_validation_is_repeated() {
    let _guard = subscribe();
    for (size, count) in [(SMALL, 2), (1200, 1)] {
        let mut pair = Pair::default();
        let (client_ch, server_ch) = pair.connect();
        pair.drive();
        pair.client.addr = some_address(size);
        let (now, client) = (pair.time, pair.client.addr);
        let packet = pair
            .client_conn_mut(client_ch)
            .encode_packet(now, SpaceId::Data, PING, size);
        pair.server.inbound.push_back((now, None, packet));
        pair.drive();
        let stats = pair.client_conn_mut(client_ch).stats();
        assert_eq!(stats.frame_rx.path_challenge, count);
        assert_eq!(pair.server_conn_mut(server_ch).remote_address(), client);
    }
}

/// RFC 9000 section 10.3.1: a stateless reset counts for the address that is in use, also when
/// the peer seemed to move for a while.
#[test]
fn stateless_reset_after_failed_migration() {
    let _guard = subscribe();
    let mut endpoint_config = EndpointConfig::default();
    endpoint_config.cid_generator(|| Box::new(HashedConnectionIdGenerator::from_key(0)));
    let endpoint_config = Arc::new(endpoint_config);
    let mut pair = Pair::new(endpoint_config.clone(), server_config());
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    let (now, victim) = (pair.time, some_address(1));
    let packet = pair
        .client_conn_mut(client_ch)
        .encode_packet(now, SpaceId::Data, PING, SMALL);
    deliver(&mut pair.server, now, victim, packet);
    assert_eq!(pair.server_conn_mut(server_ch).remote_address(), victim);
    pair.time += Duration::from_secs(5);
    pair.drive();
    let client = pair.client.addr;
    assert_eq!(pair.server_conn_mut(server_ch).remote_address(), client);

    // The client forgets the connection
    pair.client.endpoint = Endpoint::new(endpoint_config, None, true);
    pair.client.connections.clear();
    pair.server_conn_mut(server_ch).ping();
    pair.drive();
    assert!(
        std::iter::from_fn(|| pair.server_conn_mut(server_ch).poll()).any(|event| matches!(
            event,
            Event::ConnectionLost {
                reason: ConnectionError::Reset
            }
        ))
    );
}

/// RFC 9000 section 13.3: `PATH_CHALLENGE` frames are repeated until the answer arrives, also if
/// the peer acknowledged their packet.
#[test]
fn path_challenge_is_repeated() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    let (now, address) = (pair.time, some_address(1));
    let packet = pair
        .client_conn_mut(client_ch)
        .encode_packet(now, SpaceId::Data, PING, 1200);
    deliver(&mut pair.server, now, address, packet);
    let last_number = pair.server_conn_mut(server_ch).last_packet_number();
    let mut acknowledgment = vec![0x02];
    acknowledgment.write_var(last_number);
    acknowledgment.extend([0, 0, 0]);
    let packet =
        pair.client_conn_mut(client_ch)
            .encode_packet(now, SpaceId::Data, &acknowledgment, SMALL);
    deliver(&mut pair.server, now, address, packet);
    let conn = pair.server_conn_mut(server_ch);
    assert_eq!(conn.bytes_in_flight(), 0);
    assert_eq!(conn.stats().frame_tx.path_challenge, 2, "one for each path");
    let time = pair.server.next_wakeup().unwrap();
    pair.server.drive(time, address);
    let conn = pair.server_conn_mut(server_ch);
    assert_eq!(conn.remote_address(), address);
    assert_eq!(conn.stats().frame_tx.path_challenge, 3);
}

/// RFC 9002 section 6.2: what is in flight has a timer, also after the peer seemed to move for a
/// while.
#[test]
fn failed_migration_keeps_loss_detection() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = connected_with_data();
    let (client, victim, now) = (pair.client.addr, some_address(1), pair.time);
    pair.server.drive(now, client);
    let packet = pair
        .client_conn_mut(client_ch)
        .encode_packet(now, SpaceId::Data, PING, SMALL);
    deliver(&mut pair.server, now, victim, packet);
    let conn = pair.server_conn_mut(server_ch);
    while conn.remote_address() == victim {
        let time = conn.poll_timeout().unwrap();
        conn.handle_timeout(time);
    }
    assert_ne!(conn.bytes_in_flight(), 0);
    assert!(conn.has_loss_detection_timer());
}

/// RFC 9002 section 6.2.1: with the end of the handshake, the packets that a server sent before
/// get their timer.
#[test]
fn server_repeats_data_from_before_end_of_handshake() {
    let _guard = subscribe();
    let mut endpoint = EndpointConfig::default();
    // The server has nothing of its own to send in 1-RTT packets then
    endpoint.cid_generator(|| Box::new(RandomConnectionIdGenerator::new(0)));
    let mut pair = Pair::new(Arc::new(endpoint), server_config());
    pair.begin_connect(client_config());
    pair.drive_client();
    let (now, client) = (pair.time, pair.client.addr);
    pair.drive_server();
    let server_ch = pair.server.assert_accept();
    let stream = pair.server_streams(server_ch).open(Dir::Uni).unwrap();
    pair.server_send(server_ch, stream).write(b"data").unwrap();
    pair.server.drive(now, client);
    drain(&mut pair.server);
    pair.drive_client();
    pair.server.drive_incoming(now, client);
    let events = pair.server.conn_events.remove(&server_ch).unwrap();
    let conn = pair.server_conn_mut(server_ch);
    for event in events {
        conn.handle_event(event);
    }
    assert!(!conn.is_handshaking());
    assert_ne!(conn.bytes_in_flight(), 0);
    assert!(conn.has_loss_detection_timer());
}

/// RFC 9002 section 6.2.4: a probe also has data from the other packet number spaces, because the
/// server may already have discarded the keys of the handshake.
#[test]
fn client_probes_with_all_keys() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let mut transport = TransportConfig::default();
    // Its probes would look like those for lost packets
    transport.mtu_discovery_config(None);
    let mut config = client_config();
    config.transport_config(Arc::new(transport));
    let client_ch = pair.begin_connect(config);
    pair.drive_client();
    pair.drive_server();
    pair.drive_client();
    pair.drive_server();
    let server_ch = pair.server.assert_accept();
    assert!(!pair.server_conn_mut(server_ch).is_handshaking());
    // Neither the answer of the server nor the request arrives
    pair.client.inbound.clear();
    let stream = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, stream).write(b"data").unwrap();
    pair.client.drive(pair.time, pair.server.addr);
    drain(&mut pair.client);
    pair.time += Duration::from_secs(1);
    pair.drive_client();
    pair.server.drive(pair.time, pair.client.addr);
    let stats = pair.server_conn_mut(server_ch).stats();
    assert_ne!(stats.frame_rx.immediate_ack, 0);
}

pub(super) fn close_code(conn: &mut Connection) -> Option<TransportErrorCode> {
    std::iter::from_fn(|| conn.poll()).find_map(|event| match event {
        Event::ConnectionLost {
            reason: ConnectionError::TransportError(error),
        } => Some(error.code),
        Event::ConnectionLost {
            reason: ConnectionError::ConnectionClosed(close),
        } => Some(close.error_code),
        Event::HandshakeDataReady
        | Event::Connected
        | Event::ConnectionLost { .. }
        | Event::Stream(_)
        | Event::DatagramReceived
        | Event::DatagramsUnblocked => None,
    })
}

/// RFC 9001 section 6.6: a connection that can't update its keys in time ends at the limit of
/// the AEAD.
#[test]
fn keys_are_not_used_beyond_their_limit() {
    const LIMIT: u64 = 1 << 23;
    let _guard = subscribe();
    for (count, can_update, server_code, client_code) in [
        (LIMIT, true, None, None),
        // The peer still gets a CONNECTION_CLOSE
        (
            LIMIT - 2,
            false,
            None,
            Some(TransportErrorCode::AEAD_LIMIT_REACHED),
        ),
        (
            LIMIT,
            false,
            Some(TransportErrorCode::AEAD_LIMIT_REACHED),
            None,
        ),
    ] {
        let mut endpoint_config = EndpointConfig::default();
        // Without a key update of its own accord
        endpoint_config.rng_seed(Some([1; 32]));
        let mut pair = Pair::new(Arc::new(endpoint_config), server_config());
        let (client_ch, server_ch) = pair.connect();
        pair.drive();
        let conn = pair.server_conn_mut(server_ch);
        if !can_update {
            // There is no second update before the peer has seen the first
            conn.force_key_update();
        }
        conn.set_sent_with_keys(count);
        conn.ping();
        pair.server.drive(pair.time, pair.client.addr);
        for (_, data) in pair.server.outbound.drain(..) {
            let inbound = (pair.time, None, data.as_ref().into());
            pair.client.inbound.push_back(inbound);
        }
        pair.client.drive(pair.time, pair.server.addr);
        assert_eq!(close_code(pair.server_conn_mut(server_ch)), server_code);
        assert_eq!(close_code(pair.client_conn_mut(client_ch)), client_code);
    }
}

/// RFC 9001 section 6.1: no key update before the handshake is confirmed.
#[test]
fn client_updates_keys_after_handshake_done() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let client_ch = pair.begin_connect(client_config());
    pair.drive_client();
    pair.drive_server();
    pair.drive_client();
    let conn = pair.client_conn_mut(client_ch);
    assert!(!conn.is_handshaking());
    conn.force_key_update();
    assert!(!conn.key_phase());
    pair.drive();
    let conn = pair.client_conn_mut(client_ch);
    conn.force_key_update();
    assert!(conn.key_phase());
}

/// RFC 9002 section 6.2.2.1: a client sets the timer until the server has shown that it knows
/// the address of the client, also with 0-RTT packets in flight.
#[test]
fn client_probes_blocked_server() {
    let _guard = subscribe();
    for has_early_data in [false, true] {
        client_probes_server(has_early_data);
    }
}

fn client_probes_server(has_early_data: bool) {
    let (mut pair, config) = pair_with_ticket();
    let client_ch = pair.begin_connect(config);
    if has_early_data {
        let stream = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
        pair.client_send(client_ch, stream).write(b"data").unwrap();
    }
    pair.drive_client();
    let (now, server) = (pair.time, pair.server.addr);
    pair.server.drive(now, pair.client.addr);
    let server_ch = pair.server.assert_accept();
    // Only an ACK of the Initial packets 0 and 1 arrives
    let packet = pair.server_conn_mut(server_ch).encode_packet(
        now,
        SpaceId::Initial,
        &[0x02, 1, 0, 0, 1],
        1200,
    );
    deliver(&mut pair.client, now, server, packet);
    pair.client.drive(now + Duration::from_secs(3), server);
    let sent = drain(&mut pair.client);
    assert!(sent.iter().any(|&(_, size)| size >= 1200));
}

/// RFC 9002 section 6.2.1: no timer for 1-RTT packets before the handshake is confirmed.
#[test]
fn client_does_not_probe_with_1rtt_before_handshake_done() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let client_ch = pair.begin_connect(client_config());
    pair.drive_client();
    pair.drive_server();
    let (now, server) = (pair.time, pair.server.addr);
    pair.client.drive(now, server);
    let conn = pair.client_conn_mut(client_ch);
    assert!(!conn.is_handshaking());
    let stream = conn.streams().open(Dir::Uni).unwrap();
    conn.send_stream(stream).write(b"data").unwrap();
    pair.client.drive(now, server);
    drain(&mut pair.client);
    let mut packets = Vec::new();
    for second in 1..5 {
        pair.client.drive(now + Duration::from_secs(second), server);
        packets.extend(pair.client.outbound.drain(..).map(|(_, data)| data[0]));
    }
    assert_ne!(packets, [] as [u8; 0]);
    // The packets of the handshake have a long header
    assert!(packets.iter().all(|first| first & 0x80 != 0));
}

/// Checks what the server says to a client that sends `payloads` in packets of their own
fn assert_refused(expected: Option<TransportErrorCode>, payloads: &[&[u8]]) {
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    let (now, client) = (pair.time, pair.client.addr);
    for payload in payloads {
        let packet =
            pair.client_conn_mut(client_ch)
                .encode_packet(now, SpaceId::Data, payload, SMALL);
        deliver(&mut pair.server, now, client, packet);
    }
    let code = close_code(pair.server_conn_mut(server_ch));
    assert_eq!(code, expected, "{payloads:?}");
}

/// RFC 9000 section 4.5: data beyond the final size is an error, whichever comes first.
#[test]
fn final_size_below_received_data() {
    const DATA: &[u8] = &[0x0e, 2, 5, 1, b'x'];
    let _guard = subscribe();
    assert_refused(None, &[DATA, &[0x0f, 2, 5, 1, b'x']]);
    assert_refused(
        Some(TransportErrorCode::FINAL_SIZE_ERROR),
        &[DATA, &[0x0f, 2, 0, 1, b'x']],
    );
}

/// RFC 9000 sections 4.5 and 13.3: what comes after a reset has the same final size, and a
/// repeated reset is the same frame.
#[test]
fn frames_after_reset_match_it() {
    const RESET: &[u8] = &[0x04, 2, 7, 5];
    let _guard = subscribe();
    assert_refused(None, &[RESET, RESET, &[0x0e, 2, 4, 1, b'x']]);
    assert_refused(None, &[RESET, &[0x0f, 2, 5, 0]]);
    for (code, frame) in [
        (TransportErrorCode::STREAM_STATE_ERROR, &[0x04, 2, 8, 5][..]),
        (TransportErrorCode::FINAL_SIZE_ERROR, &[0x04, 2, 7, 6]),
        (TransportErrorCode::FINAL_SIZE_ERROR, &[0x0e, 2, 5, 1, b'x']),
        (TransportErrorCode::FINAL_SIZE_ERROR, &[0x0f, 2, 4, 0]),
    ] {
        assert_refused(Some(code), &[RESET, frame]);
    }
}

/// Draft sections 4 and 5.2 of reliable stream resets: which frames end the connection
#[test]
fn reliable_resets_that_are_wrong() {
    const RESET_AT: &[u8] = &[0x24, 2, 7, 5, 3];
    const STOPPED_BY_FIN: &[u8] = &[0x0b, 2, 0];
    let _guard = subscribe();
    assert_refused(
        None,
        &[
            RESET_AT,
            RESET_AT,
            &[0x24, 2, 7, 5, 1],
            &[0x24, 2, 7, 5, 4],
            &[0x04, 2, 7, 5],
        ],
    );
    for (code, frames) in [
        // A reliable size beyond the final one, for a stream that is open, reset or closed
        (
            TransportErrorCode::FRAME_ENCODING_ERROR,
            &[&[0x24, 2, 7, 5, 6][..]][..],
        ),
        (
            TransportErrorCode::FRAME_ENCODING_ERROR,
            &[RESET_AT, &[0x24, 2, 7, 5, 6]],
        ),
        (
            TransportErrorCode::FRAME_ENCODING_ERROR,
            &[STOPPED_BY_FIN, &[0x24, 2, 7, 0, 1]],
        ),
        (
            TransportErrorCode::STREAM_STATE_ERROR,
            &[RESET_AT, &[0x24, 2, 8, 5, 3]],
        ),
        (
            TransportErrorCode::STREAM_STATE_ERROR,
            &[RESET_AT, &[0x04, 2, 8, 5]],
        ),
        (
            TransportErrorCode::FINAL_SIZE_ERROR,
            &[RESET_AT, &[0x24, 2, 7, 6, 3]],
        ),
        (
            TransportErrorCode::FINAL_SIZE_ERROR,
            &[RESET_AT, &[0x0e, 2, 5, 1, b'x']],
        ),
        // 2^30 - 1 bytes are more than the window of a stream
        (
            TransportErrorCode::FLOW_CONTROL_ERROR,
            &[&[0x24, 2, 7, 0xbf, 0xff, 0xff, 0xff, 0]],
        ),
        // The bidirectional stream 1000 of the client, and the streams 0 of the server
        (
            TransportErrorCode::STREAM_LIMIT_ERROR,
            &[&[0x24, 0x4f, 0xa0, 0, 0, 0]],
        ),
        (
            TransportErrorCode::STREAM_STATE_ERROR,
            &[&[0x24, 1, 0, 0, 0]],
        ),
        (
            TransportErrorCode::STREAM_STATE_ERROR,
            &[&[0x24, 3, 0, 0, 0]],
        ),
    ] {
        assert_refused(Some(code), frames);
    }
}

/// Draft section 4 of reliable stream resets: the frame is for 0-RTT and 1-RTT packets only.
#[test]
fn reliable_reset_in_handshake_packets() {
    let _guard = subscribe();
    for space in [SpaceId::Initial, SpaceId::Handshake] {
        let mut pair = Pair::default();
        let client_ch = pair.begin_connect(client_config());
        let client = pair.client.addr;
        pair.drive_client();
        if space == SpaceId::Handshake {
            pair.drive_server();
            pair.client.drive(pair.time, pair.server.addr);
        } else {
            pair.server.drive(pair.time, client);
        }
        let server_ch = pair.server.assert_accept();
        let now = pair.time;
        let packet =
            pair.client_conn_mut(client_ch)
                .encode_packet(now, space, &[0x24, 2, 7, 5, 3], 1200);
        deliver(&mut pair.server, now, client, packet);
        let code = close_code(pair.server_conn_mut(server_ch));
        assert_eq!(
            code,
            Some(TransportErrorCode::PROTOCOL_VIOLATION),
            "{space:?}"
        );
    }
}

/// RFC 9000 sections 4.6, 19.5 and 19.13: frames for streams that can't exist are errors.
#[test]
fn frames_of_streams_that_do_not_exist() {
    const STREAM_DATA_BLOCKED: u8 = 0x15;
    const STOP_SENDING: u8 = 0x05;
    let _guard = subscribe();
    for frame_type in [STREAM_DATA_BLOCKED, STOP_SENDING] {
        assert_refused(None, &[&[frame_type, 0, 0]]);
        // The bidirectional stream 1000 of the client
        assert_refused(
            Some(TransportErrorCode::STREAM_LIMIT_ERROR),
            &[&[frame_type, 0x4f, 0xa0, 0]],
        );
        // The bidirectional stream 0 of the server
        assert_refused(
            Some(TransportErrorCode::STREAM_STATE_ERROR),
            &[&[frame_type, 1, 0]],
        );
    }
}

/// RFC 9000 section 19.16: only connection IDs that were issued can be retired.
#[test]
fn retirement_of_connection_id_that_was_not_issued() {
    let _guard = subscribe();
    assert_refused(None, &[&[0x19, 4]]);
    assert_refused(Some(TransportErrorCode::PROTOCOL_VIOLATION), &[&[0x19, 5]]);
}

/// A client that retires connection IDs and acknowledges nothing does not fill the memory of the
/// server.
#[test]
fn retirements_do_not_queue_connection_ids() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    let (now, client) = (pair.time, pair.client.addr);
    // All but the first, which the packets are sent to
    for sequence in 1..5_000 {
        let mut frame = vec![0x19_u8];
        frame.write_var(sequence);
        let packet =
            pair.client_conn_mut(client_ch)
                .encode_packet(now, SpaceId::Data, &frame, SMALL);
        deliver(&mut pair.server, now, client, packet);
    }
    let conn = pair.server_conn_mut(server_ch);
    assert_eq!(close_code(conn), None);
    let queued = conn.queued_connection_ids();
    assert!(queued <= CidQueue::LEN, "{queued}");
}

/// RFC 9000 section 19.15: a client may repeat `NEW_CONNECTION_ID` frames, also for connection IDs
/// that the server has retired.
#[test]
fn repeated_retired_connection_ids() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    pair.drive();
    let (now, client) = (pair.time, pair.client.addr);
    let retire = [&[0x18, 9, 9, 8][..], &[9; 24]].concat();
    let repeated = [&[0x18, 8, 0, 8][..], &[8; 24]].concat();
    for payload in [retire, repeated.repeat(30), repeated.repeat(30)] {
        let packet =
            pair.client_conn_mut(client_ch)
                .encode_packet(now, SpaceId::Data, &payload, SMALL);
        pair.server.inbound.push_back((now, None, packet));
    }
    pair.server.drive(now, client);
    let conn = pair.server_conn_mut(server_ch);
    assert_eq!(close_code(conn), None);
    // 0 to 5, and 8
    assert_eq!(conn.stats().frame_tx.retire_connection_id, 7);
}

/// RFC 9000 section 19.15: a sequence number stands for one connection ID, and a connection ID
/// has one sequence number. The same frame can come again.
#[test]
fn conflicting_connection_ids() {
    let frame = |sequence: u8, id: u8, token: u8| {
        let mut frame = vec![0x18, sequence, 0, 8];
        frame.extend([id; 8]);
        frame.extend([token; 16]);
        frame
    };
    let _guard = subscribe();
    let retire: &[u8] = &[0x18, 9, 9, 8, 9, 9, 9, 9, 9, 9, 9, 9];
    let retire = [retire, &[9; 16]].concat();
    let first = frame(10, 10, 10);
    let active = frame(9, 9, 9);
    assert_refused(None, &[&retire, &first, &first, &active]);
    for conflict in [
        frame(9, 8, 9),
        frame(10, 8, 10),
        frame(10, 10, 8),
        frame(11, 10, 10),
        frame(11, 9, 9),
    ] {
        assert_refused(
            Some(TransportErrorCode::PROTOCOL_VIOLATION),
            &[&retire, &first, &conflict],
        );
    }
}

/// RFC 9000 section 12.5: which frames a client can send as early data
#[test]
fn frames_in_early_data() {
    const VIOLATION: Option<TransportErrorCode> = Some(TransportErrorCode::PROTOCOL_VIOLATION);
    let _guard = subscribe();
    for (expected, payload) in [
        (None, PING),
        // STREAM and an application's CONNECTION_CLOSE
        (None, &[0x0a, 2, 1, b'x']),
        (None, &[0x1d, 0, 0]),
        // RESET_STREAM_AT
        (None, &[0x24, 2, 7, 5, 3]),
        // ACK, CRYPTO, NEW_TOKEN, RETIRE_CONNECTION_ID, PATH_RESPONSE and HANDSHAKE_DONE
        (VIOLATION, &[0x02, 0, 0, 0, 0]),
        (VIOLATION, &[0x06, 0, 1, 0]),
        (VIOLATION, &[0x07, 1, 0]),
        (VIOLATION, &[0x19, 0]),
        (VIOLATION, &[0x1b, 0, 0, 0, 0, 0, 0, 0, 0]),
        (VIOLATION, &[0x1e]),
    ] {
        let (mut pair, config) = pair_with_ticket();
        let client_ch = pair.begin_connect(config);
        let (now, client) = (pair.time, pair.client.addr);
        pair.drive_client();
        pair.server.drive(now, client);
        let server_ch = pair.server.assert_accept();
        let packet =
            pair.client_conn_mut(client_ch)
                .encode_packet(now, SpaceId::Data, payload, SMALL);
        // A long header, with the type of a 0-RTT packet
        assert_eq!(packet[0] & 0xf0, 0xd0);
        deliver(&mut pair.server, now, client, packet);
        let code = close_code(pair.server_conn_mut(server_ch));
        assert_eq!(code, expected, "{payload:?}");
    }
}

/// RFC 9002 section 7: what is in flight never exceeds the congestion window, probes for a larger
/// MTU included.
#[test]
fn mtu_probe_respects_congestion_window() {
    let _guard = subscribe();
    let mut transport = TransportConfig::default();
    let mut discovery = MtuDiscoveryConfig::default();
    discovery.upper_bound(2000);
    transport
        .max_idle_timeout(None)
        .mtu_discovery_config(Some(discovery));
    let transport = Arc::new(transport);
    let server = ServerConfig {
        transport: transport.clone(),
        ..server_config()
    };
    let mut config = client_config();
    config.transport_config(transport);
    let mut pair = Pair::new(Arc::default(), server);
    let (client_ch, server_ch) = pair.connect_with(config);
    pair.drive();
    // Time for another search
    pair.time += Duration::from_secs(601);
    let (now, client) = (pair.time, pair.client.addr);
    let conn = pair.server_conn_mut(server_ch);
    let probes = conn.stats().path.sent_plpmtud_probes;
    let stream = conn.streams().open(Dir::Uni).unwrap();
    conn.send_stream(stream).write(&vec![0; 100_000]).unwrap();
    let window = conn.congestion_window();
    let mut sent = 0;
    for millisecond in 0..10 {
        pair.server
            .drive(now + Duration::from_millis(millisecond), client);
        sent += bytes_to(client, &drain(&mut pair.server));
    }
    let conn = pair.server_conn_mut(server_ch);
    assert!(sent > 5_000, "{sent}");
    assert!(from_usize(sent) <= window, "{sent} {window}");
    assert_eq!(conn.stats().path.sent_plpmtud_probes, probes);

    // A probe gets the next room, before the data that waits
    pair.latency = Duration::from_millis(10);
    pair.time += Duration::from_millis(10);
    let data = vec![0; 50_000];
    let mut last_probe = now;
    for step in 0..400 {
        if let Ok(mut chunks) = pair.client_recv(client_ch, stream).read() {
            while let Ok(Some(_)) = chunks.next(usize::MAX) {}
        }
        let has_written = pair.server_send(server_ch, stream).write(&data);
        assert_matches!(has_written, Ok(_) | Err(WriteError::Blocked));
        let before = pair.server_conn_mut(server_ch).bytes_in_flight();
        assert!(pair.step());
        let conn = pair.server_conn_mut(server_ch);
        // The window can shrink below what is in flight. The first steps repeat what was lost above,
        // for which the window does not count.
        let limit = conn.stats().path.cwnd.max(before);
        assert!(step < 40 || conn.bytes_in_flight() <= limit);
        // None of the attempts with 1472 bytes, the limit of the client, gets through
        if conn.stats().path.sent_plpmtud_probes < probes + 3 {
            last_probe = pair.time;
        }
    }
    let duration = last_probe - now;
    assert!(duration < Duration::from_millis(400), "{duration:?}");
}

/// RFC 9000 section 7.4.1: when a server refuses early data, the limits that the client remembered
/// don't count any more.
#[test]
fn refused_early_data_resets_limits() {
    let _guard = subscribe();
    let (mut pair, config) = pair_with_ticket();
    let mut transport = TransportConfig::default();
    transport
        .receive_window(1000_u32.into())
        .datagram_receive_buffer_size(None);
    let server = ServerConfig {
        // With other keys for tickets
        transport: Arc::new(transport),
        ..server_config()
    };
    pair.server
        .endpoint
        .set_server_config(Some(Arc::new(server)));
    let client_ch = pair.begin_connect(config);
    let conn = pair.client_conn_mut(client_ch);
    assert!(conn.has_0rtt());
    for _ in 0..200 {
        conn.datagrams()
            .send(Bytes::from_static(&[0; 1000]), false)
            .unwrap();
    }
    pair.drive();
    let conn = pair.client_conn_mut(client_ch);
    assert!(!conn.accepted_0rtt());
    assert_eq!(close_code(conn), None);
    assert_eq!(
        conn.datagrams().send(Bytes::new(), false),
        Err(SendDatagramError::UnsupportedByPeer)
    );
    let stream = conn.streams().open(Dir::Uni).unwrap();
    assert_eq!(conn.send_stream(stream).write(&[0; 5000]), Ok(1000));
}

/// RFC 9000 section 17.2.5.3: after a Retry, the client sends its early data again. That can be
/// a stream that only ends.
#[test]
fn empty_stream_survives_retry() {
    let _guard = subscribe();
    let (mut pair, config) = pair_with_ticket();
    pair.server.handle_incoming = Box::new(|incoming| {
        if incoming.may_retry() {
            IncomingConnectionBehavior::Retry
        } else {
            IncomingConnectionBehavior::Accept
        }
    });
    let client_ch = pair.begin_connect(config);
    let stream = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, stream).finish().unwrap();
    pair.drive();
    let server_ch = pair.server.assert_accept();
    assert_eq!(
        pair.server_streams(server_ch).accept(Dir::Uni),
        Some(stream)
    );
}

/// A close frame with a long code and a long reason fits, and so does a handshake on a path with
/// very large datagrams.
#[test]
fn close_with_large_code() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (_, server_ch) = pair.connect();
    pair.drive();
    let now = pair.time;
    pair.server_conn_mut(server_ch)
        .close(now, VarInt::MAX, Bytes::from_static(&[b'x'; 10_000]));
    pair.server.drive(now, pair.client.addr);
    let mtu = usize::from(pair.server_conn_mut(server_ch).path_mtu());
    let sent = drain(&mut pair.server);
    assert!(sent.iter().all(|&(_, size)| size <= mtu), "{sent:?} {mtu}");
}

#[test]
fn handshake_with_large_datagrams() {
    let _guard = subscribe();
    let mut transport = TransportConfig::default();
    transport.initial_mtu(60_000).min_mtu(60_000);
    let transport = Arc::new(transport);
    let server = ServerConfig {
        transport: transport.clone(),
        ..server_config()
    };
    let mut config = EndpointConfig::default();
    config.max_udp_payload_size(65_000).unwrap();
    let mut pair = Pair::new(Arc::new(config), server);
    pair.mtu = 65_000;
    let mut client = client_config();
    client.transport_config(transport);
    pair.connect_with(client);
}
