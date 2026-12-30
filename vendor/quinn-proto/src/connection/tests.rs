use std::sync::Arc;

use bytes::Bytes;

use super::{Connection, handshake::negotiate_max_idle_timeout, loss::ack_delay};
use crate::{
    Duration, Endpoint, EndpointConfig, Frame, Instant, Side, TransportErrorCode, VarInt,
    frame::{self, Close},
    packet::{
        FixedLengthConnectionIdParser, Header, InitialHeader, PacketNumber, PartialDecode, SpaceId,
    },
    shared::ConnectionId,
};

#[test]
fn large_initial_token_leaves_room_for_close() {
    let config = crate::tests::util::client_config();
    // With 40 bytes of header overhead, a 16-byte tag, and a 35-byte ACK,
    // a 1084-byte token leaves exactly ConnectionClose::SIZE_BOUND bytes.
    for (token_len, ack_fits) in [
        (1083, true),
        (1084, true),
        (1085, false),
        (1100, false),
        // Exactly enough frame space for CONNECTION_CLOSE alone.
        (1119, false),
    ] {
        config
            .token_store
            .insert("localhost", vec![0; token_len].into());
        let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let now = Instant::now();
        let (_, mut conn) = endpoint
            .connect(
                now,
                config.clone(),
                "[::1]:4433".parse().unwrap(),
                "localhost",
            )
            .unwrap();
        let keys = conn
            .crypto
            .initial_keys(&conn.initial_dst_cid, Side::Server);
        let space = &mut conn.spaces[SpaceId::Initial];
        for pn in (0..32).step_by(2) {
            space.pending_acks.insert_one(pn, now);
            space.dedup.insert(pn);
            space
                .pending_acks
                .packet_received(now, pn, true, &space.dedup);
        }
        conn.close(now, 0u32.into(), Bytes::new());
        let mut buf = Vec::new();
        assert!(conn.poll_transmit(now, 1, &mut buf).is_some());
        assert!(buf.len() <= 1200);
        assert!(!conn.close);

        let (packet, rest) = PartialDecode::new(
            buf.as_slice().into(),
            &FixedLengthConnectionIdParser::new(0),
            crate::DEFAULT_SUPPORTED_VERSIONS,
            false,
        )
        .unwrap();
        assert!(rest.is_none());
        let mut packet = packet.finish(Some(&*keys.header.remote)).unwrap();
        assert_eq!(packet.header_data.len(), 40 + token_len);
        keys.packet
            .remote
            .decrypt(0, &packet.header_data, &mut packet.payload)
            .unwrap();
        let mut frames = frame::Iter::new(packet.payload.freeze())
            .unwrap()
            .map(Result::unwrap)
            .filter(|frame| !matches!(frame, Frame::Padding));
        if ack_fits {
            assert!(
                matches!(frames.next(), Some(Frame::Ack(_))),
                "token {token_len}"
            );
        }
        assert!(
            matches!(
                frames.next(),
                Some(Frame::Close(Close::Connection(frame::ConnectionClose {
                    error_code: TransportErrorCode::APPLICATION_ERROR,
                    ..
                })))
            ),
            "token {token_len}"
        );
        assert!(frames.next().is_none());
    }
}

/// RFC 9000 section 17.2.2: Initial packets of a server have no token.
#[test]
fn client_discards_initial_with_token() {
    let config = crate::tests::util::client_config();
    let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
    let remote = "[::1]:4433".parse().unwrap();
    let (_, mut conn) = endpoint
        .connect(Instant::now(), config, remote, "localhost")
        .unwrap();
    for (number, token) in [(0, &b"token"[..]), (1, b"")] {
        let header = Header::Initial(InitialHeader {
            dst_cid: conn.handshake_cid,
            src_cid: ConnectionId::new(&[1; 8]),
            token: Bytes::from_static(token),
            number: PacketNumber::new(number, 0),
            version: conn.version,
        });
        assert_eq!(conn.discards(&header, Some(number)), !token.is_empty());
    }
}

fn client(now: Instant) -> Connection {
    let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
    let config = crate::tests::util::client_config();
    let remote = "[::1]:4433".parse().unwrap();
    endpoint
        .connect(now, config, remote, "localhost")
        .unwrap()
        .1
}

/// Sends a `PING` in an Initial packet
fn send_ping(conn: &mut Connection, now: Instant) {
    conn.spaces[SpaceId::Initial].ping_pending = true;
    assert!(conn.poll_transmit(now, 1, &mut Vec::new()).is_some());
}

/// Acknowledges the last `count` Initial packets
fn acknowledge(conn: &mut Connection, now: Instant, count: u8, ecn: Option<frame::EcnCounts>) {
    let ack = frame::Ack {
        largest: conn.spaces[SpaceId::Initial].next_packet_number - 1,
        delay: 0,
        additional: vec![count - 1].into(),
        ecn,
    };
    conn.on_ack_received(now, SpaceId::Initial, &ack).unwrap();
}

/// RFC 9002 section 5.1: there is no RTT sample without the time the largest acknowledged
/// packet was sent.
#[test]
fn no_rtt_sample_without_largest_acknowledged_packet() {
    let start = Instant::now();
    let mut conn = client(start);
    send_ping(&mut conn, start);
    let count = u8::try_from(conn.spaces[SpaceId::Initial].next_packet_number).unwrap();
    let rtt = Duration::from_millis(10);
    acknowledge(&mut conn, start + rtt, count, None);
    let later = start + Duration::from_secs(10);
    for _ in 0..2 {
        send_ping(&mut conn, later);
    }
    // As happens to packets with nothing but acknowledgments
    let space = &mut conn.spaces[SpaceId::Initial];
    let largest = space.next_packet_number - 1;
    space.take(largest).unwrap();
    acknowledge(&mut conn, later + rtt, 2, None);
    assert_eq!(conn.path.rtt.conservative(), rtt);
}

/// RFC 9000 section 13.4.2.1: the peer reports ECN for each packet that was sent with it.
#[test]
fn missing_ecn_counts_stop_ecn() {
    for (ect0, is_valid) in [(3, true), (2, false)] {
        let now = Instant::now();
        let mut conn = client(now);
        while conn.spaces[SpaceId::Initial].next_packet_number < 3 {
            send_ping(&mut conn, now);
        }
        let ecn = frame::EcnCounts {
            ect0,
            ..frame::EcnCounts::ZERO
        };
        acknowledge(&mut conn, now, 3, Some(ecn));
        assert_eq!(conn.path.sending_ecn, is_valid, "{ect0}");
    }
}

/// RFC 9002 section 6.2.2: discarding keys resets the backoff.
#[test]
fn discarded_keys_reset_backoff() {
    let now = Instant::now();
    let mut conn = client(now);
    conn.pto_count = 3;
    conn.discard_space(now, SpaceId::Initial);
    assert_eq!(conn.pto_count, 0);
}

/// RFC 9000 section 19.3: the delay is a number of 62 bits, which is then multiplied.
#[test]
fn long_ack_delay() {
    assert_eq!(ack_delay(5, 3), Duration::from_micros(40));
    assert_eq!(ack_delay(1 << 61, 3), Duration::from_micros(u64::MAX));
    assert_eq!(
        ack_delay((1 << 62) - 1, 20),
        Duration::from_micros(u64::MAX)
    );
}

#[test]
fn negotiate_max_idle_timeout_commutative() {
    let test_params = [
        (None, None, None),
        (None, Some(VarInt(0)), None),
        (None, Some(VarInt(2)), Some(Duration::from_millis(2))),
        (Some(VarInt(0)), Some(VarInt(0)), None),
        (
            Some(VarInt(2)),
            Some(VarInt(0)),
            Some(Duration::from_millis(2)),
        ),
        (
            Some(VarInt(1)),
            Some(VarInt(4)),
            Some(Duration::from_millis(1)),
        ),
    ];

    for (left, right, result) in test_params {
        assert_eq!(negotiate_max_idle_timeout(left, right), result);
        assert_eq!(negotiate_max_idle_timeout(right, left), result);
    }
}
