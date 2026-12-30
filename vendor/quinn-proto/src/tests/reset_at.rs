//! Resets that still deliver the start of a stream (draft-ietf-quic-reliable-stream-reset)

use std::collections::VecDeque;

use rand::{RngExt, SeedableRng, rngs::StdRng};

use super::{
    hostile::{close_code, pair_with_ticket},
    *,
};
use crate::cast::from_usize;

const CODE: VarInt = VarInt(7);

fn content(length: usize) -> Vec<u8> {
    (0..length)
        .map(|offset| u8::try_from(offset % 251).unwrap())
        .collect()
}

/// Reads what is there of a stream of the client: the bytes, and `None` for a clean end
fn read(
    pair: &mut Pair,
    server_ch: ConnectionHandle,
    stream: StreamId,
) -> (Vec<u8>, Option<ReadError>) {
    let mut bytes = Vec::new();
    let mut recv = pair.server_recv(server_ch, stream);
    let mut chunks = recv.read().unwrap();
    loop {
        match chunks.next(usize::MAX) {
            Ok(Some(chunk)) => bytes.extend_from_slice(&chunk.bytes),
            Ok(None) => return (bytes, None),
            Err(error) => return (bytes, Some(error)),
        }
    }
}

fn transport_without_support() -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport.reset_stream_at(false);
    Arc::new(transport)
}

/// Draft section 5: the peer gets the data below the reliable size, and then the error.
#[test]
fn start_of_the_stream_is_delivered() {
    let _guard = subscribe();
    let mut pair = Pair::default();
    let (client_ch, server_ch) = pair.connect();
    assert!(pair.client_conn_mut(client_ch).peer_supports_reset_at());
    assert!(pair.server_conn_mut(server_ch).peer_supports_reset_at());
    let stream = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let data = content(10_000);
    pair.client_send(client_ch, stream).write(&data).unwrap();
    pair.client_send(client_ch, stream)
        .reset_at(CODE, 5000)
        .unwrap();
    pair.drive();
    let reset = Some(ReadError::Reset(CODE));
    assert_eq!(
        read(&mut pair, server_ch, stream),
        (data[..5000].to_vec(), reset)
    );
    let conn = pair.client_conn_mut(client_ch);
    assert_eq!(conn.stats().frame_tx.reset_stream_at, 1);
    assert_eq!(conn.streams().send_streams(), 0);
    let is_finished = std::iter::from_fn(|| conn.poll())
        .any(|event| matches!(event, Event::Stream(StreamEvent::Finished { id }) if id == stream));
    assert!(is_finished);
    assert_eq!(conn.unsettled_stream_data(), (0, 0));
    let conn = pair.server_conn_mut(server_ch);
    assert_eq!(conn.stats().frame_rx.reset_stream_at, 1);
    assert_eq!(conn.unsettled_stream_data(), (0, 0));
}

/// Draft section 3: only a peer that announced support gets the frame.
#[test]
fn peer_without_support() {
    let _guard = subscribe();
    let server = ServerConfig {
        transport: transport_without_support(),
        ..server_config()
    };
    let mut pair = Pair::new(Arc::default(), server);
    let (client_ch, server_ch) = pair.connect();
    assert!(!pair.client_conn_mut(client_ch).peer_supports_reset_at());
    assert!(pair.server_conn_mut(server_ch).peer_supports_reset_at());
    let stream = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let mut send = pair.client_send(client_ch, stream);
    send.write(b"hello").unwrap();
    assert_eq!(send.reset_at(CODE, 5), Err(ResetAtError::Unsupported));
    send.write(b" world").unwrap();
    send.finish().unwrap();
    pair.drive();
    let whole = (b"hello world".to_vec(), None);
    assert_eq!(read(&mut pair, server_ch, stream), whole);
}

/// Draft section 3: a client remembers for its early data whether the server supports it.
#[test]
fn reliable_reset_in_early_data() {
    let _guard = subscribe();
    for sends_retry in [false, true] {
        let (mut pair, config) = pair_with_ticket();
        if sends_retry {
            pair.server.handle_incoming = Box::new(validate_incoming);
        }
        let client_ch = pair.begin_connect(config);
        let conn = pair.client_conn_mut(client_ch);
        assert!(conn.has_0rtt());
        assert!(conn.peer_supports_reset_at());
        let stream = conn.streams().open(Dir::Uni).unwrap();
        let data = content(300);
        conn.send_stream(stream).write(&data).unwrap();
        conn.send_stream(stream).reset_at(CODE, 100).unwrap();
        pair.drive();
        let server_ch = pair.server.assert_accept();
        assert!(pair.client_conn_mut(client_ch).accepted_0rtt());
        let expected = (data[..100].to_vec(), Some(ReadError::Reset(CODE)));
        assert_eq!(read(&mut pair, server_ch, stream), expected);
        let conn = pair.client_conn_mut(client_ch);
        assert_eq!(conn.streams().send_streams(), 0);
        assert_eq!(conn.unsettled_stream_data(), (0, 0));
    }
}

/// Early data that the server refuses takes its resets along.
#[test]
fn reliable_reset_in_refused_early_data() {
    let _guard = subscribe();
    let (mut pair, config) = pair_with_ticket();
    let server = ServerConfig {
        // With other keys for tickets
        transport: transport_without_support(),
        ..server_config()
    };
    pair.server
        .endpoint
        .set_server_config(Some(Arc::new(server)));
    let client_ch = pair.begin_connect(config);
    let conn = pair.client_conn_mut(client_ch);
    assert!(conn.peer_supports_reset_at());
    let stream = conn.streams().open(Dir::Uni).unwrap();
    conn.send_stream(stream).write(&content(300)).unwrap();
    conn.send_stream(stream).reset_at(CODE, 100).unwrap();
    pair.drive();
    let server_ch = pair.server.assert_accept();
    let conn = pair.client_conn_mut(client_ch);
    assert!(!conn.accepted_0rtt());
    assert!(!conn.is_closed());
    assert!(!conn.peer_supports_reset_at());
    assert_eq!(conn.unsettled_stream_data(), (0, 0));
    let stats = pair.server_conn_mut(server_ch).stats();
    assert_eq!(stats.frame_rx.reset_stream_at, 0);
}

/// Draft section 3: a server that accepts early data must still support what it announced before.
#[test]
fn server_must_not_withdraw_support() {
    let _guard = subscribe();
    let mut server = server_config();
    let mut pair = Pair::new(Arc::default(), server.clone());
    let config = client_config();
    let (client_ch, server_ch) = pair.connect_with(config.clone());
    let now = pair.time;
    pair.client_conn_mut(client_ch)
        .close(now, VarInt(0), Bytes::new());
    pair.drive();
    pair.client.connections.remove(&client_ch);
    pair.server.connections.remove(&server_ch);
    server.transport = transport_without_support();
    pair.server
        .endpoint
        .set_server_config(Some(Arc::new(server)));
    let client_ch = pair.begin_connect(config);
    assert!(pair.client_conn_mut(client_ch).has_0rtt());
    pair.drive();
    let conn = pair.client_conn_mut(client_ch);
    let code = close_code(conn);
    assert_eq!(code, Some(TransportErrorCode::PROTOCOL_VIOLATION));
}

/// A client that resets its streams without the data that it promised takes no more than the
/// streams that it may open, and none for ever.
#[test]
fn missing_reliable_data_keeps_only_its_stream() {
    let _guard = subscribe();
    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_uni_streams(10_u32.into())
        .max_idle_timeout(Some(Duration::from_secs(5).try_into().unwrap()));
    let server = ServerConfig {
        transport: Arc::new(transport),
        ..server_config()
    };
    for (count, expected) in [
        (10, None),
        (11, Some(TransportErrorCode::STREAM_LIMIT_ERROR)),
    ] {
        let mut pair = Pair::new(Arc::default(), server.clone());
        let (client_ch, server_ch) = pair.connect();
        pair.drive();
        for index in 0..count {
            // The unidirectional streams of the client have the IDs 2, 6, 10 and so on
            let frame = [0x24, index * 4 + 2, 7, 5, 3];
            let now = pair.time;
            let packet =
                pair.client_conn_mut(client_ch)
                    .encode_packet(now, SpaceId::Data, &frame, 40);
            pair.server.inbound.push_back((now, None, packet));
        }
        let (now, client) = (pair.time, pair.client.addr);
        pair.server.drive(now, client);
        let conn = pair.server_conn_mut(server_ch);
        assert_eq!(close_code(conn), expected);
        if expected.is_some() {
            continue;
        }
        assert_eq!(conn.streams().remote_open_streams(Dir::Uni), 10);
        for _ in 0..10 {
            let stream = conn.streams().accept(Dir::Uni).unwrap();
            let mut recv = conn.recv_stream(stream);
            let mut chunks = recv.read().unwrap();
            assert_eq!(chunks.next(usize::MAX), Err(ReadError::Blocked));
        }
        // The client is gone
        while let Some(time) = pair.server.next_wakeup() {
            pair.server.drive(time, client);
            pair.server.outbound.clear();
        }
        let conn = pair.server_conn_mut(server_ch);
        assert_matches!(
            std::iter::from_fn(|| conn.poll()).last(),
            Some(Event::ConnectionLost {
                reason: ConnectionError::TimedOut
            })
        );
    }
}

/// What both applications know about a stream of [`random_networks_deliver_what_was_promised`]
#[derive(Debug)]
struct Stream {
    id: StreamId,
    written: usize,
    is_finished: bool,
    /// The smallest size that the client promised
    reliable_size: Option<u64>,
    /// Whether the server has stopped it
    is_stopped: bool,
    read: Vec<u8>,
    /// How the server saw the stream end
    end: Option<End>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Clean,
    Reset(VarInt),
}

/// Loses, repeats and reorders datagrams
fn disturb(datagrams: &mut VecDeque<(Instant, Option<EcnCodepoint>, BytesMut)>, rng: &mut StdRng) {
    datagrams.retain(|_| !rng.random_bool(0.15));
    for i in 0..datagrams.len() {
        if rng.random_bool(0.15) {
            let repeated = datagrams[i].clone();
            datagrams.push_back(repeated);
        }
    }
    let mut packets: Vec<_> = datagrams.iter_mut().map(|(_, _, packet)| packet).collect();
    for i in 1..packets.len() {
        let j = rng.random_range(0..=i);
        if i != j {
            let (first, second) = packets.split_at_mut(i);
            mem::swap(first[j], second[0]);
        }
    }
}

/// Draft section 5: over a network that loses, repeats and reorders, the reader gets a prefix of
/// what was written that has at least the smallest promised size, and both sides get back all
/// streams, credit and buffers.
#[test]
fn random_networks_deliver_what_was_promised() {
    let _guard = subscribe();
    let mut reliable_ends = 0;
    for seed in 0..100 {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut transport = TransportConfig::default();
        transport
            .receive_window(20_000_u32.into())
            .stream_receive_window(8000_u32.into())
            .max_idle_timeout(None);
        let server = ServerConfig {
            transport: Arc::new(transport),
            ..server_config()
        };
        let mut pair = Pair::new(Arc::default(), server);
        let (client_ch, server_ch) = pair.connect();
        pair.drive();
        let mut streams: Vec<Stream> = Vec::new();
        for round in 0..300 {
            let is_disturbed = round < 150;
            if streams.len() < 12 && rng.random_bool(0.3) {
                let id = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
                streams.push(Stream {
                    id,
                    written: 0,
                    is_finished: false,
                    reliable_size: None,
                    is_stopped: false,
                    read: Vec::new(),
                    end: None,
                });
            }
            for stream in &mut streams {
                use_stream(&mut pair, (client_ch, server_ch), stream, &mut rng, round);
            }
            pair.drive_client();
            if is_disturbed {
                disturb(&mut pair.server.inbound, &mut rng);
            }
            pair.drive_server();
            if is_disturbed {
                disturb(&mut pair.client.inbound, &mut rng);
            }
            pair.time += Duration::from_millis(rng.random_range(0..50));
        }
        pair.drive();
        for stream in &mut streams {
            read_stream(&mut pair, server_ch, stream, usize::MAX);
        }
        pair.drive();

        for stream in &streams {
            let context = format!("seed {seed}: {stream:?}");
            assert_eq!(stream.read, content(stream.read.len()), "{context}");
            match stream.reliable_size {
                _ if stream.is_stopped => {}
                None => {
                    assert_eq!(stream.end, Some(End::Clean), "{context}");
                    assert_eq!(stream.read.len(), stream.written, "{context}");
                }
                Some(size) => {
                    assert!(from_usize(stream.read.len()) >= size, "{context}");
                    if stream.end == Some(End::Clean) {
                        assert!(stream.is_finished, "{context}");
                        assert_eq!(stream.read.len(), stream.written, "{context}");
                    } else {
                        assert_eq!(stream.end, Some(End::Reset(CODE)), "{context}");
                    }
                    reliable_ends += usize::from(size > 0);
                }
            }
        }
        let conn = pair.client_conn_mut(client_ch);
        assert!(!conn.is_closed());
        assert_eq!(conn.streams().send_streams(), 0, "seed {seed}");
        assert_eq!(conn.unsettled_stream_data(), (0, 0), "seed {seed}");
        let conn = pair.server_conn_mut(server_ch);
        assert!(!conn.is_closed());
        assert_eq!(conn.streams().remote_open_streams(Dir::Uni), 0);
        assert_eq!(conn.unsettled_stream_data(), (0, 0), "seed {seed}");
    }
    assert!(reliable_ends > 100, "{reliable_ends}");
}

/// Lets both applications do something with a stream. From round 150 on, they only end it.
fn use_stream(
    pair: &mut Pair,
    (client_ch, server_ch): (ConnectionHandle, ConnectionHandle),
    stream: &mut Stream,
    rng: &mut StdRng,
    round: usize,
) {
    let mut send = pair.client_send(client_ch, stream.id);
    if round >= 150 {
        stream.is_finished |= send.finish().is_ok();
    }
    match rng.random_range(0..40) {
        0..10 if round < 150 => {
            let data = content(stream.written + rng.random_range(1..3000));
            if let Ok(length) = send.write(&data[stream.written..]) {
                stream.written += length;
            }
        }
        10 if round < 150 => stream.is_finished |= send.finish().is_ok(),
        11 | 12 if stream.written > 0 => {
            let size = rng.random_range(0..=from_usize(stream.written));
            if send.reset_at(CODE, size).is_ok() {
                let is_lower = stream.reliable_size.is_none_or(|old| size <= old);
                assert!(is_lower, "{stream:?}");
                stream.reliable_size = Some(size);
            }
        }
        13 if rng.random_bool(0.3) && send.reset(CODE).is_ok() => stream.reliable_size = Some(0),
        14 if rng.random_bool(0.1) => {
            let code = VarInt(9);
            stream.is_stopped |= pair.server_recv(server_ch, stream.id).stop(code).is_ok();
        }
        15..25 => read_stream(pair, server_ch, stream, rng.random_range(1..5000)),
        _ => {}
    }
    // The application has to reset a stream that the peer has stopped, if it has not done so
    let mut send = pair.client_send(client_ch, stream.id);
    if matches!(send.stopped(), Ok(Some(_))) && stream.reliable_size.is_none() {
        let _is_reset_already = send.reset(CODE);
    }
}

/// Lets the server read at most `max` bytes
fn read_stream(pair: &mut Pair, server_ch: ConnectionHandle, stream: &mut Stream, max: usize) {
    if stream.end.is_some() || stream.is_stopped {
        return;
    }
    let mut recv = pair.server_recv(server_ch, stream.id);
    let mut chunks = recv.read().unwrap();
    let mut left = max;
    while left > 0 {
        match chunks.next(left) {
            Ok(Some(chunk)) => {
                left -= chunk.bytes.len();
                stream.read.extend_from_slice(&chunk.bytes);
            }
            Ok(None) => {
                stream.end = Some(End::Clean);
                return;
            }
            Err(ReadError::Blocked) => return,
            Err(ReadError::Reset(code)) => {
                stream.end = Some(End::Reset(code));
                return;
            }
        }
    }
}
