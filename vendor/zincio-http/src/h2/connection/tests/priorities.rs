//! The order of responses (RFC 9218).

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::h2::error::H2Error;

/// A frame of a type that [`FrameWriter`] does not write.
fn raw_frame(kind: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).unwrap().to_be_bytes();
    let mut frame = length[1..].to_vec();
    frame.extend_from_slice(&[kind, 0]);
    frame.extend_from_slice(&stream_id.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn priority_update(stream_id: u32, value: &str) -> Vec<u8> {
    raw_frame(
        0x10,
        0,
        &[&stream_id.to_be_bytes(), value.as_bytes()].concat(),
    )
}

/// The encoded field `priority: <value>`.
fn priority_field(value: &str) -> Vec<u8> {
    let length = u8::try_from(value.len()).unwrap();
    [b"\x00\x08priority", &[length][..], value.as_bytes()].concat()
}

fn decode(wire: &[u8]) -> Result<Option<Frame>, H2Error> {
    let mut decoder = FrameDecoder::new(DEFAULT_MAX_FRAME_SIZE);
    decoder.extend(wire);
    decoder.next_frame()
}

#[test]
fn the_frame_of_an_update() {
    let frame = decode(&priority_update(0x8000_0005, "u=0")).unwrap();
    assert_eq!(
        frame,
        Some(Frame::PriorityUpdate {
            prioritized_stream_id: 5,
            value: Bytes::from_static(b"u=0"),
        })
    );
    let errors = [
        (priority_update(0, "u=0"), Reason::ProtocolError),
        (raw_frame(0x10, 1, &[0, 0, 0, 1]), Reason::ProtocolError),
        (raw_frame(0x10, 0, &[0, 0, 1]), Reason::FrameSizeError),
    ];
    for (wire, reason) in errors {
        assert_eq!(decode(&wire).unwrap_err().reason, reason, "{wire:?}");
    }
}

#[test]
fn the_priorities_of_rfc_7540_are_off() {
    let (reply, _) = run_probe(&client_script(|_, _| {}), ConnectionOptions::default());
    let Some(Frame::Settings { settings, .. }) = reply.first() else {
        panic!("{reply:?}");
    };
    assert!(settings.contains(&Setting { id: 9, value: 1 }));

    let mut wire = Vec::new();
    FrameWriter::new(DEFAULT_MAX_FRAME_SIZE)
        .write_settings(&mut wire, &[Setting { id: 9, value: 2 }]);
    assert_eq!(decode(&wire).unwrap_err().reason, Reason::ProtocolError);
}

/// A connection whose streams each have `length` octets to send.
fn connection_with(
    streams: &[(u32, Priority)],
    length: usize,
) -> Connection<tokio::io::DuplexStream> {
    let (_client, server) = tokio::io::duplex(1);
    let mut conn = Connection::new(server, None);
    conn.conn_window = 1 << 30;
    for &(id, priority) in streams {
        inject_responded_stream(&mut conn, id);
        let entry = conn.streams.get_mut(&id).unwrap();
        entry.send_window = 1 << 30;
        entry.priority = priority;
        entry.queue.add(length);
        entry.pending.push_back(Outgoing::Data {
            data: Bytes::from(vec![0; length]),
            end_stream: false,
        });
    }
    conn
}

/// The streams of the DATA frames that the connection has written.
fn data_streams(conn: &mut Connection<tokio::io::DuplexStream>) -> Vec<u32> {
    decode_frames(&std::mem::take(&mut conn.out))
        .into_iter()
        .map(|frame| match frame {
            Frame::Data { stream_id, .. } => stream_id,
            other => panic!("unexpected {other:?}"),
        })
        .collect()
}

const fn urgent(urgency: u8) -> Priority {
    Priority {
        urgency,
        incremental: false,
    }
}

// Requirement: the connection stops writing after a while, so that more urgent data
// gets in between, and remembers that there is more.
#[test]
fn urgent_data_gets_in_between() {
    let mut conn = connection_with(&[(1, urgent(7)), (3, urgent(5))], 1 << 20);
    conn.drain_outbound();
    assert!(conn.schedule.has_more);
    assert!(conn.out.len() <= OUTPUT_LIMIT + DEFAULT_MAX_FRAME_SIZE + 9);
    assert_eq!(data_streams(&mut conn), [3; 4]);

    conn.handle_priority_update(1, b"u=0");
    conn.send_queued();
    // The last is the turn of the one that waits.
    assert_eq!(data_streams(&mut conn), [1, 1, 1, 3]);

    conn.handle_stream_msg(
        1,
        StreamMsg::Headers {
            parts: Response::builder()
                .header("priority", "u=6")
                .body(())
                .unwrap()
                .into_parts()
                .0,
            end_stream: false,
        },
    );
    conn.out.clear();
    conn.send_queued();
    assert_eq!(data_streams(&mut conn), [3; 4]);
}

#[test]
fn the_end_of_the_data_ends_the_writing() {
    let mut conn = connection_with(&[(1, urgent(3)), (3, urgent(3))], 20_000);
    conn.drain_outbound();
    assert_eq!(data_streams(&mut conn), [1, 1, 3, 3]);
    assert!(!conn.schedule.has_more);
}

// Requirement: when a stream has sent what was queued, its next message goes on
// without a wake-up, because the one for that message is gone.
#[test]
fn messages_behind_sent_data_are_not_forgotten() {
    let mut conn = connection_with(&[(1, urgent(3))], 10);
    let (sender, receiver) = kanal::bounded::<StreamMsg>(1);
    conn.streams.get_mut(&1).unwrap().msg_rx = receiver.to_async();
    sender
        .send(StreamMsg::Trailers {
            trailers: http::HeaderMap::new(),
        })
        .unwrap();
    conn.drain_outbound();
    assert_eq!(data_streams(&mut conn), [1]);
    assert!(conn.schedule.has_more);
    conn.drain_outbound();
    assert!(!conn.schedule.has_more);
    assert_ne!(conn.out.len(), 0);
}

// Requirement: a response that waits for its turn, and not for its client, is not
// reset for that.
#[test]
fn waiting_for_a_turn_is_no_stall() {
    let mut conn = connection_with(&[(1, urgent(0)), (3, urgent(7))], 1 << 20);
    for _ in 0..=STALL_CHECKS {
        conn.reset_stalled_streams();
    }
    assert_eq!(conn.streams.len(), 2);
    conn.conn_window = 0;
    for _ in 0..=STALL_CHECKS {
        conn.reset_stalled_streams();
    }
    assert_eq!(conn.streams.len(), 0);
}

// Requirement: the priorities of requests that have not come are limited like
// requests (RFC 9218 Section 7.1).
#[test]
fn early_priorities_are_limited() {
    let connection = |settings_acked| {
        let mut conn = connection_with(&[(1, urgent(3))], 1);
        conn.highest_stream_id = 1;
        conn.settings_acked = settings_acked;
        conn.opts.max_concurrent_streams = 3;
        for id in [3, 5, 5] {
            conn.handle_priority_update(id, b"u=1");
        }
        assert!(!conn.closing);
        conn.handle_priority_update(7, b"u=1");
        conn
    };
    assert!(connection(true).closing);
    let conn = connection(false);
    assert!(!conn.closing);
    assert_eq!(conn.client_priorities.early.len(), 2);
}

#[test]
fn updates_that_name_no_request() {
    let mut conn = connection_with(&[(5, urgent(3))], 1);
    conn.highest_stream_id = 5;
    // A finished request, and a malformed value.
    conn.handle_priority_update(3, b"u=1");
    conn.handle_priority_update(5, b"u=");
    conn.handle_priority_update(7, b"u=");
    assert!(!conn.closing);
    assert!(conn.client_priorities.early.is_empty());
    assert_eq!(conn.streams[&5].priority, urgent(3));
    conn.handle_priority_update(2, b"u=1");
    assert!(conn.closing);
}

/// How much the first request of [`received_before`] gets.
const LENGTH: usize = 4 << 20;

/// A connection whose window opens for one frame at a time, `frames` times, with a look for
/// stalled streams after each. Returns the streams that sent.
fn with_a_narrow_window(streams: &[(u32, Priority)], frames: usize) -> Vec<u32> {
    let mut conn = connection_with(streams, 1 << 26);
    conn.conn_window = 0;
    let mut sent = Vec::new();
    for _ in 0..frames {
        conn.handle_window_update(0, 1000);
        conn.drain_outbound();
        sent.extend(data_streams(&mut conn));
        conn.reset_stalled_streams();
    }
    assert_eq!(conn.streams.len(), streams.len(), "a stream was reset");
    sent
}

// Requirement: every eighth frame goes to the stream that waits, also if the window opens
// for less than that at once, and waiting for the others is no stall.
#[test]
fn a_narrow_window_is_shared() {
    for count in [2, 3, 4, 6, 7] {
        let mut streams = vec![(1, urgent(0))];
        streams.extend((1..count).map(|index| (index * 2 + 1, urgent(7))));
        let sent = with_a_narrow_window(&streams, 800);
        assert_eq!(sent.len(), 800);
        let urgent = sent.iter().filter(|id| **id == 1).count();
        assert!((700..=720).contains(&urgent), "{urgent} of {count} streams");
    }
}

// Requirement: a request that has ended or was refused does not keep the client from
// sending the priorities of others.
#[test]
fn ended_requests_leave_room_for_early_priorities() {
    let mut conn = connection_with(&[(1, urgent(3)), (3, urgent(3))], 1);
    conn.opts.max_concurrent_streams = 2;
    conn.settings_acked = true;
    conn.highest_stream_id = 3;
    let ended = conn.streams.get_mut(&1).unwrap();
    ended.local_ended = true;
    ended.remote_ended = true;
    conn.handle_priority_update(5, b"u=1");
    assert!(!conn.closing);
    // The request 5 was refused.
    conn.highest_stream_id = 5;
    conn.handle_priority_update(7, b"u=1");
    assert!(!conn.closing);
}

/// Requests [`LENGTH`] octets on stream 1, and half of it on stream 3 once some of them
/// have come. Returns how much of stream 1 came before the end of stream 3.
fn received_before(first: &[u8], second: &[u8], early: &[u8]) -> usize {
    const WINDOW: u32 = 1 << 30;
    let mut opening = CLIENT_PREFACE.to_vec();
    let writer = FrameWriter::new(DEFAULT_MAX_FRAME_SIZE);
    let window = Setting {
        id: 0x04,
        value: WINDOW,
    };
    writer.write_settings(&mut opening, &[window]);
    writer.write_window_update(&mut opening, 0, WINDOW);
    opening.extend_from_slice(early);
    writer.write_headers(&mut opening, 1, true, true, None, &get_block(first));
    let mut request = Vec::new();
    writer.write_headers(&mut request, 3, true, true, None, &get_block(second));

    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async move {
            let (mut client, server) = tokio::io::duplex(1 << 14);
            let length = AtomicUsize::new(LENGTH);
            let _server = zincio::spawn(Connection::new(server, None).handle(
                Arc::new(move |_: Request<Incoming>| {
                    let body = vec![0; length.swap(LENGTH / 2, Ordering::Relaxed)];
                    let body = http_body_util::Full::new(Bytes::from(body));
                    std::future::ready(Ok::<_, std::io::Error>(Response::new(body)))
                }),
                ConnectionOptions::default(),
            ));
            tokio::io::AsyncWriteExt::write_all(&mut client, &opening)
                .await
                .unwrap();
            let mut decoder = FrameDecoder::new(DEFAULT_MAX_FRAME_SIZE);
            let mut request = Some(request);
            let mut buffer = [0; 4096];
            let mut received = 0;
            loop {
                let count = tokio::io::AsyncReadExt::read(&mut client, &mut buffer)
                    .await
                    .unwrap();
                assert_ne!(count, 0, "the connection ended");
                decoder.extend(&buffer[..count]);
                while let Some(frame) = decoder.next_frame().unwrap() {
                    match frame {
                        Frame::Data {
                            stream_id: 1, data, ..
                        } => received += data.len(),
                        Frame::Data {
                            stream_id: 3,
                            end_stream: true,
                            ..
                        } => return received,
                        _ => {}
                    }
                }
                if received > 0
                    && let Some(request) = request.take()
                {
                    tokio::io::AsyncWriteExt::write_all(&mut client, &request)
                        .await
                        .unwrap();
                }
            }
        })
}

// Requirement: a request that comes later overtakes a less urgent one, whose response
// is on its way, and only such a one.
#[test]
fn an_urgent_request_overtakes() {
    let background = priority_field("u=7");
    let default = priority_field("u=3");
    let overtaken = LENGTH / 3;
    let received = received_before(&background, &default, &[]);
    assert!(received < overtaken, "{received}");
    let received = received_before(&default, &background, &[]);
    assert_eq!(received, LENGTH);
    let received = received_before(&default, &default, &[]);
    assert_eq!(received, LENGTH);
    // A client that knows no priorities gets both at once.
    let received = received_before(&[], &[], &[]);
    let half = LENGTH / 3..LENGTH / 4 * 3;
    assert!(half.contains(&received), "{received}");
    // The frame counts more than the header, also before the request.
    let received = received_before(&default, &background, &priority_update(3, "u=0"));
    assert!(received < overtaken, "{received}");
}
