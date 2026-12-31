#![expect(
    clippy::wildcard_enum_match_arm,
    reason = "each test looks for one case, and fails on or skips every other"
)]

mod priorities;

use super::*;
use crate::h2::codec::Setting;
use crate::h2::error::Reason;
use crate::h2::hpack::{Encoder, Header as HpackHeader};
use crate::h2::stream::{StreamKind, StreamMsg};

/// Runs a connection against a scripted peer over an in-memory
/// duplex stream and collects the server's reply bytes.
///
/// The preface timeout needs the zincio timer, which does not run
/// under a plain tokio test runtime (same pattern as the h1
/// slowloris test), so a zincio runtime is built per call.
#[inline]
fn run_connection(
    preface: &[u8],
    frames: &[u8],
    preface_timeout: Option<Duration>,
    idle_timeout: Option<Duration>,
) -> Vec<u8> {
    run_connection_with(
        preface,
        frames,
        preface_timeout,
        ConnectionOptions {
            idle_timeout,
            ..Default::default()
        },
    )
}

/// Like [`run_connection`], with full control over connection options.
#[inline]
fn run_connection_with(
    preface: &[u8],
    frames: &[u8],
    preface_timeout: Option<Duration>,
    opts: ConnectionOptions,
) -> Vec<u8> {
    let script: Vec<u8> = [preface, frames].concat();
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async move {
            let (client_end, server_end) = tokio::io::duplex(1 << 16);
            let script = script;

            let server = zincio::spawn(async move {
                let conn = Connection::new(server_end, preface_timeout);
                let _ended = conn
                    .handle(
                        Arc::new(|_| {
                            std::future::pending::<Result<Response<Incoming>, std::io::Error>>()
                        }),
                        opts,
                    )
                    .await;
            });

            let mut client = client_end;
            tokio::io::AsyncWriteExt::write_all(&mut client, &script)
                .await
                .expect("write script");
            zincio::time::sleep(Duration::from_millis(50)).await;

            let mut reply = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                // The server answers in one burst and then waits for
                // our EOF; give up after a short idle gap instead of
                // blocking on the half-open duplex.
                let read = zincio::time::timeout(
                    Duration::from_millis(100),
                    tokio::io::AsyncReadExt::read(&mut client, &mut buf),
                )
                .await;
                match read {
                    Ok(Ok(0) | Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => reply.extend_from_slice(&buf[..n]),
                }
            }
            // Close our half so the server sees EOF and exits.
            drop(client);
            zincio::time::timeout(Duration::from_secs(2), server)
                .await
                .expect("server did not finish");
            reply
        })
}

#[inline]
fn decode_frames(wire: &[u8]) -> Vec<Frame> {
    let mut decoder = FrameDecoder::new(DEFAULT_MAX_FRAME_SIZE);
    decoder.extend(wire);
    let mut frames = Vec::new();
    while let Some(frame) = decoder.next_frame().expect("reply decode") {
        frames.push(frame);
    }
    frames
}

#[inline]
fn client_script(writer: impl FnOnce(&mut FrameWriter, &mut Vec<u8>)) -> Vec<u8> {
    let mut script = Vec::new();
    FrameWriter::new(DEFAULT_MAX_FRAME_SIZE).write_settings(&mut script, &[]);
    writer(&mut FrameWriter::new(DEFAULT_MAX_FRAME_SIZE), &mut script);
    script
}

#[test]
fn valid_preface_completes_handshake() {
    let reply = run_connection(
        CLIENT_PREFACE,
        &client_script(|_, _| {}),
        Some(Duration::from_secs(5)),
        None,
    );
    let decoded = decode_frames(&reply);

    // The server's connection preface: its own SETTINGS.
    assert!(matches!(
        decoded.first(),
        Some(Frame::Settings { ack: false, .. })
    ));
    // The client's SETTINGS is acknowledged.
    assert!(
        decoded
            .iter()
            .any(|f| matches!(f, Frame::Settings { ack: true, .. }))
    );
}

#[test]
fn invalid_preface_answers_goaway_protocol_error() {
    let reply = run_connection(
        b"INVALID CONNECTION PREFACE!!",
        &[],
        Some(Duration::from_secs(5)),
        None,
    );
    let decoded = decode_frames(&reply);
    assert_eq!(decoded.len(), 1);
    assert!(matches!(
        &decoded[0],
        Frame::GoAway {
            error_code: 0x01,
            ..
        }
    ));
}

// Requirement: the first frame of the client is a SETTINGS frame, which may be
// empty, and anything else is a PROTOCOL_ERROR of the connection (RFC 9113
// Section 3.4).
#[test]
fn the_first_frame_of_a_client_must_be_its_settings() {
    type Script = fn(&FrameWriter, &mut Vec<u8>);
    let request: Script = |writer, out| {
        writer.write_headers(out, 1, true, true, None, &get_block(&[]));
    };
    let settings: Script = |writer, out| writer.write_settings(out, &[]);
    let settings_ack: Script = |writer, out| writer.write_settings_ack(out);
    let ping: Script = |writer, out| writer.write_ping(out, &[0; 8]);
    let unknown: Script = |_, out| out.extend_from_slice(&[0, 0, 0, 0xfa, 0, 0, 0, 0, 0]);
    let error = Some(Reason::ProtocolError.code());
    for (name, first, expected) in [
        ("SETTINGS", settings, None),
        ("HEADERS", request, error),
        ("acknowledgement", settings_ack, error),
        ("PING", ping, error),
        ("unknown", unknown, error),
    ] {
        let writer = FrameWriter::new(DEFAULT_MAX_FRAME_SIZE);
        let mut script = Vec::new();
        first(&writer, &mut script);
        settings(&writer, &mut script);
        writer.write_headers(&mut script, 3, true, true, None, &get_block(&[]));
        let (decoded, seen) = run_probe(&script, ConnectionOptions::default());
        assert_eq!(goaway_code(&decoded), expected, "{name}: {decoded:?}");
        let served = usize::from(expected.is_none());
        assert_eq!(seen.len(), served, "{name}: requests");
    }
}

#[test]
fn settings_are_applied_and_acked() {
    let reply = run_connection(
        CLIENT_PREFACE,
        &client_script(|writer, script| {
            writer.write_settings(
                script,
                &[
                    Setting {
                        id: 0x01,
                        value: 16_384,
                    },
                    Setting { id: 0x02, value: 0 },
                    Setting {
                        id: 0x04,
                        value: 1_048_576,
                    },
                    Setting {
                        id: 0x05,
                        value: 32_768,
                    },
                    Setting {
                        id: 0x06,
                        value: 65_536,
                    },
                    Setting { id: 0x63, value: 7 }, // unknown: ignored
                ],
            );
        }),
        Some(Duration::from_secs(5)),
        None,
    );
    let decoded = decode_frames(&reply);
    // One ACK per non-ACK SETTINGS frame, in order.
    let acks: Vec<&Frame> = decoded
        .iter()
        .filter(|f| matches!(f, Frame::Settings { ack: true, .. }))
        .collect();
    assert_eq!(acks.len(), 2);
}

#[test]
fn settings_ack_with_payload_is_connection_error() {
    // SETTINGS with the ACK flag and a non-empty payload: the codec
    // rejects it and the connection reports FRAME_SIZE_ERROR.
    // Payload: one Setting { id: 0x04, value: 0 }.
    let bad = [
        0x00, 0x00, 0x06, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
    ];
    let mut frames = client_script(|_, _| {});
    frames.extend_from_slice(&bad);
    let reply = run_connection(CLIENT_PREFACE, &frames, Some(Duration::from_secs(5)), None);
    let decoded = decode_frames(&reply);
    assert!(matches!(
        decoded.last().and_then(|f| match f {
            Frame::GoAway { error_code, .. } => Some(*error_code),
            _ => None,
        }),
        Some(0x06) // FRAME_SIZE_ERROR
    ));
}

#[test]
fn ping_is_echoed() {
    let reply = run_connection(
        CLIENT_PREFACE,
        &client_script(|writer, script| {
            writer.write_ping(script, &[1, 2, 3, 4, 5, 6, 7, 8]);
        }),
        Some(Duration::from_secs(5)),
        None,
    );
    let decoded = decode_frames(&reply);
    assert!(decoded.iter().any(|f| matches!(
        f,
        Frame::Ping { ack: true, payload } if *payload == [1, 2, 3, 4, 5, 6, 7, 8]
    )));
}

#[test]
fn goaway_from_peer_ends_connection() {
    let mut script = client_script(|_, _| {});
    FrameWriter::new(DEFAULT_MAX_FRAME_SIZE).write_goaway(&mut script, 0, 0x00, b"bye");

    let reply = run_connection(CLIENT_PREFACE, &script, Some(Duration::from_secs(5)), None);
    let decoded = decode_frames(&reply);
    // The peer's GOAWAY draws no reply beyond the SETTINGS
    // exchange; the server closes quietly.
    assert!(!decoded.iter().any(|f| matches!(f, Frame::GoAway { .. })));
}

#[test]
fn idle_timeout_closes_connection() {
    // With an idle timeout set, a peer that completes the handshake and
    // then goes silent must be shut down gracefully with a GOAWAY
    // (RFC 9113 Section 9.1).
    let reply = run_connection(
        CLIENT_PREFACE,
        &client_script(|_, _| {}),
        Some(Duration::from_secs(5)),
        Some(Duration::from_millis(30)),
    );
    let decoded = decode_frames(&reply);
    assert!(decoded.iter().any(|f| matches!(f, Frame::GoAway { .. })));
}

#[test]
fn window_update_overflow_is_connection_error() {
    // A WINDOW_UPDATE that pushes the connection window past 2^31-1
    // is a FLOW_CONTROL_ERROR connection error (RFC 9113 6.9.1).
    let (_client, server) = tokio::io::duplex(1 << 16);
    let mut conn = Connection::new(server, Some(Duration::from_secs(5)));
    conn.handle_window_update(0, 0x7fff_ffff);
    let decoded = decode_frames(&conn.out);
    assert!(decoded.iter().any(|f| matches!(
        f,
        Frame::GoAway { error_code, .. } if *error_code == Reason::FlowControlError.code()
    )));
}

#[test]
fn stream_window_update_overflow_is_stream_error() {
    // A WINDOW_UPDATE that overflows a single stream's window is a
    // RST_STREAM with FLOW_CONTROL_ERROR (RFC 9113 6.9.1).
    let (_client, server) = tokio::io::duplex(1 << 16);
    let mut conn = Connection::new(server, Some(Duration::from_secs(5)));
    // Open a stream so it has a flow-control window.
    let (_, msg_rx) = kanal::bounded_async::<StreamMsg>(1);
    conn.streams.insert(
        1,
        StreamEntry::new(msg_rx, Arc::new(SendQueue::new(conn.queued.clone()))),
    );
    conn.handle_window_update(1, 0x7fff_ffff);
    let decoded = decode_frames(&conn.out);
    assert!(decoded.iter().any(|f| matches!(
            f,
            Frame::Reset { stream_id, error_code } if *stream_id == 1 && *error_code == Reason::FlowControlError.code()
        )));
}

/// The last stream of each GOAWAY in `decoded`, which all have `NO_ERROR`.
fn announced_last_streams(decoded: &[Frame]) -> Vec<u32> {
    decoded
        .iter()
        .filter_map(|frame| match frame {
            Frame::GoAway {
                last_stream_id,
                error_code,
                ..
            } => {
                assert_eq!(*error_code, Reason::NoError.code(), "{decoded:?}");
                Some(*last_stream_id)
            }
            _ => None,
        })
        .collect()
}

/// The last stream of a GOAWAY that refuses none (RFC 9113 Section 6.8).
const NO_LAST_STREAM: u32 = 0x7fff_ffff;

// Requirement: a graceful shutdown begins with a GOAWAY that refuses no stream
// and a PING. The answer to the PING ends the time for new streams, and one
// more GOAWAY names the last (RFC 9113 Section 6.8). This test expected two
// equal GOAWAY frames.
#[test]
fn a_graceful_shutdown_announces_itself_before_it_names_the_last_stream() {
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async {
            let (_client, server) = tokio::io::duplex(1 << 16);
            let mut conn = Connection::new(server, Some(Duration::from_secs(5)));
            conn.highest_stream_id = 3;
            // An answer to nothing.
            conn.drain_after_shutdown();
            assert_eq!(conn.out, []);
            conn.begin_graceful_shutdown();
            conn.begin_graceful_shutdown();
            let decoded = decode_frames(&std::mem::take(&mut conn.out));
            assert!(
                matches!(
                    decoded[..],
                    [Frame::GoAway { .. }, Frame::Ping { ack: false, .. }]
                ),
                "{decoded:?}"
            );
            assert_eq!(announced_last_streams(&decoded), [NO_LAST_STREAM]);
            assert!(!conn.opens_no_streams());
            conn.highest_stream_id = 5;
            conn.drain_after_shutdown();
            conn.drain_after_shutdown();
            assert!(conn.opens_no_streams());
            assert_eq!(announced_last_streams(&decode_frames(&conn.out)), [5]);
        });
}

// Requirement: a shutdown does not wait for a client that has sent nothing yet,
// not even the preface.
#[test]
fn a_shutdown_ends_a_connection_without_a_preface() {
    let runtime = zincio::RuntimeBuilder::new().enable_timer(true).build();
    runtime.unwrap().block_on(async {
        let (_client, server) = tokio::io::duplex(1 << 16);
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        let conn = Connection::new(server, None).with_shutdown(shutdown);
        zincio::time::timeout(Duration::from_secs(5), Box::pin(conn.drive()))
            .await
            .expect("the connection still waits for the preface")
            .unwrap();
    });
}

// Requirement: the time for new streams has an end, also for a client that never
// answers the PING, whether the shutdown or the idle timeout began it. A client
// that closes the connection instead causes no error.
#[test]
fn a_shutdown_ends_without_an_answer_to_its_ping() {
    for (idle_timeout, closes) in [
        (None, false),
        (None, true),
        (Some(Duration::from_millis(20)), false),
        (Some(Duration::from_millis(20)), true),
    ] {
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                let (mut client, server) = tokio::io::duplex(1 << 16);
                let token = CancellationToken::new();
                if idle_timeout.is_none() {
                    token.cancel();
                }
                let server = zincio::spawn(
                    Connection::new(server, Some(Duration::from_secs(5)))
                        .with_shutdown(token)
                        .handle(
                            Arc::new(|_| {
                                std::future::pending::<Result<Response<Incoming>, std::io::Error>>()
                            }),
                            ConnectionOptions {
                                idle_timeout,
                                ..Default::default()
                            },
                        ),
                );
                let opening = [CLIENT_PREFACE, &client_script(|_, _| {})].concat();
                tokio::io::AsyncWriteExt::write_all(&mut client, &opening)
                    .await
                    .unwrap();
                if closes {
                    zincio::time::sleep(Duration::from_millis(100)).await;
                } else {
                    let mut reply = Vec::new();
                    zincio::time::timeout(
                        Duration::from_secs(5),
                        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut reply),
                    )
                    .await
                    .expect("the server closes")
                    .unwrap();
                    assert_eq!(
                        announced_last_streams(&decode_frames(&reply)),
                        [NO_LAST_STREAM, 0]
                    );
                }
                drop(client);
                zincio::time::timeout(Duration::from_secs(5), server)
                    .await
                    .expect("the connection ends")
                    .expect("without an error");
            });
    }
}

/// A header block carrying only `:method`: decodes fine but fails
/// request parsing, so the server answers with `RST_STREAM`
/// `PROTOCOL_ERROR` (RFC 9113 Section 8.1.1).
#[inline]
fn malformed_request_block() -> Vec<u8> {
    let mut encoder = Encoder::new(4096);
    let mut block = Vec::new();
    encoder.encode(&[HpackHeader::new(":method", "GET")], &mut block);
    block
}

#[test]
fn local_reset_budget_closes_with_enhance_your_calm() {
    // A peer whose protocol errors would force more RST_STREAM frames
    // than the budget allows must cost the connection: GOAWAY with
    // ENHANCE_YOUR_CALM (RFC 9113 Section 10.5).
    let block = malformed_request_block();
    let script = [client_script(|w, out| {
        for id in [1u32, 3, 5] {
            w.write_headers(out, id, false, true, None, &block);
        }
    })]
    .concat();
    let reply = run_connection_with(
        CLIENT_PREFACE,
        &script,
        Some(Duration::from_secs(5)),
        ConnectionOptions {
            max_local_error_reset_streams: Some(2),
            ..Default::default()
        },
    );
    let decoded = decode_frames(&reply);
    let count = |pred: fn(&Frame) -> bool| decoded.iter().filter(|f| pred(f)).count();
    // Two resets fit the budget; the third error closes the connection.
    assert_eq!(count(|f| matches!(f, Frame::Reset { .. })), 2);
    assert_eq!(
        count(|f| matches!(
            f,
            Frame::GoAway { error_code, .. } if *error_code == Reason::EnhanceYourCalm.code()
        )),
        1,
        "expected ENHANCE_YOUR_CALM GOAWAY, got {decoded:?}"
    );
}

#[test]
fn local_reset_budget_can_be_disabled() {
    // With the budget disabled, protocol errors only ever cost their
    // own streams: one RST_STREAM per error, no GOAWAY.
    let block = malformed_request_block();
    let script = [client_script(|w, out| {
        for id in [1u32, 3, 5, 7] {
            w.write_headers(out, id, false, true, None, &block);
        }
    })]
    .concat();
    let reply = run_connection_with(
        CLIENT_PREFACE,
        &script,
        Some(Duration::from_secs(5)),
        ConnectionOptions {
            max_local_error_reset_streams: None,
            ..Default::default()
        },
    );
    let decoded = decode_frames(&reply);
    assert!(
        decoded.iter().all(|f| !matches!(f, Frame::GoAway { .. })),
        "no GOAWAY expected, got {decoded:?}"
    );
    assert!(matches!(
        decoded.last(),
        Some(Frame::Reset { stream_id: 7, .. })
    ));
}

/// Injects a stream that has no response yet.
#[inline]
fn inject_pending_stream(conn: &mut Connection<tokio::io::DuplexStream>, id: u32) {
    let (_, msg_rx) = kanal::bounded_async::<StreamMsg>(1);
    conn.streams.insert(
        id,
        StreamEntry::new(msg_rx, Arc::new(SendQueue::new(conn.queued.clone()))),
    );
}

#[test]
fn pending_accept_reset_budget_closes_with_enhance_your_calm() {
    // A peer that opens streams and resets them before their request
    // was dispatched churns through the pending-accept budget (RFC
    // 9113 Section 10.5): on exceeding it the connection closes
    // with ENHANCE_YOUR_CALM.
    let (_client, server) = tokio::io::duplex(1 << 16);
    let mut conn = Connection::new(server, Some(Duration::from_secs(5)));
    conn.apply_options(ConnectionOptions {
        max_pending_accept_reset_streams: Some(2),
        ..Default::default()
    });
    for id in [1u32, 3, 5] {
        inject_pending_stream(&mut conn, id);
        conn.handle_reset_frame(id, Reason::Cancel.code());
    }
    let decoded = decode_frames(&conn.out);
    assert!(
        decoded.iter().any(|f| matches!(
            f,
            Frame::GoAway { error_code, .. } if *error_code == Reason::EnhanceYourCalm.code()
        )),
        "expected ENHANCE_YOUR_CALM GOAWAY, got {decoded:?}"
    );
    // The two in-budget resets were handled normally; the third must
    // not have reset anything further.
    assert_eq!(count_resets(&decoded), 0);
}

#[test]
fn pending_accept_reset_budget_can_be_disabled() {
    let (_client, server) = tokio::io::duplex(1 << 16);
    let mut conn = Connection::new(server, Some(Duration::from_secs(5)));
    conn.apply_options(ConnectionOptions {
        max_pending_accept_reset_streams: None,
        ..Default::default()
    });
    for id in [1u32, 3, 5, 7, 9] {
        inject_pending_stream(&mut conn, id);
        conn.handle_reset_frame(id, Reason::Cancel.code());
    }
    let decoded = decode_frames(&conn.out);
    assert!(
        decoded.iter().all(|f| !matches!(f, Frame::GoAway { .. })),
        "no GOAWAY expected, got {decoded:?}"
    );
}

#[inline]
fn count_resets(decoded: &[Frame]) -> usize {
    decoded
        .iter()
        .filter(|f| matches!(f, Frame::Reset { .. }))
        .count()
}

/// A minimal valid GET field block (dispatches instead of resetting).
#[inline]
fn valid_get_block() -> Vec<u8> {
    let mut encoder = Encoder::new(4096);
    let mut block = Vec::new();
    encoder.encode(
        &[
            HpackHeader::new(":method", "GET"),
            HpackHeader::new(":scheme", "http"),
            HpackHeader::new(":path", "/"),
            HpackHeader::new(":authority", "x"),
        ],
        &mut block,
    );
    block
}

/// Injects a stream whose final response already started.
#[inline]
fn inject_responded_stream(conn: &mut Connection<tokio::io::DuplexStream>, id: u32) {
    inject_pending_stream(conn, id);
    if let Some(entry) = conn.streams.get_mut(&id) {
        entry.response_started = true;
    }
}

#[test]
fn rapid_reset_after_dispatch_hits_budget() {
    // CVE-2023-44487: a valid HEADERS (dispatched inline) followed by an
    // immediate RST_STREAM must count toward the reset budget even though
    // the handler already has the request. With a budget of 2, the third
    // HEADERS+RST round must close the connection with ENHANCE_YOUR_CALM.
    let block = valid_get_block();
    let mut script = client_script(|_, _| {});
    {
        let writer = FrameWriter::new(DEFAULT_MAX_FRAME_SIZE);
        for id in [1u32, 3, 5] {
            writer.write_headers(&mut script, id, true, true, None, &block);
            writer.write_reset(&mut script, id, Reason::Cancel.code());
        }
    }
    let reply = run_connection_with(
        CLIENT_PREFACE,
        &script,
        Some(Duration::from_secs(5)),
        ConnectionOptions {
            max_pending_accept_reset_streams: Some(2),
            ..Default::default()
        },
    );
    let decoded = decode_frames(&reply);
    assert!(
        decoded.iter().any(|f| matches!(
            f,
            Frame::GoAway { error_code, .. } if *error_code == Reason::EnhanceYourCalm.code()
        )),
        "expected ENHANCE_YOUR_CALM GOAWAY for rapid reset, got {decoded:?}"
    );
}

#[test]
fn reset_after_response_started_does_not_hit_budget() {
    // Resets after a final response started are ordinary cancellations
    // of in-flight work and must not consume the rapid-reset budget.
    let (_client, server) = tokio::io::duplex(1 << 16);
    let mut conn = Connection::new(server, Some(Duration::from_secs(5)));
    conn.apply_options(ConnectionOptions {
        max_pending_accept_reset_streams: Some(2),
        ..Default::default()
    });
    for id in [1u32, 3, 5, 7, 9] {
        inject_responded_stream(&mut conn, id);
        conn.handle_reset_frame(id, Reason::Cancel.code());
    }
    let decoded = decode_frames(&conn.out);
    assert!(
        decoded.iter().all(|f| !matches!(f, Frame::GoAway { .. })),
        "no GOAWAY expected for post-response resets, got {decoded:?}"
    );
}

#[test]
fn continuation_flood_closes_the_connection() {
    // A peer that opens a header field block (HEADERS without END_HEADERS)
    // and never closes it, streaming CONTINUATION frames forever, is a
    // CONTINUATION flood (CVE-2024-27919). Past `max_continuation_frames`
    // the block is given up undecoded, which RFC 9113 Section 4.3 makes a
    // connection error COMPRESSION_ERROR. This test used to expect that only
    // the stream ends.
    let limit = 3usize;
    let writer = FrameWriter::new(DEFAULT_MAX_FRAME_SIZE);
    let mut script = Vec::new();
    writer.write_settings(&mut script, &[]);
    // HEADERS opens the block (frame #1 of the flood budget).
    writer.write_headers(&mut script, 1, false, false, None, &[0x82]);
    // Two CONTINUATION frames stay within the budget (frames #2, #3).
    for _ in 0..2 {
        writer.write_continuation(&mut script, 1, false, &[0x82]);
    }
    // The third CONTINUATION exceeds the limit.
    writer.write_continuation(&mut script, 1, false, &[0x82]);
    let reply = run_connection_with(
        CLIENT_PREFACE,
        &script,
        Some(Duration::from_secs(5)),
        ConnectionOptions {
            max_continuation_frames: limit,
            ..Default::default()
        },
    );
    let decoded = decode_frames(&reply);
    assert_eq!(
        goaway_code(&decoded),
        Some(Reason::CompressionError.code()),
        "{decoded:?}"
    );
}

#[test]
fn stream_error_callback_reports_malformed_request() {
    // A request that decodes but fails validation is a stream error
    // (RST_STREAM PROTOCOL_ERROR): the callback must observe it with the
    // stream id, while the connection itself stays open.
    let errors: std::sync::Arc<parking_lot::Mutex<Vec<String>>> =
        std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
    let errors_clone = errors.clone();
    let block = malformed_request_block();
    let script: Vec<u8> = [
        CLIENT_PREFACE,
        &client_script(|w, out| {
            w.write_headers(out, 1, false, true, None, &block);
        }),
    ]
    .concat();
    let reply = zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async move {
            let (client_end, server_end) = tokio::io::duplex(1 << 16);
            let server = zincio::spawn(async move {
                let conn = Connection::new(server_end, Some(Duration::from_secs(5)))
                    .with_stream_error_callback(std::sync::Arc::new(
                        move |error: std::io::Error| {
                            errors_clone.lock().push(error.to_string());
                        },
                    ));
                let _ended = conn
                    .handle(
                        Arc::new(|_| {
                            std::future::pending::<Result<Response<Incoming>, std::io::Error>>()
                        }),
                        ConnectionOptions::default(),
                    )
                    .await;
            });

            let mut client = client_end;
            tokio::io::AsyncWriteExt::write_all(&mut client, &script)
                .await
                .expect("write script");
            zincio::time::sleep(Duration::from_millis(50)).await;

            let mut reply = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let read = zincio::time::timeout(
                    Duration::from_millis(100),
                    tokio::io::AsyncReadExt::read(&mut client, &mut buf),
                )
                .await;
                match read {
                    Ok(Ok(0) | Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => reply.extend_from_slice(&buf[..n]),
                }
            }
            drop(client);
            zincio::time::timeout(Duration::from_secs(2), server)
                .await
                .expect("server did not finish");
            reply
        });
    let decoded = decode_frames(&reply);
    assert!(
        decoded
            .iter()
            .any(|f| matches!(f, Frame::Reset { stream_id: 1, .. })),
        "expected RST_STREAM for stream 1, got {decoded:?}"
    );
    let errors = std::mem::take(&mut *errors.lock());
    assert_eq!(errors.len(), 1, "expected one stream error, got {errors:?}");
    assert!(
        errors[0].contains("stream 1"),
        "error must name the stream, got: {}",
        errors[0]
    );
}

#[test]
fn connection_error_is_returned_as_err() {
    // A SETTINGS frame with ACK and a payload is a connection error
    // (FRAME_SIZE_ERROR): handle() must return Err with a clear message
    // instead of silently closing with Ok.
    let bad = [
        0x00, 0x00, 0x06, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
    ];
    let mut frames = client_script(|_, _| {});
    frames.extend_from_slice(&bad);
    let script: Vec<u8> = [CLIENT_PREFACE, &frames].concat();
    let result = zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async move {
            let (client_end, server_end) = tokio::io::duplex(1 << 16);
            let server = zincio::spawn(async move {
                let conn = Connection::new(server_end, Some(Duration::from_secs(5)));
                conn.handle(
                    Arc::new(|_| {
                        std::future::pending::<Result<Response<Incoming>, std::io::Error>>()
                    }),
                    ConnectionOptions::default(),
                )
                .await
            });
            let mut client = client_end;
            tokio::io::AsyncWriteExt::write_all(&mut client, &script)
                .await
                .expect("write script");
            zincio::time::sleep(Duration::from_millis(50)).await;
            drop(client);
            zincio::time::timeout(Duration::from_secs(2), server)
                .await
                .expect("server did not finish")
        });
    let error = result.expect_err("expected a connection error, got Ok");
    assert!(
        error.to_string().contains("HTTP/2 connection error"),
        "got: {error}"
    );
}

#[test]
fn invalid_preface_is_returned_as_err() {
    let script: Vec<u8> = b"INVALID CONNECTION PREFACE!!".to_vec();
    let result = zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async move {
            let (client_end, server_end) = tokio::io::duplex(1 << 16);
            let server = zincio::spawn(async move {
                let conn = Connection::new(server_end, Some(Duration::from_secs(5)));
                conn.handle(
                    Arc::new(|_| {
                        std::future::pending::<Result<Response<Incoming>, std::io::Error>>()
                    }),
                    ConnectionOptions::default(),
                )
                .await
            });
            let mut client = client_end;
            tokio::io::AsyncWriteExt::write_all(&mut client, &script)
                .await
                .expect("write script");
            zincio::time::sleep(Duration::from_millis(50)).await;
            drop(client);
            zincio::time::timeout(Duration::from_secs(2), server)
                .await
                .expect("server did not finish")
        });
    let error = result.expect_err("expected a connection error, got Ok");
    assert!(
        error.to_string().contains("invalid connection preface"),
        "got: {error}"
    );
}

#[test]
fn complete_field_block_within_limit_is_not_reset() {
    // A normally-packed, bounded header block that spans several
    // CONTINUATION frames but stays under the limit must not be reset.
    let limit = 32usize;
    let mut encoder = Encoder::new(4096);
    let mut block = Vec::new();
    let fields = [
        HpackHeader::new(b":method".to_vec(), b"GET".to_vec()),
        HpackHeader::new(b":scheme".to_vec(), b"https".to_vec()),
        HpackHeader::new(b":authority".to_vec(), b"example.com".to_vec()),
        HpackHeader::new(b":path".to_vec(), b"/".to_vec()),
    ];
    encoder.encode(&fields, &mut block);

    let writer = FrameWriter::new(DEFAULT_MAX_FRAME_SIZE);
    let mut script = Vec::new();
    writer.write_settings(&mut script, &[]);
    let capacity = 3;
    let first = &block[..capacity.min(block.len())];
    writer.write_headers(&mut script, 1, false, false, None, first);
    let mut rest = &block[capacity.min(block.len())..];
    while rest.len() > capacity {
        writer.write_continuation(&mut script, 1, false, &rest[..capacity]);
        rest = &rest[capacity..];
    }
    writer.write_continuation(&mut script, 1, true, rest);
    let reply = run_connection_with(
        CLIENT_PREFACE,
        &script,
        Some(Duration::from_secs(5)),
        ConnectionOptions {
            max_continuation_frames: limit,
            ..Default::default()
        },
    );
    let decoded = decode_frames(&reply);
    assert!(
        decoded
            .iter()
            .all(|f| !matches!(f, Frame::Reset { stream_id: 1, .. })),
        "a bounded field block must not be reset, got {decoded:?}"
    );
}

#[test]
fn frames_after_a_peer_goaway_are_answered_before_closing() {
    // RFC 9113 Section 6.8: a GOAWAY stops new streams, not the connection.
    // What came with it is still read and answered, so the connection does
    // not close on unread data (which the kernel turns into a reset).
    let mut script = client_script(|_, _| {});
    let writer = FrameWriter::new(DEFAULT_MAX_FRAME_SIZE);
    writer.write_goaway(&mut script, 0, 0x00, b"bye");
    writer.write_ping(&mut script, b"h2spec  ");

    let reply = run_connection(CLIENT_PREFACE, &script, Some(Duration::from_secs(5)), None);
    let decoded = decode_frames(&reply);
    assert!(
        decoded.iter().any(|f| matches!(
            f,
            Frame::Ping { ack: true, payload } if payload == b"h2spec  "
        )),
        "{decoded:?}"
    );
}

#[test]
fn data_past_the_content_length_is_a_stream_error_at_once() {
    // RFC 9113 Section 8.1.1: the DATA frames must add up to `content-length`.
    // Excess is malformed as soon as it arrives, whether or not the handler
    // still reads the body (it may stop at the declared length).
    let mut encoder = Encoder::new(4096);
    let mut block = Vec::new();
    encoder.encode(
        &[
            HpackHeader::new(":method", "POST"),
            HpackHeader::new(":scheme", "http"),
            HpackHeader::new(":path", "/"),
            HpackHeader::new(":authority", "x"),
            HpackHeader::new("content-length", "4"),
        ],
        &mut block,
    );
    let script = client_script(|writer, out| {
        writer.write_headers(out, 1, false, true, None, &block);
        writer.write_data(out, 1, false, b"test");
        writer.write_data(out, 1, false, b"test");
    });
    let reply = run_connection(CLIENT_PREFACE, &script, Some(Duration::from_secs(5)), None);
    let decoded = decode_frames(&reply);
    assert!(
        decoded.iter().any(|f| matches!(
            f,
            Frame::Reset { stream_id: 1, error_code } if *error_code == Reason::ProtocolError.code()
        )),
        "{decoded:?}"
    );
}

/// The code of the last GOAWAY in `decoded`.
fn goaway_code(decoded: &[Frame]) -> Option<u32> {
    decoded.iter().rev().find_map(|frame| match frame {
        Frame::GoAway { error_code, .. } => Some(*error_code),
        _ => None,
    })
}

#[test]
fn a_frame_over_our_max_frame_size_is_refused_whatever_the_peer_announces() {
    // RFC 9113 Section 4.2: SETTINGS_MAX_FRAME_SIZE limits what the endpoint
    // that sends it receives. The client raises its own to the maximum.
    for (length, expected) in [
        (DEFAULT_MAX_FRAME_SIZE, None),
        (
            DEFAULT_MAX_FRAME_SIZE + 1,
            Some(Reason::FrameSizeError.code()),
        ),
    ] {
        let script = client_script(|writer, out| {
            writer.write_settings(
                out,
                &[Setting {
                    id: 0x05,
                    value: 0x00ff_ffff,
                }],
            );
            // Of an unknown type, so that nothing but its size counts.
            out.extend_from_slice(&u32::try_from(length).unwrap().to_be_bytes()[1..]);
            out.extend_from_slice(&[0xfa, 0, 0, 0, 0, 0]);
            out.resize(out.len() + length, 0);
        });
        let reply = run_connection(CLIENT_PREFACE, &script, Some(Duration::from_secs(5)), None);
        assert_eq!(goaway_code(&decode_frames(&reply)), expected, "{length}");
    }
}

#[test]
fn an_oversized_field_block_closes_the_connection() {
    // RFC 9113 Section 4.3: a field block that is not decoded ends the
    // connection with COMPRESSION_ERROR. The limit is the header list limit
    // (1000 here) plus 256 KiB, over HEADERS and CONTINUATION together.
    let options = ConnectionOptions {
        max_header_list_size: 1000,
        max_continuation_frames: 20,
        ..Default::default()
    };
    let block = vec![0x82; 263_145];
    for (length, expected) in [
        (263_144, None),
        (263_145, Some(Reason::CompressionError.code())),
    ] {
        let script = client_script(|writer, out| {
            writer.write_field_block(out, 1, true, &block[..length]);
        });
        let reply = run_connection_with(
            CLIENT_PREFACE,
            &script,
            Some(Duration::from_secs(5)),
            options,
        );
        assert_eq!(goaway_code(&decode_frames(&reply)), expected, "{length}");
    }
}

// Requirement: a request whose header list is over the limit is answered with
// 431 (RFC 9113 Section 10.5.1), and told to keep its body. Other streams, the
// HPACK state and the connection are not affected.
#[test]
fn a_large_header_list_gets_431() {
    let large = get_block(&vec![0x82; 200_000]);
    let script = client_script(|writer, out| {
        writer.write_field_block(out, 1, false, &get_block(&[]));
        writer.write_field_block(out, 3, true, &large);
        writer.write_field_block(out, 5, false, &large);
        writer.write_field_block(out, 7, true, &get_block(PROBE_LITERAL));
        writer.write_field_block(out, 9, true, &get_block(PROBE_INDEXED));
    });
    let opts = ConnectionOptions {
        max_continuation_frames: 20,
        ..Default::default()
    };
    let (frames, seen) = run_probe(&script, opts);
    assert_eq!(goaway_code(&frames), None);
    let probe = Some("yes".to_owned());
    assert_eq!(seen, [None, probe.clone(), probe]);

    let mut decoder = crate::h2::hpack::Decoder::default();
    let answers: Vec<_> = frames
        .into_iter()
        .filter_map(|frame| match frame {
            Frame::Headers {
                stream_id,
                end_stream,
                block,
                ..
            } => {
                let fields = decoder.decode(&block, &mut 0).unwrap();
                assert!(end_stream && fields[0].value() == b"431", "{fields:?}");
                Some((stream_id, None))
            }
            Frame::Reset {
                stream_id,
                error_code,
            } => Some((stream_id, Some(error_code))),
            _ => None,
        })
        .collect();
    let no_error = Some(Reason::NoError.code());
    assert_eq!(answers, [(3, None), (5, None), (5, no_error)]);
}

#[test]
fn the_header_list_limit_is_announced() {
    let reply = run_connection(
        CLIENT_PREFACE,
        &client_script(|_, _| {}),
        Some(Duration::from_secs(5)),
        None,
    );
    let decoded = decode_frames(&reply);
    let Some(Frame::Settings { settings, .. }) = decoded.first() else {
        panic!("{decoded:?}");
    };
    // RFC 9113 Section 6.5.2: SETTINGS_MAX_HEADER_LIST_SIZE (0x06).
    assert!(
        settings.contains(&Setting {
            id: 0x06,
            value: 16_384
        }),
        "{settings:?}"
    );
}

/// The request `GET /` for `x`, followed by the encoded fields in `rest`.
fn get_block(rest: &[u8]) -> Vec<u8> {
    let mut block = vec![0x82, 0x86, 0x84, 0x01, 0x01, b'x'];
    block.extend_from_slice(rest);
    block
}

/// `x-probe: yes`, which this literal adds to the dynamic table.
const PROBE_LITERAL: &[u8] = b"\x40\x07x-probe\x03yes";
/// The newest entry of the dynamic table.
const PROBE_INDEXED: &[u8] = &[0xbe];

/// Sends `script` and returns the server's frames, and the `x-probe` header of
/// each request that reached the handler. The handler never responds, so that
/// each stream stays open.
fn run_probe(script: &[u8], opts: ConnectionOptions) -> (Vec<Frame>, Vec<Option<String>>) {
    let script = [CLIENT_PREFACE, script].concat();
    let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let handler_seen = seen.clone();
    let reply = zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async move {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let server = zincio::spawn(
                Connection::with_header_timeout(
                    server,
                    Some(Duration::from_secs(5)),
                    Some(Duration::from_millis(50)),
                )
                .handle(
                    Arc::new(move |request: Request<Incoming>| {
                        let probe = request.headers().get("x-probe");
                        handler_seen
                            .lock()
                            .push(probe.map(|value| value.to_str().unwrap().to_owned()));
                        std::future::pending::<Result<Response<Incoming>, std::io::Error>>()
                    }),
                    opts,
                ),
            );
            // The server may close the connection in the middle.
            let _closed = tokio::io::AsyncWriteExt::write_all(&mut client, &script).await;
            let mut reply = Vec::new();
            let read = zincio::time::timeout(
                Duration::from_millis(200),
                tokio::io::AsyncReadExt::read_to_end(&mut client, &mut reply),
            )
            .await;
            drop(client);
            let outcome = zincio::time::timeout(Duration::from_secs(2), server).await;
            assert!(outcome.is_ok(), "server did not finish, read {read:?}");
            reply
        });
    let seen = seen.lock().clone();
    (decode_frames(&reply), seen)
}

#[test]
fn every_field_block_reaches_the_decoder() {
    // RFC 9113 Section 4.3: field blocks change the state of the decoder, so
    // the block of a stream that is refused must be decoded too. The next
    // request refers to the entry that it added.
    type Script = fn(&FrameWriter, &mut Vec<u8>);
    let too_large: Script = |writer, out| {
        let mut fields = b"\x00\x01a\x7f\xa1\x05".to_vec();
        fields.resize(fields.len() + 800, b'a');
        fields.extend_from_slice(PROBE_LITERAL);
        writer.write_headers(out, 1, true, true, None, &get_block(&fields));
    };
    let refused: Script = |writer, out| {
        writer.write_headers(out, 1, true, true, None, &get_block(&[]));
        writer.write_headers(out, 3, true, true, None, &get_block(PROBE_LITERAL));
        writer.write_reset(out, 1, Reason::Cancel.code());
    };
    let half_closed: Script = |writer, out| {
        writer.write_headers(out, 1, true, true, None, &get_block(&[]));
        writer.write_headers(out, 1, true, true, None, PROBE_LITERAL);
    };
    let trailers_after_our_reset: Script = |writer, out| {
        writer.write_headers(out, 1, false, true, None, &[0x82]);
        writer.write_headers(out, 1, true, true, None, PROBE_LITERAL);
    };
    let opts = ConnectionOptions {
        max_concurrent_streams: 1,
        max_header_list_size: 400,
        ..Default::default()
    };
    for (name, script) in [
        ("header list too large", too_large),
        ("stream refused", refused),
        ("stream half-closed", half_closed),
        ("stream closed by us", trailers_after_our_reset),
    ] {
        let script = client_script(|writer, out| {
            script(writer, out);
            writer.write_headers(out, 5, true, true, None, &get_block(PROBE_INDEXED));
        });
        let (decoded, seen) = run_probe(&script, opts);
        assert_eq!(goaway_code(&decoded), None, "{name}: {decoded:?}");
        assert_eq!(
            seen.last(),
            Some(&Some("yes".to_owned())),
            "{name}: {decoded:?}"
        );
    }
}

#[test]
fn a_field_block_that_never_ends_closes_the_connection() {
    // Not decoded, so COMPRESSION_ERROR (RFC 9113 Section 4.3).
    for end_stream in [false, true] {
        let script = client_script(|writer, out| {
            writer.write_headers(out, 1, end_stream, false, None, &[0x82]);
        });
        let (decoded, _) = run_probe(&script, ConnectionOptions::default());
        assert_eq!(
            goaway_code(&decoded),
            Some(Reason::CompressionError.code()),
            "{end_stream}: {decoded:?}"
        );
    }
}

/// Opens stream 1, waits for the first GOAWAY of a graceful shutdown, then sends
/// `after`. Returns the frames that follow and the trailers of stream 1.
fn run_during_shutdown(after: &[u8]) -> (Vec<Frame>, Option<http::HeaderMap>) {
    let opening = [
        CLIENT_PREFACE,
        &client_script(|writer, out| {
            writer.write_headers(out, 1, false, true, None, &get_block(&[]));
        }),
    ]
    .concat();
    let after = after.to_vec();
    let trailers = Arc::new(parking_lot::Mutex::new(None));
    let handler_trailers = trailers.clone();
    let reply = zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async move {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let token = CancellationToken::new();
            let server = zincio::spawn(
                Connection::new(server, Some(Duration::from_secs(5)))
                    .with_shutdown(token.clone())
                    .handle(
                        Arc::new(move |request: Request<Incoming>| {
                            let trailers = handler_trailers.clone();
                            async move {
                                let body =
                                    http_body_util::BodyExt::collect(request.into_body()).await?;
                                if let Some(received) = body.trailers() {
                                    *trailers.lock() = Some(received.clone());
                                }
                                Ok::<_, std::io::Error>(Response::new(Incoming::Empty))
                            }
                        }),
                        ConnectionOptions::default(),
                    ),
            );
            tokio::io::AsyncWriteExt::write_all(&mut client, &opening)
                .await
                .unwrap();
            zincio::time::sleep(Duration::from_millis(30)).await;
            token.cancel();
            zincio::time::sleep(Duration::from_millis(30)).await;
            tokio::io::AsyncWriteExt::write_all(&mut client, &after)
                .await
                .unwrap();
            let mut reply = Vec::new();
            let read = zincio::time::timeout(
                Duration::from_millis(200),
                tokio::io::AsyncReadExt::read_to_end(&mut client, &mut reply),
            )
            .await;
            drop(client);
            let outcome = zincio::time::timeout(Duration::from_secs(2), server).await;
            assert!(outcome.is_ok(), "server did not finish, read {read:?}");
            reply
        });
    let trailers = trailers.lock().take();
    (decode_frames(&reply), trailers)
}

// Requirement: a stream that crosses the first GOAWAY is served. Those after the
// answer to the PING of the shutdown are not (RFC 9113 Section 6.8).
#[test]
fn streams_that_cross_a_shutdown_are_served() {
    let writer = FrameWriter::new(DEFAULT_MAX_FRAME_SIZE);
    let mut after = Vec::new();
    // The answer to another PING.
    writer.write_ping_ack(&mut after, &[0; 8]);
    writer.write_headers(&mut after, 3, true, true, None, &get_block(&[]));
    writer.write_ping_ack(&mut after, &SHUTDOWN_PING);
    writer.write_headers(&mut after, 5, true, true, None, &get_block(&[]));
    writer.write_headers(&mut after, 1, true, true, None, PROBE_LITERAL);

    let (decoded, _) = run_during_shutdown(&after);
    let mut answered: Vec<u32> = decoded
        .iter()
        .filter_map(|frame| match frame {
            Frame::Headers { stream_id, .. } => Some(*stream_id),
            _ => None,
        })
        .collect();
    answered.sort_unstable();
    assert_eq!(answered, [1, 3], "{decoded:?}");
    assert_eq!(announced_last_streams(&decoded), [NO_LAST_STREAM, 3]);
}

#[test]
fn streams_opened_during_a_shutdown_are_decoded_and_ignored() {
    // RFC 9113 Section 6.8: frames on streams above the last id of our GOAWAY
    // are ignored, except that their field blocks change the state of the
    // decoder. The trailers of stream 1 refer to the entry that stream 3 added.
    let writer = FrameWriter::new(DEFAULT_MAX_FRAME_SIZE);
    let mut after = Vec::new();
    writer.write_ping_ack(&mut after, &SHUTDOWN_PING);
    writer.write_headers(&mut after, 3, false, true, None, &get_block(PROBE_LITERAL));
    writer.write_data(&mut after, 3, false, b"late");
    writer.write_window_update(&mut after, 3, 10);
    writer.write_reset(&mut after, 3, Reason::Cancel.code());
    writer.write_headers(&mut after, 1, true, true, None, PROBE_INDEXED);

    let (decoded, trailers) = run_during_shutdown(&after);
    let trailers = trailers.unwrap_or_else(|| panic!("no trailers: {decoded:?}"));
    assert_eq!(trailers.get("x-probe").unwrap(), "yes");
    assert_eq!(announced_last_streams(&decoded), [NO_LAST_STREAM, 1]);
}

#[test]
fn uploads_that_cross_a_shutdown_do_not_end_the_connection() {
    // RFC 9113 Section 6.8: such streams are ignored, but their DATA counts
    // for the window of the connection, and gets its credit back. Stream 1 is
    // accepted, and is answered after more than one window of ignored DATA.
    let writer = FrameWriter::new(DEFAULT_MAX_FRAME_SIZE);
    let mut after = Vec::new();
    writer.write_ping_ack(&mut after, &SHUTDOWN_PING);
    let payload = vec![b'x'; DEFAULT_MAX_FRAME_SIZE];
    for id in (3..).step_by(2).take(40) {
        writer.write_headers(&mut after, id, false, true, None, &get_block(&[]));
        for _ in 0..3 {
            writer.write_data(&mut after, id, false, &payload);
        }
        // Some clients end them, some cancel them, and some do neither.
        match id % 3 {
            0 => writer.write_data(&mut after, id, true, b""),
            1 => writer.write_reset(&mut after, id, Reason::Cancel.code()),
            _ => writer.write_window_update(&mut after, id, 10),
        }
    }
    writer.write_headers(&mut after, 1, true, true, None, PROBE_LITERAL);

    let (decoded, trailers) = run_during_shutdown(&after);
    assert!(trailers.is_some(), "stream 1 is complete: {decoded:?}");
    assert_eq!(goaway_code(&decoded), Some(Reason::NoError.code()));
    assert!(
        decoded
            .iter()
            .any(|frame| matches!(frame, Frame::Headers { stream_id: 1, .. })),
        "{decoded:?}"
    );
    let credit: u32 = decoded
        .iter()
        .filter_map(|frame| match frame {
            Frame::WindowUpdate {
                stream_id: 0,
                increment,
            } => Some(*increment),
            _ => None,
        })
        .sum();
    assert!(credit > 2 << 20, "{credit}");
}

#[test]
fn the_connection_send_window_starts_at_65535() {
    // RFC 9113 Section 6.9.2: neither endpoint's settings change it, only the
    // peer's WINDOW_UPDATE. Our own option is what the peer may send.
    for window in [0, 65_535, 1 << 20] {
        let script = client_script(|writer, out| {
            writer.write_settings(
                out,
                &[Setting {
                    id: 0x04,
                    value: 1 << 20,
                }],
            );
            writer.write_headers(out, 1, true, true, None, &get_block(&[]));
        });
        let script = [CLIENT_PREFACE, &script].concat();
        let reply = zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                let (mut client, server) = tokio::io::duplex(1 << 20);
                let server = zincio::spawn(
                    Connection::new(server, Some(Duration::from_secs(5))).handle(
                        Arc::new(|_: Request<Incoming>| {
                            let body = http_body_util::Full::new(Bytes::from(vec![0; 200_000]));
                            std::future::ready(Ok::<_, std::io::Error>(Response::new(body)))
                        }),
                        ConnectionOptions {
                            initial_connection_window_size: window,
                            ..Default::default()
                        },
                    ),
                );
                tokio::io::AsyncWriteExt::write_all(&mut client, &script)
                    .await
                    .unwrap();
                let mut reply = Vec::new();
                let read = zincio::time::timeout(
                    Duration::from_millis(200),
                    tokio::io::AsyncReadExt::read_to_end(&mut client, &mut reply),
                )
                .await;
                assert!(read.is_err(), "the server waits for the window");
                drop(client);
                let outcome = zincio::time::timeout(Duration::from_secs(2), server).await;
                assert!(outcome.is_ok(), "server did not finish");
                reply
            });
        let mut sent = 0;
        let mut announced = 0;
        for frame in decode_frames(&reply) {
            match frame {
                Frame::Data { data, .. } => sent += data.len(),
                Frame::WindowUpdate {
                    stream_id: 0,
                    increment,
                } => announced += increment,
                _ => {}
            }
        }
        assert_eq!(sent, 65_535, "with a window of {window}");
        assert_eq!(announced, window.saturating_sub(65_535));
    }
}

/// The code of the `RST_STREAM` for `id` in `decoded`.
fn reset_code(decoded: &[Frame], id: u32) -> Option<u32> {
    decoded.iter().find_map(|frame| match frame {
        Frame::Reset {
            stream_id,
            error_code,
        } if *stream_id == id => Some(*error_code),
        _ => None,
    })
}

#[test]
fn data_beyond_a_receive_window_is_a_flow_control_error() {
    // RFC 9113 Section 6.9.1. The handler never reads. The client has
    // acknowledged our SETTINGS, so the stream window is 1000 octets.
    let opts = ConnectionOptions {
        initial_stream_window_size: 1000,
        initial_connection_window_size: 65_535,
        ..Default::default()
    };
    let script = |streams: u32, length: usize, padding: u8| {
        client_script(|writer, out| {
            writer.write_settings_ack(out);
            for id in (1..).step_by(2).take(streams as usize) {
                writer.write_headers(out, id, false, true, None, &get_block(&[]));
                if padding == 0 {
                    writer.write_data(out, id, false, &vec![0; length]);
                } else {
                    let payload = length + 1 + usize::from(padding);
                    out.extend_from_slice(&u32::try_from(payload).unwrap().to_be_bytes()[1..]);
                    out.extend_from_slice(&[0x00, 0x08]);
                    out.extend_from_slice(&id.to_be_bytes());
                    out.push(padding);
                    out.resize(out.len() + length + usize::from(padding), 0);
                }
            }
        })
    };
    let flow_control = Some(Reason::FlowControlError.code());
    for (length, padding, expected) in [
        (1000, 0, None),
        (1001, 0, flow_control),
        (799, 200, None),
        (800, 200, flow_control),
    ] {
        let (decoded, _) = run_probe(&script(1, length, padding), opts);
        assert_eq!(reset_code(&decoded, 1), expected, "{length} + {padding}");
        assert_eq!(goaway_code(&decoded), None, "{length} + {padding}");
    }
    // 65 * 1000 octets fit the window of the connection, 66 * 1000 don't.
    for (streams, expected) in [(65, None), (66, flow_control)] {
        let (decoded, _) = run_probe(&script(streams, 1000, 0), opts);
        assert_eq!(goaway_code(&decoded), expected, "{streams} streams");
    }
}

#[test]
fn a_client_may_use_the_default_window_until_it_acknowledges_ours() {
    // RFC 9113 Section 6.9.2: 65535 octets sent before our SETTINGS arrived
    // are legal, and leave the window negative.
    let opts = ConnectionOptions {
        initial_stream_window_size: 1000,
        ..Default::default()
    };
    let data = [
        vec![0; 16_384],
        vec![0; 16_384],
        vec![0; 16_384],
        vec![0; 16_383],
    ];
    for (extra, expected) in [(false, None), (true, Some(Reason::FlowControlError.code()))] {
        let script = client_script(|writer, out| {
            writer.write_headers(out, 1, false, true, None, &get_block(&[]));
            for data in &data {
                writer.write_data(out, 1, false, data);
            }
            writer.write_settings_ack(out);
            if extra {
                writer.write_data(out, 1, false, b"x");
            }
        });
        let (decoded, _) = run_probe(&script, opts);
        assert_eq!(reset_code(&decoded, 1), expected);
        assert_eq!(goaway_code(&decoded), None);
    }
}

#[test]
fn data_that_nobody_reads_is_credited_to_the_connection() {
    // RFC 9113 Section 6.9.1: DATA on a stream that we closed still counts.
    // Four times the window arrives here, and each octet comes back once.
    let block = malformed_request_block();
    let window = 65_535 * 4;
    let script = client_script(|writer, out| {
        writer.write_headers(out, 1, false, true, None, &block);
        for _ in 0..16 {
            writer.write_data(out, 1, false, &[0; 16_000]);
        }
    });
    let (decoded, _) = run_probe(
        &script,
        ConnectionOptions {
            initial_connection_window_size: window,
            ..Default::default()
        },
    );
    assert_eq!(goaway_code(&decoded), None, "{decoded:?}");
    let credit: u32 = decoded
        .iter()
        .filter_map(|frame| match frame {
            Frame::WindowUpdate {
                stream_id: 0,
                increment,
            } => Some(*increment),
            _ => None,
        })
        .sum();
    let announced = credit - (window - 65_535);
    // The last part waits until it is half of the window.
    assert!(
        announced <= 256_000 && announced > 256_000 - window / 2,
        "{announced}"
    );
}

#[test]
fn the_table_for_our_fields_stays_at_4096_octets() {
    // RFC 7541 Section 4.2: SETTINGS_HEADER_TABLE_SIZE is the most that the
    // encoder may use, not what it has to use.
    for (announced, expected) in [(u32::MAX, 4096), (1000, 1000), (0, 0)] {
        let (_client, server) = tokio::io::duplex(1 << 16);
        let mut conn = Connection::new(server, None);
        conn.apply_peer_settings(&[Setting {
            id: 0x01,
            value: announced,
        }]);
        for i in 0..200 {
            let mut headers = http::HeaderMap::new();
            headers.insert("x-value", format!("{i:0100}").parse().unwrap());
            conn.encode_field_block(1, false, StatusCode::OK, &headers);
        }
        let table = conn.encoder.table();
        assert_eq!(table.max_size(), expected);
        assert!(table.dynamic_len() <= expected / 139, "{announced}");
    }
}

/// Sends `opening`, then a PING every 20 ms for 400 ms, and the answer to that of
/// a shutdown. Returns whether the
/// server closed the connection, and its frames.
fn run_with_pings(opening: &[u8], idle_timeout: Option<Duration>) -> (bool, Vec<Frame>) {
    let opening = [CLIENT_PREFACE, opening].concat();
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async move {
            let (client, server) = tokio::io::duplex(1 << 16);
            let _server = zincio::spawn(
                Connection::new(server, Some(Duration::from_secs(5))).handle(
                    Arc::new(|_: Request<Incoming>| {
                        std::future::pending::<Result<Response<Incoming>, std::io::Error>>()
                    }),
                    ConnectionOptions {
                        idle_timeout,
                        ..Default::default()
                    },
                ),
            );
            let (mut reader, mut writer) = tokio::io::split(client);
            zincio::spawn_detached(async move {
                let mut out = opening;
                for _ in 0..20 {
                    let sent = tokio::io::AsyncWriteExt::write_all(&mut writer, &out).await;
                    if sent.is_err() {
                        return;
                    }
                    out.clear();
                    let writer = FrameWriter::new(DEFAULT_MAX_FRAME_SIZE);
                    writer.write_ping(&mut out, &[0; 8]);
                    writer.write_ping_ack(&mut out, &SHUTDOWN_PING);
                    zincio::time::sleep(Duration::from_millis(20)).await;
                }
                std::future::pending::<()>().await;
            });
            let mut reply = Vec::new();
            let closed = zincio::time::timeout(
                Duration::from_millis(400),
                tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut reply),
            )
            .await
            .is_ok();
            (closed, decode_frames(&reply))
        })
}

#[test]
fn an_unused_connection_closes_and_one_in_use_does_not() {
    let timeout = Some(Duration::from_millis(100));
    let unused = client_script(|_, _| {});
    let (closed, decoded) = run_with_pings(&unused, timeout);
    assert!(closed, "PING does not make it a used one");
    assert_eq!(goaway_code(&decoded), Some(Reason::NoError.code()));

    let waiting = client_script(|writer, out| {
        writer.write_headers(out, 1, true, true, None, &get_block(&[]));
    });
    let (closed, decoded) = run_with_pings(&waiting, timeout);
    assert!(!closed && goaway_code(&decoded).is_none(), "{decoded:?}");

    let (closed, _) = run_with_pings(&unused, None);
    assert!(!closed);
}

#[test]
fn a_client_that_reads_nothing_is_disconnected() {
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async {
            for (reads, expected) in [(false, true), (true, false)] {
                let (mut client, server) = tokio::io::duplex(1024);
                let server = zincio::spawn(
                    Connection::new(server, Some(Duration::from_secs(5))).handle(
                        Arc::new(|_: Request<Incoming>| {
                            let body = http_body_util::Full::new(Bytes::from(vec![0; 60_000]));
                            std::future::ready(Ok::<_, std::io::Error>(Response::new(body)))
                        }),
                        ConnectionOptions {
                            write_timeout: Some(Duration::from_millis(100)),
                            idle_timeout: Some(Duration::from_millis(500)),
                            ..Default::default()
                        },
                    ),
                );
                let script = client_script(|writer, out| {
                    writer.write_headers(out, 1, true, true, None, &get_block(&[]));
                });
                tokio::io::AsyncWriteExt::write_all(&mut client, CLIENT_PREFACE)
                    .await
                    .unwrap();
                tokio::io::AsyncWriteExt::write_all(&mut client, &script)
                    .await
                    .unwrap();
                let mut buf = [0; 512];
                if reads {
                    // Slowly: about 300 ms in total, but always something.
                    while zincio::time::timeout(
                        Duration::from_millis(200),
                        tokio::io::AsyncReadExt::read(&mut client, &mut buf),
                    )
                    .await
                    .is_ok_and(|read| read.is_ok_and(|count| count > 0))
                    {
                        zincio::time::sleep(Duration::from_millis(2)).await;
                    }
                }
                let result = zincio::time::timeout(Duration::from_secs(5), async {
                    if reads {
                        while let Ok(1..) =
                            tokio::io::AsyncReadExt::read(&mut client, &mut buf).await
                        {
                        }
                    }
                    server.await
                })
                .await
                .expect("the connection ends");
                let timed_out = result.is_err_and(|e| e.kind() == std::io::ErrorKind::TimedOut);
                assert_eq!(timed_out, expected, "reads: {reads}");
            }
        });
}

#[test]
fn slow_clients_are_limited_by_default() {
    let options = crate::h2::Http2Options::default();
    assert_eq!(options.idle_timeout, Some(Duration::from_secs(60)));
    assert_eq!(options.write_timeout, Some(Duration::from_secs(60)));
    assert_eq!(options.header_read_timeout, Some(Duration::from_secs(30)));
}

#[test]
fn every_reset_that_the_peer_causes_counts() {
    // RFC 9113 Section 10.5: streams above the concurrency limit, and DATA on
    // finished streams, take a RST_STREAM each.
    let calm = Some(Reason::EnhanceYourCalm.code());
    let opts = |burst| ConnectionOptions {
        max_concurrent_streams: 1,
        max_local_error_reset_streams: Some(burst),
        ..Default::default()
    };
    let refused = client_script(|writer, out| {
        for id in [1, 3, 5, 7] {
            writer.write_headers(out, id, true, true, None, &get_block(&[]));
        }
    });
    let finished = client_script(|writer, out| {
        writer.write_headers(out, 1, true, true, None, &get_block(&[]));
        writer.write_reset(out, 1, Reason::Cancel.code());
        for _ in 0..3 {
            writer.write_data(out, 1, false, b"late");
        }
    });
    for (name, script) in [("refused", refused), ("finished", finished)] {
        let (decoded, _) = run_probe(&script, opts(3));
        assert_eq!(goaway_code(&decoded), None, "{name}: {decoded:?}");
        let (decoded, _) = run_probe(&script, opts(2));
        assert_eq!(goaway_code(&decoded), calm, "{name}: {decoded:?}");
    }
}

#[test]
fn resets_that_the_peer_provokes_count_like_its_own() {
    // The handler runs for a request whose stream we then have to reset.
    let script = client_script(|writer, out| {
        for id in [1, 3, 5] {
            writer.write_headers(out, id, true, true, None, &get_block(&[]));
            writer.write_data(out, id, false, b"after the end");
        }
    });
    for (burst, expected) in [(3, None), (2, Some(Reason::EnhanceYourCalm.code()))] {
        let (decoded, _) = run_probe(
            &script,
            ConnectionOptions {
                max_pending_accept_reset_streams: Some(burst),
                ..Default::default()
            },
        );
        assert_eq!(goaway_code(&decoded), expected, "{decoded:?}");
    }
}

// Requirement: by default, 1000 requests may be cancelled in a burst, as over
// HTTP/3, and a flood ends the connection (RFC 9113 Section 10.5).
#[test]
fn a_burst_of_cancellations_is_allowed_by_default() {
    let (_client, server) = tokio::io::duplex(1 << 16);
    let mut conn = Connection::new(server, None);
    conn.apply_options(ConnectionOptions::default());
    let mut ids = (1..).step_by(2);
    for (count, expected) in [(1000, None), (1000, Some(Reason::EnhanceYourCalm.code()))] {
        for id in ids.by_ref().take(count) {
            inject_pending_stream(&mut conn, id);
            conn.handle_reset_frame(id, Reason::Cancel.code());
        }
        assert_eq!(goaway_code(&decode_frames(&conn.out)), expected);
    }
}

#[test]
fn a_connection_outlives_many_ordinary_cancellations() {
    let (_client, server) = tokio::io::duplex(1 << 16);
    let mut conn = Connection::new(server, None);
    conn.apply_options(ConnectionOptions {
        max_pending_accept_reset_streams: Some(20),
        ..Default::default()
    });
    for id in (1..).step_by(2).take(60) {
        inject_pending_stream(&mut conn, id);
        conn.handle_reset_frame(id, Reason::Cancel.code());
        std::thread::sleep(Duration::from_millis(60));
    }
    assert_eq!(goaway_code(&decode_frames(&conn.out)), None);
}

#[test]
fn empty_data_frames_are_limited() {
    // RFC 9113 Section 10.5 names them: they cost work, and no window limits
    // them. Padding makes no difference.
    let script = |count: usize, padded: bool| {
        client_script(|writer, out| {
            writer.write_headers(out, 1, false, true, None, &get_block(&[]));
            for _ in 0..count {
                if padded {
                    out.extend_from_slice(&[0, 0, 2, 0, 0x08, 0, 0, 0, 1, 1, 0]);
                } else {
                    writer.write_data(out, 1, false, b"");
                }
            }
        })
    };
    let calm = Some(Reason::EnhanceYourCalm.code());
    for padded in [false, true] {
        for (count, expected) in [(1000, None), (2000, calm)] {
            let (decoded, _) = run_probe(&script(count, padded), ConnectionOptions::default());
            assert_eq!(goaway_code(&decoded), expected, "{count} {padded}");
        }
    }
}

// Requirement: frames that no window limits and that do next to nothing are
// limited (RFC 9113 Section 10.5), but not those that go with requests and
// their responses, however many there are.
#[test]
fn frames_without_an_effect_are_limited() {
    type Script = fn(&FrameWriter, &mut Vec<u8>);
    let frames: [(&str, Script); 4] = [
        ("unknown", |_, out| {
            out.extend_from_slice(&[0, 0, 0, 0xfa, 0, 0, 0, 0, 0]);
        }),
        ("priority", |_, out| {
            out.extend_from_slice(&[0, 0, 5, 2, 0, 0, 0, 0, 3, 0, 0, 0, 0, 1]);
        }),
        ("window", |writer, out| {
            writer.write_window_update(out, 0, 1);
        }),
        ("reset", |writer, out| {
            writer.write_reset(out, 1, Reason::Cancel.code());
        }),
    ];
    let calm = Some(Reason::EnhanceYourCalm.code());
    for (name, frame) in frames {
        for (count, expected) in [(10_000, None), (20_000, calm)] {
            let script = client_script(|writer, out| {
                writer.write_headers(out, 1, true, true, None, &get_block(&[]));
                writer.write_reset(out, 1, Reason::Cancel.code());
                for _ in 0..count {
                    frame(writer, out);
                }
            });
            let (decoded, _) = run_probe(&script, ConnectionOptions::default());
            assert_eq!(goaway_code(&decoded), expected, "{name} {count}");
        }
    }
}

#[test]
fn window_updates_for_responses_are_not_limited() {
    let mut conn = responding_connection(1 << 20);
    for _ in 0..30_000 {
        respond(&mut conn, response_data(20, false));
        for stream_id in [0, 1] {
            conn.handle_window_update(stream_id, 20);
            conn.count_ignored_frame();
        }
        assert!(!conn.closing);
        conn.out.clear();
    }
}

#[test]
fn a_flood_of_stream_errors_is_reported_in_few_lines() {
    let reports = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let (_client, server) = tokio::io::duplex(1 << 16);
    let sink = reports.clone();
    let mut conn = Connection::new(server, None).with_stream_error_callback(Arc::new(
        move |error: std::io::Error| sink.lock().push(error.to_string()),
    ));
    for id in 0..500 {
        conn.report_stream_error(id, "refused");
    }
    conn.report_unreported();
    let reports = reports.lock();
    assert_eq!(reports.len(), 21, "{reports:?}");
    assert!(reports[0].contains("stream 0 "), "{}", reports[0]);
    assert!(reports[20].contains("480 more"), "{}", reports[20]);
}

/// A connection with an open request on stream 1, on which the peer accepts
/// `window` octets of DATA.
fn responding_connection(window: i64) -> Connection<tokio::io::DuplexStream> {
    let (_client, server) = tokio::io::duplex(1);
    let mut conn = Connection::new(server, None);
    inject_responded_stream(&mut conn, 1);
    if let Some(entry) = conn.streams.get_mut(&1) {
        entry.send_window = window;
        entry.remote_ended = true;
    }
    conn
}

/// Takes what the connection has written: the octets of DATA, and whether the
/// stream was ended.
fn sent(conn: &mut Connection<tokio::io::DuplexStream>) -> (usize, bool) {
    conn.send_queued();
    let frames = decode_frames(&std::mem::take(&mut conn.out));
    let mut octets = 0;
    let mut ended = false;
    for frame in frames {
        assert!(!ended, "a frame after the end: {frame:?}");
        ended = match frame {
            Frame::Data {
                data, end_stream, ..
            } => {
                octets += data.len();
                end_stream
            }
            Frame::Headers { end_stream, .. } => {
                assert!(end_stream, "trailers end the stream");
                true
            }
            other => panic!("unexpected {other:?}"),
        };
    }
    (octets, ended)
}

/// Hands a message of the stream task on stream 1 to the connection.
fn respond(conn: &mut Connection<tokio::io::DuplexStream>, message: StreamMsg) {
    if let StreamMsg::Data { data, .. } = &message
        && let Some(entry) = conn.streams.get(&1)
    {
        entry.queue.add(data.len());
    }
    conn.handle_stream_msg(1, message);
    conn.send_queued();
}

fn response_data(length: usize, end_stream: bool) -> StreamMsg {
    StreamMsg::Data {
        data: Bytes::from(vec![0; length]),
        end_stream,
    }
}

fn response_trailers() -> StreamMsg {
    StreamMsg::Trailers {
        trailers: http::HeaderMap::from_iter([(
            http::HeaderName::from_static("x-sum"),
            http::HeaderValue::from_static("1"),
        )]),
    }
}

// Requirement: whatever ends a response goes out after all of its data
// (RFC 9113 Section 8.1), and as soon as the data is gone, since only DATA is
// flow controlled (Section 6.9).
#[test]
fn a_response_ends_after_the_data_that_waits_for_a_window() {
    let ends: [fn() -> StreamMsg; 3] = [
        response_trailers,
        || response_data(0, true),
        || response_data(3, true),
    ];
    for (case, end) in ends.into_iter().enumerate() {
        let total = if case == 2 { 13 } else { 10 };
        // The stream waits for its own window.
        let mut conn = responding_connection(4);
        respond(&mut conn, response_data(10, false));
        respond(&mut conn, end());
        respond(&mut conn, StreamMsg::Closed);
        assert_eq!(sent(&mut conn), (4, false), "case {case}");
        conn.handle_window_update(1, 2);
        assert_eq!(sent(&mut conn), (2, false), "case {case}");
        conn.handle_window_update(1, total - 6);
        assert!(sent(&mut conn).1, "case {case}");
        assert!(conn.streams.is_empty(), "case {case}");

        // It waits for the window of the connection, which the data uses up.
        let mut conn = responding_connection(100);
        conn.conn_window = 0;
        respond(&mut conn, response_data(10, false));
        respond(&mut conn, end());
        respond(&mut conn, StreamMsg::Closed);
        assert_eq!(sent(&mut conn), (0, false), "case {case}");
        conn.handle_window_update(0, total);
        assert_eq!(sent(&mut conn), (total as usize, true), "case {case}");
        assert!(conn.streams.is_empty(), "case {case}");
    }
}

// Requirement: trailers don't carry connection-specific fields, which would
// make the response malformed (RFC 9113 Section 8.2.2).
#[test]
fn trailers_leave_out_connection_specific_fields() {
    let written = |field: Option<(&'static str, &'static str)>| {
        let mut conn = responding_connection(100);
        let StreamMsg::Trailers { mut trailers } = response_trailers() else {
            panic!("no trailers");
        };
        if let Some((name, value)) = field {
            trailers.insert(name, http::HeaderValue::from_static(value));
        }
        respond(&mut conn, StreamMsg::Trailers { trailers });
        conn.out.clone()
    };
    let plain = written(None);
    assert_ne!(plain, []);
    for field in [
        ("connection", "x"),
        ("transfer-encoding", "chunked"),
        ("te", "gzip"),
    ] {
        assert_eq!(written(Some(field)), plain, "{field:?}");
    }
    assert_ne!(written(Some(("te", "trailers"))), plain);
}

// Requirement: a failed response is cut off at once, and never looks complete.
#[test]
fn a_failed_response_is_reset_without_its_waiting_data() {
    let mut conn = responding_connection(4);
    respond(&mut conn, response_data(10, false));
    assert_eq!(sent(&mut conn), (4, false));
    let error_code = Reason::InternalError.code();
    respond(&mut conn, StreamMsg::Reset { error_code });
    respond(&mut conn, StreamMsg::Closed);
    conn.handle_window_update(0, 100);
    let frames = decode_frames(&conn.out);
    assert!(
        matches!(frames[..], [Frame::Reset { stream_id: 1, error_code: code }] if code == error_code),
        "{frames:?}"
    );
}

// Requirement: HEADERS on a connected stream is a stream error (RFC 9113
// Section 8.5). On a request with a body, the same frame is its trailer section.
#[test]
fn headers_in_a_tunnel_are_a_stream_error() {
    let request_fn =
        Arc::new(|_| std::future::pending::<Result<Response<Incoming>, std::io::Error>>());
    let error = Some(Reason::ProtocolError.code());
    for (kind, expected) in [(StreamKind::Request, None), (StreamKind::Tunnel, error)] {
        let (_client, server) = tokio::io::duplex(1 << 16);
        let mut conn = Connection::new(server, None);
        inject_responded_stream(&mut conn, 1);
        conn.streams.get_mut(&1).unwrap().kind = kind;
        let block = FieldBlock {
            stream_id: 1,
            end_stream: true,
            bytes: Bytes::from_static(PROBE_LITERAL),
        };
        conn.finalize_field_block(block, &request_fn);
        let decoded = decode_frames(&conn.out);
        assert_eq!(reset_code(&decoded, 1), expected, "{kind:?}: {decoded:?}");
        assert_eq!(goaway_code(&decoded), None, "{kind:?}: {decoded:?}");
    }
}

// Requirement: a field that was received as never indexed is sent on as never
// indexed (RFC 7541 Section 6.2.3), and no other field becomes so.
#[test]
fn forwarded_fields_stay_never_indexed() {
    let marked = |fields: &[HpackHeader]| -> Vec<(Vec<u8>, bool)> {
        fields
            .iter()
            .filter(|field| field.name().starts_with(b"x-"))
            .map(|field| (field.name().to_vec(), field.is_never_indexed()))
            .collect()
    };
    let expected = [(b"x-token".to_vec(), true), (b"x-plain".to_vec(), false)];
    let wire = b"\x10\x07x-token\x01a\x00\x07x-plain\x01b";
    let mut decoder = crate::h2::hpack::Decoder::default();
    let request = decoder.decode(&get_block(wire), &mut 0).unwrap();
    assert_eq!(marked(&request), expected);
    let headers = crate::h2::stream::parse_request(&request, false)
        .unwrap()
        .headers;
    let trailers = decoder.decode(wire, &mut 0).unwrap();
    let trailers = crate::h2::stream::parse_trailers(&trailers).unwrap();

    let mut conn = responding_connection(100);
    conn.encode_field_block(1, false, http::StatusCode::OK, &headers);
    respond(&mut conn, StreamMsg::Trailers { trailers });
    let mut decoder = crate::h2::hpack::Decoder::default();
    let sections: Vec<_> = decode_frames(&conn.out)
        .into_iter()
        .map(|frame| {
            let Frame::Headers { block, .. } = frame else {
                panic!("unexpected {frame:?}");
            };
            marked(&decoder.decode(&block, &mut 0).unwrap())
        })
        .collect();
    assert_eq!(sections, [expected.clone(), expected]);
}
