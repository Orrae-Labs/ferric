#![expect(
    clippy::wildcard_enum_match_arm,
    reason = "each test looks for one case, and fails on or skips every other"
)]

use super::*;
use crate::h3::frame;
use crate::h3::frame::{FrameDecoder, Settings as FrameSettings};
use futures_util::task::noop_waker_ref;
use http::header::CONTENT_TYPE;

#[inline]
fn cx() -> Context<'static> {
    Context::from_waker(noop_waker_ref())
}

/// In-memory bidirectional stream for a request exchange. Outbound
/// bytes go into a shared sink so a test can inspect the wire after
/// moving the stream into a `Box<dyn BidiStream>`.
struct MockBidi {
    inbound: VecDeque<Option<Bytes>>,
    outbound: std::sync::Arc<parking_lot::Mutex<VecDeque<Bytes>>>,
    id: u64,
    reset_code: Arc<parking_lot::Mutex<Option<u64>>>,
    stop_code: Option<u64>,
    finished: bool,
}

impl MockBidi {
    #[inline]
    fn new(id: u64) -> Self {
        Self::with_sink(
            id,
            std::sync::Arc::new(parking_lot::Mutex::new(VecDeque::new())),
        )
    }

    #[inline]
    fn with_sink(id: u64, outbound: std::sync::Arc<parking_lot::Mutex<VecDeque<Bytes>>>) -> Self {
        Self {
            inbound: VecDeque::new(),
            outbound,
            id,
            reset_code: Arc::default(),
            stop_code: None,
            finished: false,
        }
    }

    #[inline]
    fn feed(&mut self, bytes: &[u8]) {
        self.inbound.push_back(Some(Bytes::copy_from_slice(bytes)));
    }

    #[inline]
    fn finish(&mut self) {
        self.inbound.push_back(None);
    }
}

impl crate::h3::transport::RecvStream for MockBidi {
    #[inline]
    fn poll_recv(&mut self, _cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, TransportError>> {
        self.inbound
            .pop_front()
            .map_or(Poll::Pending, |chunk| Poll::Ready(Ok(chunk)))
    }

    #[inline]
    fn id(&self) -> u64 {
        self.id
    }
}

impl crate::h3::transport::SendStream for MockBidi {
    #[inline]
    fn poll_send(
        &mut self,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<Result<(), TransportError>> {
        self.outbound.lock().push_back(Bytes::copy_from_slice(data));
        Poll::Ready(Ok(()))
    }

    fn bytes_sent(&self) -> u64 {
        self.outbound
            .lock()
            .iter()
            .map(|data| data.len() as u64)
            .sum()
    }

    #[inline]
    fn poll_finish(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), TransportError>> {
        self.finished = true;
        Poll::Ready(Ok(()))
    }

    #[inline]
    fn poll_reset(&mut self, _cx: &mut Context<'_>, code: u64) -> Poll<Result<(), TransportError>> {
        *self.reset_code.lock() = Some(code);
        Poll::Ready(Ok(()))
    }

    #[inline]
    fn poll_reset_at(
        &mut self,
        cx: &mut std::task::Context<'_>,
        code: u64,
        _reliable_size: u64,
    ) -> std::task::Poll<Result<(), crate::h3::error::TransportError>> {
        self.poll_reset(cx, code)
    }

    fn poll_stop_sending(
        &mut self,
        _cx: &mut Context<'_>,
        code: u64,
    ) -> Poll<Result<(), TransportError>> {
        self.stop_code = Some(code);
        Poll::Ready(Ok(()))
    }
}

impl crate::h3::transport::BidiStream for MockBidi {}

#[inline]
fn local_settings() -> LocalSettings {
    LocalSettings {
        qpack_max_table_capacity: 4096,
        qpack_blocked_streams: 16,
        ..LocalSettings::default()
    }
}

/// A shared codec pair where the encoder is already usable (the peer's
/// SETTINGS arrived).
#[inline]
fn shared_with_encoder() -> Arc<SharedCodecs> {
    let shared = SharedCodecs::new(&local_settings());
    *shared.encoder.lock() = Encoder::new(4096, true);
    Arc::new(shared)
}

/// Returns the encoder for hand-encoding wire blocks, plus the shared
/// handle.
#[inline]
fn shared_and_peer_encoder() -> (Arc<SharedCodecs>, Encoder) {
    let shared = SharedCodecs::new(&local_settings());
    *shared.encoder.lock() = Encoder::new(4096, true);
    let peer_encoder = Encoder::new(4096, true);
    (Arc::new(shared), peer_encoder)
}

#[inline]
fn request_lines(method: &str, path: &str) -> Vec<Header> {
    vec![
        Header::new(
            Bytes::from_static(b":method"),
            Bytes::copy_from_slice(method.as_bytes()),
        ),
        Header::new(Bytes::from_static(b":scheme"), Bytes::from_static(b"https")),
        Header::new(
            Bytes::from_static(b":authority"),
            Bytes::from_static(b"example.com"),
        ),
        Header::new(
            Bytes::from_static(b":path"),
            Bytes::copy_from_slice(path.as_bytes()),
        ),
    ]
}

#[test]
fn full_request_exchange() {
    let (shared, mut enc) = shared_and_peer_encoder();
    let mut wire = BytesMut::new();
    let section = enc.encode_section(0, &request_lines("POST", "/submit"));
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    Frame::Headers(section.block).encode(&mut wire);
    Frame::Data(Bytes::from_static(b"hello")).encode(&mut wire);
    let body2 = Bytes::from_static(b"world");
    Frame::Data(body2).encode(&mut wire);
    let section = enc.encode_section(
        0,
        &[Header::new(
            Bytes::from_static(b"x-checksum"),
            Bytes::from_static(b"sum"),
        )],
    );
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    Frame::Headers(section.block).encode(&mut wire);

    let mut stream = MockBidi::new(11);
    stream.feed(&wire);
    stream.finish();
    let mut request = RequestStream::new(Box::new(stream), shared, false);

    let mut cx = cx();
    let req = match request.poll_headers(&mut cx) {
        Poll::Ready(Ok(Some(request))) => request,
        other => panic!("expected request, got {other:?}"),
    };
    assert_eq!(req.method(), Method::POST);
    assert_eq!(req.uri().path(), "/submit");
    assert_eq!(req.uri().scheme_str(), Some("https"));
    assert_eq!(
        req.uri().authority().map(http::uri::Authority::as_str),
        Some("example.com")
    );
    assert_eq!(req.version(), Version::HTTP_3);

    assert_eq!(
        request.poll_recv_data(&mut cx),
        Poll::Ready(Ok(Some(Bytes::from_static(b"hello"))))
    );
    assert_eq!(
        request.poll_recv_data(&mut cx),
        Poll::Ready(Ok(Some(Bytes::from_static(b"world"))))
    );
    assert_eq!(request.poll_recv_data(&mut cx), Poll::Ready(Ok(None)));

    let trailers = match request.poll_recv_trailers(&mut cx) {
        Poll::Ready(Ok(Some(trailers))) => trailers,
        other => panic!("expected trailers, got {other:?}"),
    };
    assert_eq!(
        trailers.get("x-checksum"),
        Some(&HeaderValue::from_static("sum"))
    );
}

#[test]
fn request_without_body_is_finished_by_fin() {
    let (shared, mut enc) = shared_and_peer_encoder();
    let mut wire = BytesMut::new();
    let section = enc.encode_section(0, &request_lines("GET", "/index"));
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    Frame::Headers(section.block).encode(&mut wire);

    let mut stream = MockBidi::new(13);
    stream.feed(&wire);
    stream.finish();
    let mut request = RequestStream::new(Box::new(stream), shared, false);

    let mut cx = cx();
    let req = match request.poll_headers(&mut cx) {
        Poll::Ready(Ok(Some(request))) => request,
        other => panic!("expected request, got {other:?}"),
    };
    assert_eq!(req.method(), Method::GET);
    assert_eq!(request.poll_recv_data(&mut cx), Poll::Ready(Ok(None)));
}

#[test]
fn data_before_headers_is_frame_unexpected() {
    let shared = shared_with_encoder();
    let mut wire = BytesMut::new();
    Frame::Data(Bytes::from_static(b"x")).encode(&mut wire);
    let mut stream = MockBidi::new(15);
    stream.feed(&wire);
    let mut request = RequestStream::new(Box::new(stream), shared, false);

    let mut cx = cx();
    let result = request.poll_headers(&mut cx);
    assert!(matches!(
        result,
        Poll::Ready(Err(StreamError::FrameUnexpected))
    ));
    // The error is not cached as a completion: a re-poll waits for more
    // input.
    assert!(request.poll_headers(&mut cx).is_pending());
}

#[test]
fn control_frames_on_request_stream_are_frame_unexpected() {
    for frame in [
        Frame::Settings(FrameSettings::new()),
        Frame::Goaway(0),
        Frame::MaxPushId(3),
        Frame::CancelPush(0),
        Frame::PriorityUpdate {
            stream_id: 0,
            value: Bytes::new(),
        },
        Frame::PushPriorityUpdate {
            push_id: 0,
            value: Bytes::new(),
        },
    ] {
        let shared = shared_with_encoder();
        let mut wire = BytesMut::new();
        frame.encode(&mut wire);
        let mut stream = MockBidi::new(17);
        stream.feed(&wire);
        let mut request = RequestStream::new(Box::new(stream), shared, false);
        let mut cx = cx();
        let result = request.poll_headers(&mut cx);
        assert!(
            matches!(result, Poll::Ready(Err(StreamError::FrameUnexpected))),
            "{frame:?}: {result:?}"
        );
    }
}

#[test]
fn truncated_frame_is_frame_error() {
    let shared = shared_with_encoder();
    let mut stream = MockBidi::new(19);
    // HEADERS frame with length 5 but no payload.
    stream.feed(&[0x01, 0x05]);
    stream.finish();
    let mut request = RequestStream::new(Box::new(stream), shared, false);

    let mut cx = cx();
    let result = request.poll_headers(&mut cx);
    assert!(matches!(result, Poll::Ready(Err(StreamError::Frame))));
    // The truncated frame is still buffered: a re-poll waits rather
    // than fabricating a request.
    assert!(request.poll_headers(&mut cx).is_pending());
}

#[test]
fn empty_body_with_trailers() {
    let (shared, mut enc) = shared_and_peer_encoder();
    let mut wire = BytesMut::new();
    let section = enc.encode_section(0, &request_lines("PUT", "/x"));
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    Frame::Headers(section.block).encode(&mut wire);
    let section = enc.encode_section(
        0,
        &[Header::new(
            Bytes::from_static(b"x-a"),
            Bytes::from_static(b"1"),
        )],
    );
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    Frame::Headers(section.block).encode(&mut wire);
    let mut stream = MockBidi::new(21);
    stream.feed(&wire);
    stream.finish();
    let mut request = RequestStream::new(Box::new(stream), shared, false);

    let mut cx = cx();
    assert!(request.poll_headers(&mut cx).is_ready());
    assert_eq!(request.poll_recv_data(&mut cx), Poll::Ready(Ok(None)));
    let trailers = match request.poll_recv_trailers(&mut cx) {
        Poll::Ready(Ok(Some(trailers))) => trailers,
        other => panic!("expected trailers, got {other:?}"),
    };
    assert_eq!(trailers.get("x-a"), Some(&HeaderValue::from_static("1")));
}

#[test]
fn trailers_with_pseudo_headers_are_message_error() {
    let (shared, mut enc) = shared_and_peer_encoder();
    let mut wire = BytesMut::new();
    let section = enc.encode_section(0, &request_lines("GET", "/x"));
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    Frame::Headers(section.block).encode(&mut wire);
    let section = enc.encode_section(
        0,
        &[Header::new(
            Bytes::from_static(b":status"),
            Bytes::from_static(b"200"),
        )],
    );
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    Frame::Headers(section.block).encode(&mut wire);
    let mut stream = MockBidi::new(23);
    stream.feed(&wire);
    stream.finish();
    let mut request = RequestStream::new(Box::new(stream), shared, false);

    let mut cx = cx();
    assert!(request.poll_headers(&mut cx).is_ready());
    assert_eq!(request.poll_recv_data(&mut cx), Poll::Ready(Ok(None)));
    let result = request.poll_recv_trailers(&mut cx);
    assert!(matches!(result, Poll::Ready(Err(StreamError::Message))));
}

#[test]
fn known_frame_after_trailers_is_frame_unexpected() {
    let (shared, mut enc) = shared_and_peer_encoder();
    let mut wire = BytesMut::new();
    let section = enc.encode_section(0, &request_lines("GET", "/x"));
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    Frame::Headers(section.block).encode(&mut wire);
    let section = enc.encode_section(0, &[]);
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    Frame::Headers(section.block).encode(&mut wire);
    // A DATA frame after the trailers is invalid.
    Frame::Data(Bytes::from_static(b"late")).encode(&mut wire);
    let mut stream = MockBidi::new(25);
    stream.feed(&wire);
    stream.finish();
    let mut request = RequestStream::new(Box::new(stream), shared, false);

    let mut cx = cx();
    assert!(request.poll_headers(&mut cx).is_ready());
    assert_eq!(request.poll_recv_data(&mut cx), Poll::Ready(Ok(None)));
    let _trailers = request.poll_recv_trailers(&mut cx);
    let result = request.poll_recv_data(&mut cx);
    assert!(matches!(
        result,
        Poll::Ready(Err(StreamError::FrameUnexpected))
    ));
}

#[test]
fn unknown_frames_after_trailers_are_ignored() {
    let (shared, mut enc) = shared_and_peer_encoder();
    let mut wire = BytesMut::new();
    let section = enc.encode_section(0, &request_lines("GET", "/x"));
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    Frame::Headers(section.block).encode(&mut wire);
    let section = enc.encode_section(0, &[]);
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    Frame::Headers(section.block).encode(&mut wire);
    // An unknown frame type 0x42 (grease-shaped but fine) after the
    // trailers is skipped.
    frame::write_varint(0x42, &mut wire);
    frame::write_varint(1, &mut wire);
    wire.extend_from_slice(b"z");
    let mut stream = MockBidi::new(27);
    stream.feed(&wire);
    stream.finish();
    let mut request = RequestStream::new(Box::new(stream), shared, false);

    let mut cx = cx();
    assert!(request.poll_headers(&mut cx).is_ready());
    assert_eq!(request.poll_recv_data(&mut cx), Poll::Ready(Ok(None)));
    let _trailers = request.poll_recv_trailers(&mut cx);
    assert_eq!(request.poll_recv_data(&mut cx), Poll::Ready(Ok(None)));
}

#[test]
fn headers_blocked_then_unblocked_by_encoder_stream() {
    let shared = shared_with_encoder();
    // A request whose field section references a dynamic table entry:
    // `x-warmup` is absent from the static table, so the peer's
    // encoder inserts it and the section carries a non-zero Required
    // Insert Count.
    let mut lines = request_lines("GET", "/blocked");
    lines.push(Header::new(
        Bytes::from_static(b"x-warmup"),
        Bytes::from_static(b"wednesday"),
    ));
    let mut peer_enc = Encoder::new(64, true);
    let section = peer_enc.encode_section(0, &lines);
    assert!(!section.encoder_stream.is_empty());

    let mut wire = BytesMut::new();
    Frame::Headers(section.block).encode(&mut wire);
    let mut stream = MockBidi::new(33);
    stream.feed(&wire);
    stream.finish();
    let mut request = RequestStream::new(Box::new(stream), shared.clone(), false);

    let mut cx = cx();
    // The encoder stream instructions have not arrived yet: the
    // section is blocked.
    let result = request.poll_headers(&mut cx);
    assert!(result.is_pending(), "expected blocked, got {result:?}");

    // The control plane feeds the peer's encoder stream (as it would
    // on the QPACK encoder stream).
    let unblocked = {
        let mut decoder = shared.decoder.lock();
        decoder
            .feed_encoder_stream(&section.encoder_stream)
            .expect("valid encoder stream")
    };
    assert_eq!(unblocked.len(), 1);
    assert_eq!(unblocked[0].stream_id, 33);
    {
        let mut map = shared.unblocked.lock();
        for sec in unblocked {
            map.entry(sec.stream_id).or_default().push_back(sec);
        }
    }

    let req = match request.poll_headers(&mut cx) {
        Poll::Ready(Ok(Some(request))) => request,
        other => panic!("expected unblocked request, got {other:?}"),
    };
    assert_eq!(req.uri().path(), "/blocked");
    assert_eq!(
        req.headers().get("x-warmup"),
        Some(&HeaderValue::from_static("wednesday"))
    );
    // The body was buffered behind the blocked section and is still
    // read in order.
    assert_eq!(request.poll_recv_data(&mut cx), Poll::Ready(Ok(None)));
}

#[test]
fn send_response_encodes_headers_and_queue_encoder_stream() {
    let shared = shared_with_encoder();
    let sink = std::sync::Arc::new(parking_lot::Mutex::new(VecDeque::new()));
    let mut request = RequestStream::new(
        Box::new(MockBidi::with_sink(41, sink.clone())),
        shared.clone(),
        false,
    );

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    headers.insert("x-server", HeaderValue::from_static("zincio"));
    let mut cx = cx();
    assert!(matches!(
        request.poll_send_response(&mut cx, StatusCode::OK, &headers),
        Poll::Ready(Ok(()))
    ));

    // The encoder produced encoder-stream instructions for the control
    // plane.
    assert!(!shared.encoder_stream.lock().is_empty());

    // The wire carries one HEADERS frame with a QPACK-encoded field
    // section (never empty: it encodes `:status` and the headers).
    let mut outbound = BytesMut::new();
    let mut sent = sink.lock();
    while let Some(chunk) = sent.pop_front() {
        outbound.extend_from_slice(&chunk);
    }
    let mut decoder = FrameDecoder::new();
    decoder.extend(outbound.freeze());
    match decoder.next_frame().expect("valid frame").expect("a frame") {
        Frame::Headers(block) => assert!(!block.is_empty()),
        other => panic!("expected HEADERS frame, got {other:?}"),
    }
    assert!(decoder.next_frame().expect("valid frame").is_none());
}

#[test]
fn send_data_writes_data_frame() {
    let shared = shared_with_encoder();
    let stream = MockBidi::new(43);
    let mut request = RequestStream::new(Box::new(stream), shared, false);
    let mut cx = cx();
    let result = request.poll_send_data(&mut cx, Bytes::from_static(b"abc"));
    assert!(result.is_ready());
    assert!(matches!(result, Poll::Ready(Ok(()))));
}

#[test]
fn send_trailers_after_response() {
    let shared = shared_with_encoder();
    let stream = MockBidi::new(45);
    let mut request = RequestStream::new(Box::new(stream), shared, false);
    let mut cx = cx();

    let mut headers = HeaderMap::new();
    headers.insert("x-a", HeaderValue::from_static("1"));
    assert!(matches!(
        request.poll_send_response(&mut cx, StatusCode::NO_CONTENT, &headers),
        Poll::Ready(Ok(()))
    ));

    let mut trailers = HeaderMap::new();
    trailers.insert("x-sum", HeaderValue::from_static("7"));
    assert!(matches!(
        request.poll_send_trailers(&mut cx, &trailers),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(request.poll_finish(&mut cx), Poll::Ready(Ok(()))));
}

// Requirement: trailers don't carry connection-specific fields, which would
// make the response malformed (RFC 9114 Section 4.2).
#[test]
fn trailers_leave_out_connection_specific_fields() {
    let written = |fields: &[(&'static str, &'static str)]| {
        let shared = SharedCodecs::new(&local_settings());
        *shared.encoder.lock() = Encoder::new(0, true);
        let sink = Arc::new(parking_lot::Mutex::new(VecDeque::new()));
        let stream = Box::new(MockBidi::with_sink(45, sink.clone()));
        let mut request = RequestStream::new(stream, Arc::new(shared), false);
        let trailers: HeaderMap = fields
            .iter()
            .map(|(name, value)| {
                (
                    HeaderName::from_static(name),
                    HeaderValue::from_static(value),
                )
            })
            .collect();
        let head = request.poll_send_response(&mut cx(), StatusCode::OK, &HeaderMap::new());
        std::assert_matches!(head, Poll::Ready(Ok(())));
        let sent = request.poll_send_trailers(&mut cx(), &trailers);
        std::assert_matches!(sent, Poll::Ready(Ok(())));
        let written: Vec<Bytes> = sink.lock().drain(..).collect();
        written.concat()
    };
    let plain = written(&[("x-sum", "7")]);
    for field in [
        ("connection", "x"),
        ("transfer-encoding", "chunked"),
        ("te", "gzip"),
    ] {
        assert_eq!(written(&[field, ("x-sum", "7")]), plain, "{field:?}");
    }
    assert_ne!(written(&[("te", "trailers"), ("x-sum", "7")]), plain);
}

// Requirement: the limit of the peer counts the uncompressed names and values
// plus 32 per field (RFC 9114 Section 4.2.2), and a response over it leaves
// nothing in the table that the peer doesn't learn of: later responses would
// refer to it and could not be decoded (RFC 9204 Section 4.3).
#[test]
fn a_response_over_the_limit_of_the_peer_changes_no_table() {
    const SIZE: u64 = (7 + 3 + 32) + (6 + 20 + 32);
    let shared = shared_with_encoder();
    let mut headers = HeaderMap::new();
    headers.insert("x-long", HeaderValue::from_static("aaaaaaaaaaaaaaaaaaaa"));
    let send = |limit| {
        *shared.peer_max_field_section_size.lock() = Some(limit);
        let stream = Box::new(MockBidi::new(49));
        RequestStream::new(stream, shared.clone(), false).poll_send_response(
            &mut cx(),
            StatusCode::OK,
            &headers,
        )
    };

    std::assert_matches!(
        send(SIZE - 1),
        Poll::Ready(Err(StreamError::HeadersTooBig { size: SIZE, .. }))
    );
    assert_eq!(shared.encoder.lock().required_insert_count(), 0);
    assert!(shared.encoder_stream.lock().is_empty());

    std::assert_matches!(send(SIZE), Poll::Ready(Ok(())));
    assert_eq!(shared.encoder.lock().required_insert_count(), 1);
    assert!(!shared.encoder_stream.lock().is_empty());
}

#[test]
fn duplicate_response_is_message_error() {
    let shared = shared_with_encoder();
    let stream = MockBidi::new(51);
    let mut request = RequestStream::new(Box::new(stream), shared, false);
    let mut cx = cx();
    let headers = HeaderMap::new();
    assert!(matches!(
        request.poll_send_response(&mut cx, StatusCode::OK, &headers),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        request.poll_send_response(&mut cx, StatusCode::OK, &headers),
        Poll::Ready(Err(StreamError::Message))
    ));
}

#[test]
fn missing_method_is_message_error() {
    let shared = shared_with_encoder();
    let mut peer_enc = Encoder::new(4096, true);
    let section = peer_enc.encode_section(
        0,
        &[
            Header::new(Bytes::from_static(b":scheme"), Bytes::from_static(b"https")),
            Header::new(Bytes::from_static(b":authority"), Bytes::from_static(b"x")),
            Header::new(Bytes::from_static(b":path"), Bytes::from_static(b"/")),
        ],
    );
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    let mut wire = BytesMut::new();
    Frame::Headers(section.block).encode(&mut wire);
    let mut stream = MockBidi::new(53);
    stream.feed(&wire);
    let mut request = RequestStream::new(Box::new(stream), shared, false);

    let mut cx = cx();
    let result = request.poll_headers(&mut cx);
    match result {
        Poll::Ready(Err(err)) => assert_eq!(err.h3_code(), H3Error::Message.code()),
        other => panic!("expected message error, got {other:?}"),
    }
}

#[test]
fn unknown_pseudo_header_is_message_error() {
    let shared = shared_with_encoder();
    let mut peer_enc = Encoder::new(4096, true);
    let section = peer_enc.encode_section(
        0,
        &[
            Header::new(Bytes::from_static(b":method"), Bytes::from_static(b"GET")),
            Header::new(Bytes::from_static(b":scheme"), Bytes::from_static(b"https")),
            Header::new(Bytes::from_static(b":authority"), Bytes::from_static(b"x")),
            Header::new(Bytes::from_static(b":path"), Bytes::from_static(b"/")),
            Header::new(Bytes::from_static(b":frobnicate"), Bytes::from_static(b"1")),
        ],
    );
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    let mut wire = BytesMut::new();
    Frame::Headers(section.block).encode(&mut wire);
    let mut stream = MockBidi::new(55);
    stream.feed(&wire);
    let mut request = RequestStream::new(Box::new(stream), shared, false);

    let mut cx = cx();
    let result = request.poll_headers(&mut cx);
    assert!(matches!(result, Poll::Ready(Err(StreamError::Message))));
}

#[test]
fn pseudo_header_after_regular_is_message_error() {
    let shared = shared_with_encoder();
    let mut peer_enc = Encoder::new(4096, true);
    let section = peer_enc.encode_section(
        0,
        &[
            Header::new(Bytes::from_static(b":method"), Bytes::from_static(b"GET")),
            Header::new(Bytes::from_static(b":scheme"), Bytes::from_static(b"https")),
            Header::new(Bytes::from_static(b":authority"), Bytes::from_static(b"x")),
            Header::new(Bytes::from_static(b":path"), Bytes::from_static(b"/")),
            Header::new(Bytes::from_static(b"host"), Bytes::from_static(b"x")),
            Header::new(
                Bytes::from_static(b":trailer-late"),
                Bytes::from_static(b"1"),
            ),
        ],
    );
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    let mut wire = BytesMut::new();
    Frame::Headers(section.block).encode(&mut wire);
    let mut stream = MockBidi::new(57);
    stream.feed(&wire);
    let mut request = RequestStream::new(Box::new(stream), shared, false);

    let mut cx = cx();
    let result = request.poll_headers(&mut cx);
    assert!(matches!(result, Poll::Ready(Err(StreamError::Message))));
}

#[test]
fn connect_request_shape() {
    // Plain CONNECT: only :method and :authority.
    let shared = shared_with_encoder();
    let mut peer_enc = Encoder::new(4096, true);
    let section = peer_enc.encode_section(
        0,
        &[
            Header::new(
                Bytes::from_static(b":method"),
                Bytes::from_static(b"CONNECT"),
            ),
            Header::new(
                Bytes::from_static(b":authority"),
                Bytes::from_static(b"example.com:443"),
            ),
        ],
    );
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    let mut wire = BytesMut::new();
    Frame::Headers(section.block).encode(&mut wire);
    let mut stream = MockBidi::new(59);
    stream.feed(&wire);
    let mut request = RequestStream::new(Box::new(stream), shared, false);

    let mut cx1 = cx();
    let req = match request.poll_headers(&mut cx1) {
        Poll::Ready(Ok(Some(request))) => request,
        other => panic!("expected CONNECT request, got {other:?}"),
    };
    assert_eq!(req.method(), Method::CONNECT);
    // The authority form (RFC 9110 Section 7.1), as over HTTP/1.1 and HTTP/2.
    assert_eq!(*req.uri(), "example.com:443");
    assert_eq!((req.uri().scheme(), req.uri().path()), (None, ""));

    // Extended CONNECT: adds :scheme, :path and :protocol.
    let shared = shared_with_encoder();
    let mut peer_enc = Encoder::new(4096, true);
    let section = peer_enc.encode_section(
        0,
        &[
            Header::new(
                Bytes::from_static(b":method"),
                Bytes::from_static(b"CONNECT"),
            ),
            Header::new(Bytes::from_static(b":scheme"), Bytes::from_static(b"https")),
            Header::new(
                Bytes::from_static(b":authority"),
                Bytes::from_static(b"example.com"),
            ),
            Header::new(Bytes::from_static(b":path"), Bytes::from_static(b"/")),
            Header::new(
                Bytes::from_static(b":protocol"),
                Bytes::from_static(b"webtransport"),
            ),
        ],
    );
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    let mut wire = BytesMut::new();
    Frame::Headers(section.block).encode(&mut wire);
    let mut stream = MockBidi::new(61);
    stream.feed(&wire);
    let mut request = RequestStream::new(Box::new(stream), shared, true);
    let mut cx2 = cx();
    let req2 = match request.poll_headers(&mut cx2) {
        Poll::Ready(Ok(Some(request))) => request,
        other => panic!("expected extended CONNECT, got {other:?}"),
    };
    assert_eq!(req2.method(), Method::CONNECT);
    assert_eq!(req2.headers().get(":protocol"), None);
}

#[test]
fn connect_with_path_is_message_error() {
    let shared = shared_with_encoder();
    let mut peer_enc = Encoder::new(4096, true);
    let section = peer_enc.encode_section(
        0,
        &[
            Header::new(
                Bytes::from_static(b":method"),
                Bytes::from_static(b"CONNECT"),
            ),
            Header::new(Bytes::from_static(b":scheme"), Bytes::from_static(b"https")),
            Header::new(Bytes::from_static(b":authority"), Bytes::from_static(b"x")),
            Header::new(Bytes::from_static(b":path"), Bytes::from_static(b"/")),
        ],
    );
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    let mut wire = BytesMut::new();
    Frame::Headers(section.block).encode(&mut wire);
    let mut stream = MockBidi::new(63);
    stream.feed(&wire);
    let mut request = RequestStream::new(Box::new(stream), shared, false);

    let mut cx = cx();
    let result = request.poll_headers(&mut cx);
    assert!(matches!(result, Poll::Ready(Err(StreamError::Message))));
}

#[test]
fn reset_by_peer_is_stream_scoped() {
    // A reset surfaces through the transport; the stream scope is
    // detected by the driver.
    let err = StreamError::Transport(TransportError::Reset { code: 0x010c });
    assert!(err.is_stream_scoped());
    let err = StreamError::Transport(TransportError::Stopped { code: 0x010c });
    assert!(err.is_stream_scoped());
    assert!(!StreamError::Frame.is_stream_scoped());
}

#[test]
fn connection_codes_map_per_rfc() {
    assert_eq!(StreamError::Frame.h3_code(), 0x0106);
    assert_eq!(StreamError::Message.h3_code(), 0x010e);
    assert_eq!(StreamError::FrameUnexpected.h3_code(), 0x0105);
    assert_eq!(
        StreamError::Qpack(QpackError::DecompressionFailed).h3_code(),
        0x0200
    );
    assert_eq!(
        StreamError::HeadersTooBig { size: 5, limit: 3 }.h3_code(),
        0x010e
    );
}

#[test]
fn build_request_rejects_more_headers_than_the_header_map_holds() {
    // `http::HeaderMap` holds at most 24 576 entries and panics when it
    // is overfilled. A field section can carry more distinct names than
    // that, so the request is rejected instead of panicking.
    let mut headers = vec![
        Header::new(Bytes::from_static(b":method"), Bytes::from_static(b"GET")),
        Header::new(Bytes::from_static(b":scheme"), Bytes::from_static(b"https")),
        Header::new(Bytes::from_static(b":path"), Bytes::from_static(b"/")),
        Header::new(
            Bytes::from_static(b":authority"),
            Bytes::from_static(b"example.com"),
        ),
    ];
    for i in 0..30_000 {
        headers.push(Header::new(
            Bytes::from(format!("x{i:05}")),
            Bytes::from_static(b"v"),
        ));
    }
    assert!(matches!(
        build_request(headers, false),
        Err(StreamError::Message)
    ));
}

#[test]
fn header_map_rejects_more_headers_than_the_header_map_holds() {
    // The trailer field section goes through the same container; a
    // section with more fields than the map can hold is a message error,
    // not a panic.
    let headers: Vec<Header> = (0..30_000)
        .map(|i| Header::new(Bytes::from(format!("x{i:05}")), Bytes::from_static(b"v")))
        .collect();
    assert!(matches!(header_map(headers), Err(StreamError::Message)));
}

#[test]
fn header_map_accepts_repeated_names() {
    // Repeated names are stored as extra values, which the map does not
    // count against its entry capacity.
    let headers: Vec<Header> = (0..30_000)
        .map(|_| Header::new(Bytes::from_static(b"x-repeat"), Bytes::from_static(b"v")))
        .collect();
    let map = header_map(headers).expect("repeated names fit");
    assert_eq!(map.len(), 30_000);
    assert_eq!(map.keys().count(), 1);
}

#[test]
fn oversized_trailer_section_is_rejected() {
    // A trailer field section that exceeds the field-section budget is a
    // QPACK decompression failure, not a message that reaches the header
    // map: the decoder rejects it while it is decoded.
    let (shared, mut enc) = shared_and_peer_encoder();
    let mut wire = BytesMut::new();
    let section = enc.encode_section(0, &request_lines("PUT", "/x"));
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    Frame::Headers(section.block).encode(&mut wire);

    // A trailer section with more fields than the budget allows.
    let mut trailer_lines = Vec::new();
    for i in 0..4_000 {
        trailer_lines.push(Header::new(
            Bytes::from(format!("x{i:05}")),
            Bytes::from_static(b"v"),
        ));
    }
    let section = enc.encode_section(0, &trailer_lines);
    shared
        .decoder
        .lock()
        .feed_encoder_stream(&section.encoder_stream)
        .expect("valid");
    Frame::Headers(section.block).encode(&mut wire);

    let mut stream = MockBidi::new(22);
    stream.feed(&wire);
    stream.finish();
    let mut request = RequestStream::new(Box::new(stream), shared, false);

    let mut cx = cx();
    assert!(request.poll_headers(&mut cx).is_ready());
    assert_eq!(
        request.poll_recv_data(&mut cx),
        Poll::Ready(Err(StreamError::FieldsTooLarge))
    );
}

/// Pseudo-headers of a request as `build_request` gets them.
fn lines(fields: &[(&'static str, &'static str)]) -> Vec<Header> {
    fields
        .iter()
        .map(|(name, value)| {
            Header::new(
                Bytes::from_static(name.as_bytes()),
                Bytes::from_static(value.as_bytes()),
            )
        })
        .collect()
}

// Requirement: an extended CONNECT reaches the application with its whole
// target. Without a mandatory pseudo-header it is malformed and resets its
// stream (RFC 9114 Section 4.3.1,
// RFC 8441 Section 4).
#[test]
fn extended_connect_needs_scheme_authority_and_path() {
    let complete = [
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/chat?room=1"),
    ];
    let (request, _) = build_request(lines(&complete), true).unwrap();
    assert_eq!(request.uri(), "https://example.com/chat?room=1");
    let protocol = request.extensions().get::<crate::ext::Protocol>();
    assert_eq!(
        protocol.map(crate::ext::Protocol::as_str),
        Some("websocket")
    );
    for missing in [":scheme", ":authority", ":path"] {
        let mut fields = complete.to_vec();
        fields.retain(|(name, _)| *name != missing);
        assert_eq!(
            build_request(lines(&fields), true).unwrap_err(),
            StreamError::Message,
            "without {missing}"
        );
    }
    let mut fields = complete;
    fields[1].1 = "web socket";
    assert_eq!(
        build_request(lines(&fields), true).unwrap_err(),
        StreamError::Message
    );
}

// Requirement: `content-length` is digits, and different values make the
// request malformed (RFC 9110 Section 8.6, RFC 9114 Section 4.1.2).
#[test]
fn content_length_must_be_one_number() {
    for (values, expected) in [
        (&["0"][..], Ok(Some(0))),
        (&["42", "42"], Ok(Some(42))),
        (&["18446744073709551615"], Ok(Some(u64::MAX))),
        (&["42", "43"], Err(StreamError::Message)),
        (&["18446744073709551616"], Err(StreamError::Message)),
        (&[""], Err(StreamError::Message)),
        (&["+42"], Err(StreamError::Message)),
        (&["-1"], Err(StreamError::Message)),
        (&["0x10"], Err(StreamError::Message)),
        (&["42, 42"], Err(StreamError::Message)),
        (&[" 42"], Err(StreamError::Message)),
    ] {
        let mut fields = vec![
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
        ];
        fields.extend(values.iter().map(|value| ("content-length", *value)));
        let result = build_request(lines(&fields), false).map(|(request, length)| {
            assert_eq!(
                request.headers().get_all("content-length").iter().count(),
                values.len(),
                "the application sees each of them"
            );
            length
        });
        assert_eq!(result, expected, "{values:?}");
    }
}

// Requirement: a field value does not start or end with SP or HTAB, in headers,
// pseudo-headers and trailers (RFC 9114 Section 10.3, which takes the characters
// of a value from RFC 9110 Section 5.5). Inside, both are fine.
#[test]
fn whitespace_around_a_field_value_is_malformed() {
    let base = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
        ("x-role", "admin user\there"),
        ("x-empty", ""),
    ];
    build_request(lines(&base), false).unwrap();
    header_map(lines(&base[4..])).unwrap();
    for (index, (name, value)) in base.into_iter().enumerate() {
        for invalid in [
            format!(" {value}"),
            format!("\t{value}"),
            format!("{value} "),
            format!("{value}\t"),
        ] {
            let field = Header::new(name, invalid);
            let mut request = lines(&base);
            request[index] = field.clone();
            assert_eq!(
                build_request(request, false).unwrap_err(),
                StreamError::Message,
                "{field:?}"
            );
            assert_eq!(header_map(vec![field]), Err(StreamError::Message), "{name}");
        }
    }
}

// Requirement: the target of a request has one meaning: an absolute path, and
// one host, which `:authority` and `Host` name alike (RFC 9114 Section 4.3.1).
#[test]
fn a_request_target_must_be_unambiguous() {
    let uri = |method, authority: Option<&'static str>, path, hosts: &[&'static str]| {
        let mut fields = vec![(":method", method), (":scheme", "https"), (":path", path)];
        fields.extend(authority.map(|authority| (":authority", authority)));
        fields.extend(hosts.iter().map(|host| ("host", *host)));
        build_request(lines(&fields), false).map(|(request, _)| request.uri().to_string())
    };
    let good = Some("a.example");
    for (method, authority, path, hosts, expected) in [
        ("GET", good, "/x?y=/", &[][..], "https://a.example/x?y=/"),
        ("GET", good, "/", &["A.example"], "https://a.example/"),
        (
            "GET",
            None,
            "/",
            &["a.example:8443"],
            "https://a.example:8443/",
        ),
        ("GET", Some("[::1]:443"), "/", &[], "https://[::1]:443/"),
        ("OPTIONS", good, "*", &[], "https://a.example*"),
    ] {
        let result = uri(method, authority, path, hosts);
        assert_eq!(result.as_deref(), Ok(expected), "{path}");
    }
    for (method, authority, path, hosts) in [
        ("GET", good, "", &[][..]),
        ("GET", good, "x", &[]),
        ("GET", good, "*", &[]),
        ("GET", good, "http://b.example/", &[]),
        ("GET", good, "/x#y", &[]),
        ("GET", good, "/", &["b.example"]),
        ("GET", good, "/", &["a.example", "b.example"]),
        ("GET", good, "/", &[""]),
        ("GET", None, "/", &[]),
        ("GET", None, "/", &[""]),
        ("GET", None, "/", &["a.example", "b.example"]),
        ("GET", Some(""), "/", &["a.example"]),
        ("GET", Some(":443"), "/", &[]),
        ("GET", Some("user@a.example"), "/", &[]),
        ("GET", Some("a.example/x"), "/", &[]),
        ("GET", Some("a b"), "/", &[]),
    ] {
        assert_eq!(
            uri(method, authority, path, hosts),
            Err(StreamError::Message),
            "{method} {authority:?} {path} {hosts:?}"
        );
    }
}

// Requirement: a plain CONNECT names a host and a port (RFC 9114 Section 4.4).
#[test]
fn a_plain_connect_needs_a_port() {
    for (authority, accepted) in [
        ("a.example:443", true),
        ("a.example", false),
        ("a.example:", false),
        ("a.example:99999", false),
        (":443", false),
    ] {
        let fields = [(":method", "CONNECT"), (":authority", authority)];
        assert_eq!(
            build_request(lines(&fields), false).is_ok(),
            accepted,
            "{authority}"
        );
    }
}

// Requirement: nothing is kept for a stream that is gone, whether its request
// was read to the end, left unread or never became decodable. The client
// learns about the latter two (RFC 9204 Section 2.2.2.2).
#[test]
fn a_dropped_stream_leaves_nothing_behind() {
    let (shared, mut peer_encoder) = shared_and_peer_encoder();
    let mut fields = lines(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
    ]);
    for (id, end) in [(0, "finished"), (4, "unread"), (8, "blocked")] {
        fields.push(Header::new(
            Bytes::from(format!("x-{end}")),
            Bytes::from_static(b"1"),
        ));
        let section = peer_encoder.encode_section(id, &fields);
        if end != "blocked" {
            let mut decoder = shared.decoder.lock();
            decoder
                .feed_encoder_stream(&section.encoder_stream)
                .unwrap();
        }
        let mut wire = BytesMut::new();
        Frame::Headers(section.block).encode(&mut wire);
        let mut stream = MockBidi::new(id);
        stream.feed(&wire);
        if end == "finished" {
            stream.finish();
        }
        let mut request = RequestStream::new(Box::new(stream), shared.clone(), false);
        assert_eq!(
            request.poll_headers(&mut cx()).is_pending(),
            end == "blocked"
        );
        if end == "finished" {
            assert!(matches!(
                request.poll_recv_data(&mut cx()),
                Poll::Ready(Ok(None))
            ));
        }
        drop(shared.decoder.lock().take_decoder_stream());
        drop(request);
        let mut decoder = shared.decoder.lock();
        assert_eq!(decoder.tracked_streams(), 0, "{end}");
        let cancellation = if end == "finished" {
            vec![]
        } else {
            vec![0x40 | u8::try_from(id).unwrap()]
        };
        assert_eq!(decoder.take_decoder_stream(), cancellation, "{end}");
        assert!(shared.waiters.lock().is_empty() && shared.unblocked.lock().is_empty());
    }
}

// Requirement: a request that waits for the peer's encoder stream is polled
// again when that arrives (RFC 9204 Section 2.2.1), without anything else
// happening on its stream. This holds for the headers and for the trailers,
// whichever poll finds them.
#[test]
fn a_blocked_field_section_registers_its_waker() {
    let mut lines = request_lines("POST", "/x");
    let plain = Encoder::new(0, true).encode_section(0, &lines).block;
    lines.push(Header::new("x-warmup", "wednesday"));
    let blocked = Encoder::new(4096, true).encode_section(0, &lines).block;
    let request = |sections: &[&Bytes]| {
        let shared = shared_with_encoder();
        let mut wire = BytesMut::new();
        for section in sections {
            Frame::Headers(Bytes::clone(section)).encode(&mut wire);
        }
        let mut stream = MockBidi::new(0);
        stream.feed(&wire);
        let request = RequestStream::new(Box::new(stream), Arc::clone(&shared), false);
        (request, shared)
    };
    let mut cx = cx();

    let (mut headers, shared) = request(&[&blocked]);
    assert!(headers.poll_headers(&mut cx).is_pending());
    assert_eq!(shared.take_waiters_for(&[0]).len(), 1, "headers");

    let (mut trailers, shared) = request(&[&plain, &blocked]);
    assert!(trailers.poll_headers(&mut cx).is_ready());
    assert_eq!(shared.take_waiters_for(&[0]).len(), 0, "nothing is blocked");
    assert!(trailers.poll_recv_trailers(&mut cx).is_pending());
    assert_eq!(shared.take_waiters_for(&[0]).len(), 1, "trailers");
    // The body before them is over.
    assert_eq!(trailers.poll_recv_data(&mut cx), Poll::Ready(Ok(None)));
}

// Requirement: a response that is cut short must not look complete (RFC 9114
// Section 4.1), whatever dropped its stream.
#[test]
fn a_response_without_an_end_is_reset_when_it_is_dropped() {
    for is_finished in [false, true] {
        let reset_code = Arc::new(parking_lot::Mutex::new(None));
        let stream = MockBidi {
            reset_code: reset_code.clone(),
            ..MockBidi::new(0)
        };
        let mut request = RequestStream::new(Box::new(stream), shared_with_encoder(), false);
        let head = request.poll_send_response(&mut cx(), StatusCode::OK, &HeaderMap::new());
        std::assert_matches!(head, Poll::Ready(Ok(())));
        if is_finished {
            std::assert_matches!(request.poll_finish(&mut cx()), Poll::Ready(Ok(())));
        }
        drop(request);
        let expected = (!is_finished).then(|| H3Error::Internal.code());
        assert_eq!(*reset_code.lock(), expected);
    }
}
