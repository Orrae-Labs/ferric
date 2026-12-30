//! What the HTTP/3 client makes of a server, also of a broken or hostile one. The
//! server is a plain `quinn` connection that writes and reads the frames itself.

#![cfg(feature = "h3-quinn")]
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a failed step must fail the test"
)]
#![expect(
    clippy::wildcard_enum_match_arm,
    reason = "each test looks for one case, and fails on or skips every other"
)]

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(super)` is the narrowest scope that reaches the tests; `pub` would trip `unreachable_pub`"
)]
mod quic;

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body::{Body as _, Frame as BodyFrame};
use http_body_util::{BodyExt as _, StreamBody, combinators::UnsyncBoxBody};
use quinn::{ConnectionError, Endpoint, ReadError, RecvStream, SendStream, VarInt};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;
use zincio_http::hpack::Header;
use zincio_http::qpack::{Decoder, Encoder};
use zincio_http::{
    Frame, FrameDecoder, Http3Client, Http3ClientDriver, Http3ClientError, Http3ClientOptions,
    Http3Readiness, Http3ResponseBody, Protocol, Settings,
};

const NO_ERROR: u32 = 0x100;
const STREAM_CREATION_ERROR: u32 = 0x103;
const CLOSED_CRITICAL_STREAM: u32 = 0x104;
const FRAME_UNEXPECTED: u32 = 0x105;
const FRAME_ERROR: u32 = 0x106;
const ID_ERROR: u32 = 0x108;
const MISSING_SETTINGS: u32 = 0x10a;
const REQUEST_REJECTED: u32 = 0x10b;
const REQUEST_CANCELLED: u32 = 0x10c;
const MESSAGE_ERROR: u32 = 0x10e;

const LONG: Duration = Duration::from_secs(20);
const SHORT: Duration = Duration::from_millis(100);

type TestBody = UnsyncBoxBody<Bytes, io::Error>;
type Driver = Http3ClientDriver<zincio_http::quinn::Connection, TestBody>;
type Received = Result<Response<Http3ResponseBody>, Http3ClientError>;

/// A server that has accepted one connection.
struct Peer {
    conn: quinn::Connection,
    control: SendStream,
    _endpoints: (Endpoint, Endpoint),
}

struct PeerOptions {
    max_requests: u32,
    settings: Settings,
}

impl Default for PeerOptions {
    fn default() -> Self {
        let mut settings = Settings::new();
        settings.insert(0x8, 1);
        Self {
            max_requests: 100,
            settings,
        }
    }
}

fn transport(max_requests: u32) -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(max_requests.into());
    transport.stream_receive_window(100_000u32.into());
    Arc::new(transport)
}

/// Whether the peer sends its settings as it should.
async fn connect(options: PeerOptions) -> (Http3Client<TestBody>, Peer) {
    connect_with(options, |driver| {
        tokio::spawn(driver);
    })
    .await
}

/// The same with a driver that `start` changes and spawns.
async fn connect_with(
    options: PeerOptions,
    start: impl FnOnce(Driver),
) -> (Http3Client<TestBody>, Peer) {
    let (client, mut peer) = connect_without_settings(options.max_requests, start).await;
    let mut start = BytesMut::from(&[0u8][..]);
    Frame::Settings(options.settings).encode(&mut start);
    peer.control.write_all(&start).await.unwrap();
    assert_eq!(client.does_extended_connect().await, Some(true));
    (client, peer)
}

async fn connect_without_settings(
    max_requests: u32,
    start: impl FnOnce(Driver),
) -> (Http3Client<TestBody>, Peer) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der: quinn::rustls::pki_types::CertificateDer<'static> = cert.cert.into();
    let key = quinn::rustls::pki_types::PrivateKeyDer::from(cert.signing_key);
    let mut config = quic::server_config(der.clone(), key);
    config.transport_config(transport(max_requests));
    let server = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let address = server.local_addr().unwrap();
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut config = quic::client_config(der);
    config.transport_config(transport(1));
    endpoint.set_default_client_config(config);
    let connecting = endpoint.connect(address, "localhost").unwrap();
    let (conn, client) = tokio::join!(
        async { server.accept().await.unwrap().await.unwrap() },
        async { connecting.await.unwrap() },
    );
    let opener = zincio_http::quinn::RequestOpener::new(client.clone());
    let (sender, driver) = zincio_http::client(
        zincio_http::quinn::Connection::new(client),
        opener,
        Http3ClientOptions::default(),
    );
    start(driver);
    let control = conn.open_uni().await.unwrap();
    let peer = Peer {
        conn,
        control,
        _endpoints: (server, endpoint),
    };
    (sender, peer)
}

impl Peer {
    async fn accept(&self) -> (SendStream, RecvStream) {
        tokio::time::timeout(LONG, self.conn.accept_bi())
            .await
            .unwrap()
            .unwrap()
    }

    /// The code that the client closes the connection with.
    async fn close_code(&self) -> u64 {
        match tokio::time::timeout(LONG, self.conn.closed())
            .await
            .unwrap()
        {
            ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
            error => panic!("{error}"),
        }
    }
}

fn head(fields: &[(&str, &str)]) -> Vec<u8> {
    let fields: Vec<_> = fields
        .iter()
        .map(|(name, value)| Header::new(name.as_bytes().to_vec(), value.as_bytes().to_vec()))
        .collect();
    let mut out = BytesMut::new();
    Frame::Headers(Encoder::new(0, true).encode_section(0, &fields).block).encode(&mut out);
    out.to_vec()
}

fn data(content: &[u8]) -> Vec<u8> {
    let mut out = BytesMut::new();
    Frame::Data(Bytes::copy_from_slice(content)).encode(&mut out);
    out.to_vec()
}

fn control_frame(frame: &Frame) -> Vec<u8> {
    let mut out = BytesMut::new();
    frame.encode(&mut out);
    out.to_vec()
}

/// Reads a request up to its end, as header sections with the content between.
async fn read_request(recv: &mut RecvStream) -> Result<Vec<String>, ReadError> {
    let mut decoder = FrameDecoder::new();
    let mut parts: Vec<String> = Vec::new();
    while let Some(chunk) = recv.read_chunk(usize::MAX, true).await? {
        decoder.extend(chunk.bytes);
        while let Some(frame) = decoder.next_frame().unwrap() {
            match frame {
                Frame::Headers(block) => {
                    let fields = Decoder::new(0, 0).decode_block(&block, 0).unwrap().unwrap();
                    let lines = fields.iter().map(|field| {
                        let name = String::from_utf8_lossy(field.name());
                        format!("{name}={}", String::from_utf8_lossy(field.value()))
                    });
                    parts.push(lines.collect::<Vec<_>>().join(" "));
                }
                Frame::Data(content) => parts.push(String::from_utf8(content.to_vec()).unwrap()),
                frame => panic!("{frame:?}"),
            }
        }
    }
    Ok(parts)
}

fn empty() -> TestBody {
    http_body_util::Empty::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

/// A body that is fed through a channel, and ends with it.
fn fed() -> (mpsc::Sender<io::Result<BodyFrame<Bytes>>>, TestBody) {
    let (sender, mut receiver) = mpsc::channel(1);
    let frames = futures_util::stream::poll_fn(move |cx| receiver.poll_recv(cx));
    (sender, StreamBody::new(frames).boxed_unsync())
}

fn request(method: Method, body: TestBody) -> Request<TestBody> {
    Request::builder()
        .method(method)
        .uri("https://localhost/path?query")
        .body(body)
        .unwrap()
}

async fn send(client: &Http3Client<TestBody>, request: Request<TestBody>) -> Received {
    tokio::time::timeout(LONG, client.send_request(request, |_, _| {}))
        .await
        .unwrap()
}

async fn get(client: &Http3Client<TestBody>) -> Received {
    send(client, request(Method::GET, empty())).await
}

/// Lets the peer answer a GET request with `answer`. Returns what the client got:
/// the content, or the error of the head or of the body.
async fn answer(
    client: &Http3Client<TestBody>,
    peer: &Peer,
    method: Method,
    answer: &[u8],
) -> (Result<Bytes, Http3ClientError>, SendStream, RecvStream) {
    let exchange = async {
        let response = send(client, request(method, empty())).await?;
        Ok(response.into_body().collect().await?.to_bytes())
    };
    let serve = async {
        let (mut send, recv) = peer.accept().await;
        send.write_all(answer).await.unwrap();
        // The client may have stopped it.
        let _stopped = send.finish();
        (send, recv)
    };
    let (received, (send, recv)) = tokio::join!(exchange, serve);
    (received, send, recv)
}

// Requirement: the pseudo-headers come first, nothing of the connection to the
// client goes on, and `Host` does not repeat `:authority` (RFC 9114 Sections 4.2 and
// 4.3.1). The content and the trailers arrive as they are.
#[tokio::test]
async fn a_request_arrives_whole() {
    let (client, peer) = connect(PeerOptions::default()).await;
    let (feed, body) = fed();
    let mut post = request(Method::POST, body);
    for (name, value) in [
        ("host", "other.example"),
        ("connection", "close"),
        ("transfer-encoding", "chunked"),
        ("te", "gzip"),
        ("X-Kept", "1"),
    ] {
        let name = http::HeaderName::from_bytes(name.as_bytes()).unwrap();
        post.headers_mut().insert(name, value.parse().unwrap());
    }
    let feeding = async {
        for part in ["one", "", "two"] {
            feed.send(Ok(BodyFrame::data(part.into()))).await.unwrap();
        }
        let trailers = HeaderMap::from_iter([("x-sum".parse().unwrap(), "5".parse().unwrap())]);
        feed.send(Ok(BodyFrame::trailers(trailers))).await.unwrap();
        drop(feed);
    };
    let serve = async {
        let (mut send, mut recv) = peer.accept().await;
        let parts = read_request(&mut recv).await.unwrap();
        send.write_all(&head(&[(":status", "204")])).await.unwrap();
        send.finish().unwrap();
        parts
    };
    let (response, (), parts) = tokio::join!(send(&client, post), feeding, serve);
    assert_eq!(response.unwrap().status(), StatusCode::NO_CONTENT);
    assert_eq!(
        parts,
        [
            ":method=POST :scheme=https :path=/path?query :authority=localhost x-kept=1",
            "one",
            "two",
            "x-sum=5",
        ]
    );
}

// Requirement: interim responses come before the final one, and trailers after the
// content (RFC 9114 Section 4.1).
#[tokio::test]
async fn a_response_arrives_whole() {
    let (client, peer) = connect(PeerOptions::default()).await;
    let mut interim = Vec::new();
    let exchange = client.send_request(request(Method::GET, empty()), |status, headers| {
        interim.push((status.as_u16(), headers.len()));
    });
    let serve = async {
        let (mut send, _recv) = peer.accept().await;
        let parts = [
            head(&[(":status", "103"), ("link", "</a.css>")]),
            head(&[(":status", "102")]),
            head(&[(":status", "200"), ("content-length", "4")]),
            data(b"bo"),
            data(b"dy"),
            head(&[("grpc-status", "0")]),
        ];
        send.write_all(&parts.concat()).await.unwrap();
        send.finish().unwrap();
        send
    };
    let (response, _send) = tokio::join!(exchange, serve);
    let response = response.unwrap();
    assert_eq!(response.body().size_hint().exact(), Some(4));
    let body = response.into_body().collect().await.unwrap();
    assert_eq!(body.trailers().unwrap()["grpc-status"], "0");
    assert_eq!(body.to_bytes(), "body");
    assert_eq!(interim, [(103, 1), (102, 0)]);
}

// Requirement: a malformed response is an error of its stream alone, which the client
// resets with H3_MESSAGE_ERROR (RFC 9114 Sections 4.1.2, 4.2, 4.3 and 4.5).
#[tokio::test]
async fn a_malformed_response_fails_only_its_request() {
    const OK: (&str, &str) = (":status", "200");
    let (client, peer) = connect(PeerOptions::default()).await;
    let cases = [
        head(&[("server", "x")]),
        head(&[(":status", "20")]),
        head(&[(":status", "101")]),
        head(&[OK, OK]),
        head(&[OK, (":path", "/")]),
        head(&[("server", "x"), OK]),
        head(&[OK, ("Server", "x")]),
        head(&[OK, ("connection", "close")]),
        head(&[OK, ("transfer-encoding", "chunked")]),
        head(&[OK, ("server", " x")]),
        head(&[OK, ("server", "a\nb")]),
        head(&[OK, ("content-length", "+1")]),
        head(&[OK, ("content-length", "1"), ("content-length", "2")]),
        [head(&[OK, ("content-length", "5")]), data(b"four")].concat(),
        [head(&[OK, ("content-length", "3")]), data(b"four")].concat(),
        [head(&[(":status", "204")]), data(b"four")].concat(),
        [head(&[OK]), head(&[(":status", "200")])].concat(),
        head(&[(":status", "103")]),
        Vec::new(),
    ];
    for (index, bytes) in cases.iter().enumerate() {
        let (received, send, _recv) = answer(&client, &peer, Method::GET, bytes).await;
        let error = received.expect_err(&format!("case {index}"));
        assert!(!error.is_unprocessed(), "case {index}: {error}");
        assert!(!error.is_connection_failure(), "case {index}: {error}");
        if let Ok(Some(code)) = send.stopped().await {
            assert_eq!(code, VarInt::from_u32(MESSAGE_ERROR), "case {index}");
        }
    }
    let ok = [head(&[OK, ("content-length", "4")]), data(b"four")].concat();
    let (received, ..) = answer(&client, &peer, Method::GET, &ok).await;
    assert_eq!(received.unwrap(), "four");
}

// Requirement: the answer to HEAD and a 304 can declare a length without having
// content (RFC 9114 Section 4.1.2).
#[tokio::test]
async fn a_response_without_content_can_declare_a_length() {
    let (client, peer) = connect(PeerOptions::default()).await;
    for (method, status) in [(Method::HEAD, "200"), (Method::GET, "304")] {
        let bytes = head(&[(":status", status), ("content-length", "1000")]);
        let (received, ..) = answer(&client, &peer, method.clone(), &bytes).await;
        assert_eq!(received.unwrap(), "");
        let with_content = [bytes, data(b"x")].concat();
        let (received, ..) = answer(&client, &peer, method, &with_content).await;
        received.unwrap_err();
    }
}

// Requirement: a violation of the connection's rules closes it with the code that
// RFC 9114 names, and the requests on it fail.
#[tokio::test]
async fn a_violation_closes_the_connection() {
    /// Where the server sends its bytes.
    #[derive(Clone, Copy, Debug)]
    enum On {
        Request,
        Control,
        NewStream,
    }
    let ok = head(&[(":status", "200")]);
    let promise = Frame::PushPromise {
        push_id: 0,
        field_section: Bytes::from_static(b"\0\0"),
    };
    let max_push_id = control_frame(&Frame::MaxPushId(1));
    let cases = [
        (On::Request, data(b"x"), FRAME_UNEXPECTED),
        (
            On::Request,
            control_frame(&Frame::Goaway(0)),
            FRAME_UNEXPECTED,
        ),
        // An incomplete frame at the end of the stream.
        (On::Request, vec![1, 9, 0], FRAME_ERROR),
        // Sections 4.6 and 7.2.5: this client allows no push.
        (On::Request, control_frame(&promise), ID_ERROR),
        (On::NewStream, vec![1, 0], ID_ERROR),
        (On::Control, control_frame(&Frame::CancelPush(0)), ID_ERROR),
        // Section 7.2.7: only a client sends it.
        (On::Control, max_push_id, FRAME_UNEXPECTED),
        (On::Control, ok, FRAME_UNEXPECTED),
        // Section 5.2: the ID of a stream that the client opens.
        (On::Control, control_frame(&Frame::Goaway(3)), ID_ERROR),
        // Section 6.2.1: there is only one control stream.
        (On::NewStream, vec![0], STREAM_CREATION_ERROR),
    ];
    for (on, bytes, code) in cases {
        let (client, mut peer) = connect(PeerOptions::default()).await;
        let serve = async {
            let (mut send, recv) = peer.accept().await;
            match on {
                On::Request => {
                    send.write_all(&bytes).await.unwrap();
                    send.finish().unwrap();
                }
                On::Control => peer.control.write_all(&bytes).await.unwrap(),
                On::NewStream => {
                    let mut stream = peer.conn.open_uni().await.unwrap();
                    stream.write_all(&bytes).await.unwrap();
                }
            }
            (peer.close_code().await, recv)
        };
        let (received, (closed_with, _recv)) = tokio::join!(get(&client), serve);
        assert_eq!(closed_with, u64::from(code), "{on:?} {bytes:?}");
        let error = received.unwrap_err();
        assert!(!error.is_unprocessed(), "{on:?} {bytes:?}: {error}");
        assert!(error.is_connection_failure(), "{on:?} {bytes:?}: {error}");
        assert_eq!(client.readiness(), Http3Readiness::Closed);
    }
}

// Requirement: the control stream begins with SETTINGS and never ends (RFC 9114
// Section 6.2.1).
#[tokio::test]
async fn a_control_stream_without_settings_or_with_an_end_closes_the_connection() {
    let goaway = [vec![0], control_frame(&Frame::Goaway(0))].concat();
    for (bytes, code) in [
        (goaway, MISSING_SETTINGS),
        (vec![0], CLOSED_CRITICAL_STREAM),
    ] {
        let (client, mut peer) = connect_without_settings(1, |driver| {
            tokio::spawn(driver);
        })
        .await;
        peer.control.write_all(&bytes).await.unwrap();
        if code == CLOSED_CRITICAL_STREAM {
            peer.control.finish().unwrap();
        }
        assert_eq!(peer.close_code().await, u64::from(code));
        assert_eq!(client.does_extended_connect().await, None);
    }
}

// Requirement: the server decides neither how much memory a head takes nor how many
// interim responses a request gets (RFC 9114 Section 10.5).
#[tokio::test]
async fn a_server_that_sends_too_much_is_cut_off() {
    let (client, peer) = connect(PeerOptions::default()).await;
    let long = "x".repeat(70_000);
    let large = head(&[(":status", "200"), ("x-large", &long)]);
    let (received, ..) = answer(&client, &peer, Method::GET, &large).await;
    assert!(!received.unwrap_err().is_connection_failure());

    let serve = async {
        let (mut send, recv) = peer.accept().await;
        let interim = head(&[(":status", "102")]);
        while send.write_all(&interim).await.is_ok() {}
        recv
    };
    let (received, _recv) = tokio::join!(get(&client), serve);
    let error = received.unwrap_err();
    assert!(error.to_string().contains("interim"), "{error}");
    let fine = head(&[(":status", "200")]);
    let (received, ..) = answer(&client, &peer, Method::GET, &fine).await;
    received.unwrap();
}

// Requirement: an upload that breaks off never looks complete to the server, and the
// request fails because of it, before the head of the response and after it.
#[tokio::test]
async fn a_broken_upload_is_reset() {
    let (client, peer) = connect(PeerOptions::default()).await;
    for is_answered in [false, true] {
        let (feed, body) = fed();
        let exchange = async {
            let response = send(&client, request(Method::POST, body)).await?;
            response.into_body().collect().await
        };
        let serve = async {
            feed.send(Ok(BodyFrame::data("part".into()))).await.unwrap();
            let (mut send, mut recv) = peer.accept().await;
            if is_answered {
                send.write_all(&head(&[(":status", "200")])).await.unwrap();
                tokio::time::sleep(SHORT).await;
            }
            feed.send(Err(io::Error::other("client gone")))
                .await
                .unwrap();
            (read_request(&mut recv).await, send)
        };
        let (received, (request, _send)) = tokio::join!(exchange, serve);
        let code = VarInt::from_u32(REQUEST_CANCELLED);
        assert_eq!(request, Err(ReadError::Reset(code)));
        let error = received.unwrap_err().to_string();
        assert!(error.contains("client gone"), "{error}");
    }
}

// Requirement: a request that nobody waits for any more is cancelled in both
// directions (RFC 9114 Section 4.1.1), before the head of the response and after it.
#[tokio::test]
async fn a_dropped_request_is_cancelled() {
    let (client, peer) = connect(PeerOptions::default()).await;
    for is_answered in [false, true] {
        let (feed, body) = fed();
        feed.send(Ok(BodyFrame::data("part".into()))).await.unwrap();
        let mut exchange = Box::pin(send(&client, request(Method::POST, body)));
        let (mut stream, mut recv) = tokio::select! {
            _ = &mut exchange => panic!("there is no answer yet"),
            stream = peer.accept() => stream,
        };
        if is_answered {
            stream
                .write_all(&head(&[(":status", "200")]))
                .await
                .unwrap();
            drop(exchange.await.unwrap());
        } else {
            drop(exchange);
        }
        let code = VarInt::from_u32(REQUEST_CANCELLED);
        assert_eq!(read_request(&mut recv).await, Err(ReadError::Reset(code)));
        assert_eq!(stream.stopped().await, Ok(Some(code)));
        // The body of the client goes with the request.
        tokio::time::timeout(LONG, feed.closed()).await.unwrap();
        assert_eq!(client.open_requests(), 0);
    }
}

// Requirement: the server can answer before it has the whole request, and stop the
// rest with H3_NO_ERROR. The answer counts (RFC 9114 Section 4.1).
#[tokio::test]
async fn an_early_answer_is_received() {
    let (client, peer) = connect(PeerOptions::default()).await;
    let (feed, body) = fed();
    let exchange = async {
        let response = send(&client, request(Method::POST, body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        response.into_body().collect().await.unwrap().to_bytes()
    };
    let serve = async {
        let (mut send, mut recv) = peer.accept().await;
        recv.stop(VarInt::from_u32(NO_ERROR)).unwrap();
        // The upload ends although its source is silent.
        tokio::time::timeout(LONG, feed.closed()).await.unwrap();
        let bytes = [head(&[(":status", "413")]), data(b"too long")].concat();
        send.write_all(&bytes).await.unwrap();
        send.finish().unwrap();
    };
    let (body, ()) = tokio::join!(exchange, serve);
    assert_eq!(body, "too long");
}

/// An answered request whose upload the server neither reads nor refuses.
async fn abandoned_upload(client: &Http3Client<TestBody>, peer: &Peer) -> (SendStream, RecvStream) {
    let (feed, body) = fed();
    let serve = async {
        // More than the window of the stream.
        let part = Bytes::from(vec![b'x'; 200_000]);
        feed.send(Ok(BodyFrame::data(part))).await.unwrap();
        let (mut send, recv) = peer.accept().await;
        send.write_all(&head(&[(":status", "413")])).await.unwrap();
        send.finish().unwrap();
        (send, recv)
    };
    let (response, streams) = tokio::join!(send(client, request(Method::POST, body)), serve);
    let body = response.unwrap().into_body().collect().await.unwrap();
    assert!(body.to_bytes().is_empty());
    // Whoever sent the body has left, which the client cannot see.
    drop(feed);
    streams
}

// Requirement: what is left of an upload after the end of the response is reset after
// the limit, and until then it goes on (RFC 9114 Section 4.1).
#[tokio::test]
async fn a_late_upload_is_limited() {
    const LIMIT: Duration = Duration::from_millis(300);
    let limit = || tokio::time::sleep(LIMIT);
    let (client, peer) = connect_with(PeerOptions::default(), |driver| {
        tokio::spawn(driver.limit_late_uploads(limit));
    })
    .await;
    let start = tokio::time::Instant::now();
    let (_send, mut recv) = abandoned_upload(&client, &peer).await;
    // The client cancels it, although nobody reads.
    let reset = tokio::time::timeout(LONG, recv.received_reset());
    let code = VarInt::from_u32(REQUEST_CANCELLED);
    assert_eq!(reset.await.unwrap(), Ok(Some(code)));
    assert!(start.elapsed() >= LIMIT);
    assert!(peer.conn.close_reason().is_none());
}

// Requirement: a connection that closes when it is idle does not wait for an upload
// that the server does not read after its answer.
#[tokio::test]
async fn a_late_upload_does_not_keep_a_closing_connection() {
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (client, peer) = connect_with(PeerOptions::default(), |driver| {
        tokio::spawn(driver.close_when_idle_after(async {
            stopped.await.unwrap();
        }));
    })
    .await;
    let _streams = abandoned_upload(&client, &peer).await;
    tokio::time::sleep(SHORT).await;
    assert!(peer.conn.close_reason().is_none());
    stop.send(()).unwrap();
    assert_eq!(peer.close_code().await, u64::from(NO_ERROR));
}

// Requirement: `:protocol` belongs to a CONNECT request only (RFC 9220 Section 3, RFC
// 8441 Section 4), whatever a server left in the extensions of a request.
#[tokio::test]
async fn an_ordinary_request_names_no_protocol() {
    let (client, peer) = connect(PeerOptions::default()).await;
    let mut converted = websocket();
    *converted.method_mut() = Method::GET;
    let serve = async {
        let (send, mut recv) = peer.accept().await;
        (read_request(&mut recv).await.unwrap(), send)
    };
    let exchange = tokio::time::timeout(SHORT, send(&client, converted));
    let (_no_answer, (parts, _send)) = tokio::join!(exchange, serve);
    assert_eq!(
        parts,
        [":method=GET :scheme=https :path=/path?query :authority=localhost"]
    );
}

// Requirement: only a request that the server surely did not process counts as such
// (RFC 9114 Sections 4.1.1 and 5.2).
#[tokio::test]
async fn unprocessed_requests_are_known() {
    for (code, is_unprocessed) in [
        (REQUEST_REJECTED, true),
        (REQUEST_CANCELLED, false),
        (NO_ERROR, false),
    ] {
        let (client, peer) = connect(PeerOptions::default()).await;
        let serve = async {
            let (mut send, _recv) = peer.accept().await;
            send.reset(VarInt::from_u32(code)).unwrap();
        };
        let (received, ()) = tokio::join!(get(&client), serve);
        assert_eq!(received.unwrap_err().is_unprocessed(), is_unprocessed);
    }

    let (client, peer) = connect(PeerOptions::default()).await;
    let serve = async {
        let _streams = peer.accept().await;
        peer.conn.close(VarInt::from_u32(NO_ERROR), b"");
    };
    let (received, ()) = tokio::join!(get(&client), serve);
    assert!(!received.unwrap_err().is_unprocessed());
    assert!(get(&client).await.unwrap_err().is_unprocessed());
}

// Requirement: after a GOAWAY, the earlier requests go on, the later ones were not
// processed, and there are no new ones (RFC 9114 Section 5.2).
#[tokio::test]
async fn a_goaway_ends_only_later_requests() {
    let (client, mut peer) = connect(PeerOptions::default()).await;
    let serve = async {
        let (mut first, _recv) = peer.accept().await;
        let second = peer.accept().await;
        let goaway = control_frame(&Frame::Goaway(second.0.id().into()));
        peer.control.write_all(&goaway).await.unwrap();
        tokio::time::sleep(SHORT).await;
        first.write_all(&head(&[(":status", "200")])).await.unwrap();
        first.finish().unwrap();
        second
    };
    let (first, second, _streams) = tokio::join!(get(&client), get(&client), serve);
    assert_eq!(first.unwrap().status(), StatusCode::OK);
    assert!(second.unwrap_err().is_unprocessed());
    assert_eq!(client.readiness(), Http3Readiness::Closed);
    assert!(get(&client).await.unwrap_err().is_unprocessed());
}

// Requirement: the client opens no more streams than the server allows, and knows when
// there is room again.
#[tokio::test]
async fn the_stream_limit_of_the_server_is_kept() {
    let options = PeerOptions {
        max_requests: 1,
        ..PeerOptions::default()
    };
    let (client, peer) = connect(options).await;
    assert_eq!(client.readiness(), Http3Readiness::Ready);
    let mut exchange = Box::pin(get(&client));
    let (mut stream, mut recv) = tokio::select! {
        _ = &mut exchange => panic!("there is no answer yet"),
        stream = peer.accept() => stream,
    };
    assert_eq!(client.readiness(), Http3Readiness::Full);
    assert!(get(&client).await.unwrap_err().is_unprocessed());
    read_request(&mut recv).await.unwrap();
    stream
        .write_all(&head(&[(":status", "200")]))
        .await
        .unwrap();
    stream.finish().unwrap();
    exchange.await.unwrap().into_body().collect().await.unwrap();
    assert!(
        tokio::time::timeout(LONG, client.wait_ready())
            .await
            .unwrap()
    );
    assert_eq!(client.readiness(), Http3Readiness::Ready);
}

// Requirement: a side that does not read holds the other one back, in both directions.
#[tokio::test]
async fn a_slow_reader_holds_the_sender_back() {
    static CHUNK: [u8; 50_000] = [0; 50_000];
    let (client, peer) = connect(PeerOptions::default()).await;
    let (feed, body) = fed();
    let mut exchange = Box::pin(send(&client, request(Method::POST, body)));
    let mut fed_chunks = 0;
    let filling = async {
        loop {
            let frame = Ok(BodyFrame::data(Bytes::from_static(&CHUNK)));
            let Ok(sent) = tokio::time::timeout(SHORT, feed.send(frame)).await else {
                return;
            };
            sent.unwrap();
            fed_chunks += 1;
        }
    };
    let (mut stream, mut recv) = tokio::select! {
        _ = &mut exchange => panic!("there is no answer yet"),
        (stream, ()) = async { tokio::join!(peer.accept(), filling) } => stream,
    };
    // The window has 100,000 bytes.
    assert!(fed_chunks < 10, "{fed_chunks}");
    drop(feed);
    let read = tokio::join!(read_request(&mut recv), async {
        stream
            .write_all(&head(&[(":status", "200")]))
            .await
            .unwrap();
        exchange.await.unwrap()
    });
    let length: usize = read.0.unwrap()[1..].iter().map(String::len).sum();
    assert_eq!(length, fed_chunks * CHUNK.len());

    let mut written = 0;
    while let Ok(sent) = tokio::time::timeout(SHORT, stream.write_all(&data(&CHUNK))).await {
        sent.unwrap();
        written += 1;
        assert!(written < 10);
    }
    let mut body = read.1.into_body();
    let first = body.frame().await.unwrap().unwrap();
    assert!(!first.into_data().unwrap().is_empty());
}

// Requirement: the connection stays open for the requests on it, and closes without an
// error once nobody can send another one.
#[tokio::test]
async fn an_unused_connection_is_closed() {
    let (client, peer) = connect(PeerOptions::default()).await;
    let second = client.clone();
    let mut exchange = Box::pin(async move { get(&second).await });
    let (mut stream, _recv) = tokio::select! {
        _ = &mut exchange => panic!("there is no answer yet"),
        stream = peer.accept() => stream,
    };
    drop(client);
    let bytes = [head(&[(":status", "200")]), data(b"late")].concat();
    stream.write_all(&bytes).await.unwrap();
    let response = exchange.await.unwrap();
    assert!(peer.conn.close_reason().is_none());
    stream.finish().unwrap();
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "late"
    );
    assert_eq!(peer.close_code().await, u64::from(NO_ERROR));
}

fn websocket() -> Request<TestBody> {
    let mut connect = request(Method::CONNECT, empty());
    connect
        .extensions_mut()
        .insert(Protocol::from_static("websocket"));
    connect
}

// Requirement: an accepted extended CONNECT is a tunnel of DATA frames (RFC 9220
// Section 3), whose ends are the ends of the stream.
#[tokio::test]
async fn a_tunnel_carries_bytes_both_ways() {
    let (client, peer) = connect(PeerOptions::default()).await;
    let serve = async {
        let (mut send, mut recv) = peer.accept().await;
        send.write_all(&head(&[(":status", "200")])).await.unwrap();
        send.write_all(&data(b"hello")).await.unwrap();
        let parts = read_request(&mut recv).await.unwrap();
        send.write_all(&data(b"bye")).await.unwrap();
        send.finish().unwrap();
        (parts, send)
    };
    let exchange = async {
        let response = send(&client, websocket()).await.unwrap();
        let Ok((mut tunnel, sending)) = response.into_body().into_tunnel(None) else {
            panic!("the server accepted it");
        };
        tokio::join!(sending, async {
            let mut hello = [0; 5];
            tunnel.read_exact(&mut hello).await.unwrap();
            assert_eq!(&hello, b"hello");
            tunnel.write_all(b"ping").await.unwrap();
            tunnel.shutdown().await.unwrap();
            let mut rest = Vec::new();
            tunnel.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"bye");
            drop(tunnel);
        });
    };
    let ((), (parts, _send)) = tokio::join!(exchange, serve);
    assert_eq!(
        parts,
        [
            ":method=CONNECT :scheme=https :path=/path?query :authority=localhost \
             :protocol=websocket",
            "ping",
        ]
    );
    assert_eq!(client.open_requests(), 0);
}

// Requirement: a tunnel that breaks off does not look complete to the server, and a
// refused one is an ordinary response.
#[tokio::test]
async fn a_tunnel_is_aborted_or_refused() {
    let (client, peer) = connect(PeerOptions::default()).await;
    let serve = async {
        let (mut send, mut recv) = peer.accept().await;
        send.write_all(&head(&[(":status", "200")])).await.unwrap();
        (read_request(&mut recv).await, send)
    };
    let exchange = async {
        let response = send(&client, websocket()).await.unwrap();
        let Ok((tunnel, sending)) = response.into_body().into_tunnel(None) else {
            panic!("the server accepted it");
        };
        tunnel.abort();
        sending.await;
    };
    let ((), (request, _send)) = tokio::join!(exchange, serve);
    let code = VarInt::from_u32(REQUEST_CANCELLED);
    assert_eq!(request, Err(ReadError::Reset(code)));

    let serve = async {
        let (mut send, mut recv) = peer.accept().await;
        let bytes = [head(&[(":status", "403")]), data(b"no")].concat();
        send.write_all(&bytes).await.unwrap();
        send.finish().unwrap();
        read_request(&mut recv).await.unwrap()
    };
    let (response, parts) = tokio::join!(send(&client, websocket()), serve);
    assert_eq!(parts.len(), 1);
    let Err(body) = response.unwrap().into_body().into_tunnel(None).map(|_| ()) else {
        panic!("the server refused it");
    };
    assert_eq!(body.collect().await.unwrap().to_bytes(), "no");
}

/// A body that must not be asked for anything.
struct Untouched;

impl http_body::Body for Untouched {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Bytes>, io::Error>>> {
        panic!("nothing may be read for a request that is not sent")
    }
}

// Requirement: a request with more fields than the server accepts is not sent (RFC
// 9114 Section 4.2.2).
#[tokio::test]
async fn a_request_beyond_the_field_limit_is_not_sent() {
    let mut options = PeerOptions::default();
    options.settings.insert(0x6, 300);
    let (client, peer) = connect(options).await;
    let mut large = request(Method::POST, Untouched.boxed_unsync());
    let long = "x".repeat(300).parse().unwrap();
    large.headers_mut().insert("x-large", long);
    let error = send(&client, large).await.unwrap_err();
    assert!(error.is_unprocessed(), "{error}");
    assert!(error.is_request_head_too_large(), "{error}");
    let fine = head(&[(":status", "200")]);
    let serve = async {
        // The stream of the refused request may show up as a reset one.
        loop {
            let (mut send, mut recv) = peer.accept().await;
            if read_request(&mut recv).await.is_ok() {
                send.write_all(&fine).await.unwrap();
                send.finish().unwrap();
                return;
            }
        }
    };
    let (received, ()) = tokio::join!(get(&client), serve);
    received.unwrap();
}
