//! What a client sees of a running HTTP/3 server when it does not behave
//! like an ordinary one: long frames, malformed messages, streams that are
//! cancelled, half closed or never read. The client is a plain `quinn`
//! connection that writes the frames itself.

#![cfg(feature = "h3-quinn")]
#![expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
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

use std::{
    convert::Infallible,
    future::Future,
    io::ErrorKind,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, mpsc},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use http::{Request, Response};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use quinn::Endpoint;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use zincio_http::{
    Frame, FrameDecoder, Http3, Http3Options, HttpProtocol, Incoming, Settings, Upgraded,
    hpack::Header,
    prepare_upgrade,
    qpack::{Decoder, Encoder},
};

const GET: [(&str, &str); 4] = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "localhost"),
    (":path", "/"),
];
const POST: [(&str, &str); 4] = [(":method", "POST"), GET[1], GET[2], GET[3]];

const CONNECT: [(&str, &str); 2] = [(":method", "CONNECT"), (":authority", "localhost:80")];
const WEBSOCKET: [(&str, &str); 5] = [
    (":method", "CONNECT"),
    (":protocol", "websocket"),
    GET[1],
    GET[2],
    GET[3],
];

/// What a request that is refused still sends.
static LATE_BODY: [u8; 200_000] = [0; 200_000];

type HandlerResult = Result<Response<BoxBody<Bytes, Infallible>>, Infallible>;
type HandlerFuture = Pin<Box<dyn Future<Output = HandlerResult>>>;

#[expect(
    clippy::unnecessary_wraps,
    reason = "it has the type of a handler result"
)]
fn respond(body: impl Into<Bytes>) -> HandlerResult {
    Ok(Response::new(Full::new(body.into()).boxed()))
}

/// Reads a whole request body: its length, or the error that ended it.
async fn body_len(mut body: Incoming) -> Result<u64, String> {
    let mut len = 0;
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.map_err(|error| error.to_string())?.into_data() {
            len += data.len() as u64;
        }
    }
    Ok(len)
}

/// A server on its own `zincio` runtime, and a client connection to it.
struct Pair {
    client: quinn::Connection,
    shutdown: CancellationToken,
    /// How the connection ended.
    result: mpsc::Receiver<std::io::Result<()>>,
    /// Its drop ends the runtime of the server. In a real server, the runtime
    /// and the tasks on it outlive a connection.
    _running: kanal::AsyncSender<()>,
    /// Closing an endpoint would close the connection.
    _endpoints: (Endpoint, Endpoint),
    /// Streams of the server that a test does not read. Their drop would refuse
    /// them, which closes the connection.
    unread: parking_lot::Mutex<Vec<quinn::RecvStream>>,
}

/// Passes datagrams between a client and the server at `server` on, each of them
/// after `delay`. Returns the address for the client.
async fn slow_path(server: SocketAddr, delay: Duration) -> SocketAddr {
    let near_client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let near_server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    near_server.connect(server).await.unwrap();
    let address = near_client.local_addr().unwrap();
    tokio::spawn(async move {
        let mut client = None;
        let (mut up, mut down) = (vec![0; 1 << 16], vec![0; 1 << 16]);
        loop {
            let (datagram, to) = tokio::select! {
                received = near_client.recv_from(&mut up) => {
                    let (length, from) = received.unwrap();
                    client = Some(from);
                    (up[..length].to_vec(), None)
                }
                received = near_server.recv(&mut down) => {
                    let Ok(length) = received else { return };
                    (down[..length].to_vec(), client)
                }
            };
            let (near_client, near_server) = (near_client.clone(), near_server.clone());
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                // The other side can be gone already.
                let _sent = match to {
                    Some(client) => near_client.send_to(&datagram, client).await,
                    None => near_server.send(&datagram).await,
                };
            });
        }
    });
    address
}

impl Pair {
    async fn new<F>(options: Http3Options, handler: F) -> Self
    where
        F: Fn(Request<Incoming>) -> HandlerFuture + Send + 'static,
    {
        Self::with_delay(options, None, handler).await
    }

    async fn with_delay<F>(options: Http3Options, delay: Option<Duration>, handler: F) -> Self
    where
        F: Fn(Request<Incoming>) -> HandlerFuture + Send + 'static,
    {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der: quinn::rustls::pki_types::CertificateDer<'static> = cert.cert.into();
        let server_config = quic::server_config(
            cert_der.clone(),
            quinn::rustls::pki_types::PrivateKeyDer::from(cert.signing_key),
        );
        let server = Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quic::client_config(cert_der));
        let mut address = server.local_addr().unwrap();
        if let Some(delay) = delay {
            address = slow_path(address, delay).await;
        }
        let connecting = client.connect(address, "localhost").unwrap();
        let (client_conn, server_conn) =
            tokio::join!(connecting, async { server.accept().await.unwrap().await });
        let server_conn = server_conn.unwrap();

        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let (result_tx, result_rx) = mpsc::channel();
        let (running, stopped) = kanal::bounded_async(1);
        std::thread::spawn(move || {
            let runtime = zincio::RuntimeBuilder::new()
                .enable_timer(true)
                .build()
                .unwrap();
            let connection = zincio_http::quinn::Connection::new(server_conn);
            let result = runtime.block_on(
                Http3::new(connection, options)
                    .graceful_shutdown_token(token)
                    .handle(handler),
            );
            let _received = result_tx.send(result);
            let _dropped = runtime.block_on(async move { stopped.recv().await });
        });
        Self {
            client: client_conn.unwrap(),
            shutdown,
            result: result_rx,
            _running: running,
            _endpoints: (server, client),
            unread: parking_lot::Mutex::default(),
        }
    }

    /// Opens the control stream, which stays open while the result lives.
    async fn settings(&self) -> quinn::SendStream {
        let mut wire = BytesMut::from(&[0x00][..]);
        Frame::Settings(Settings::new()).encode(&mut wire);
        let mut control = self.client.open_uni().await.unwrap();
        control.write_all(&wire).await.unwrap();
        control
    }

    /// Opens a request stream and sends a header section on it.
    async fn open(&self, fields: &[(&str, &str)]) -> (quinn::SendStream, Reply) {
        let (mut send, recv) = self.client.open_bi().await.unwrap();
        send.write_all(&headers(fields)).await.unwrap();
        (send, Reply::new(recv))
    }

    /// Sends a request without content and returns its status and content.
    async fn get(&self) -> (String, Vec<u8>) {
        let (mut send, reply) = self.open(&GET).await;
        send.finish().unwrap();
        reply.read().await.unwrap()
    }

    /// Accepts the unidirectional stream of the server with this type.
    async fn server_uni(&self, expected: u8) -> quinn::RecvStream {
        loop {
            let mut stream = self.client.accept_uni().await.unwrap();
            let mut ty = [0xff];
            stream.read_exact(&mut ty).await.unwrap();
            if ty == [expected] {
                return stream;
            }
            self.unread.lock().push(stream);
        }
    }

    /// The code that the server closes the connection with.
    async fn close_code(&self) -> u64 {
        match self.client.closed().await {
            quinn::ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
            other => panic!("not closed by the application: {other}"),
        }
    }

    /// Shuts the server down and expects a clean end.
    async fn stop(self) {
        self.shutdown.cancel();
        assert_eq!(self.close_code().await, 0x0100);
        self.result
            .recv_timeout(Duration::from_secs(5))
            .expect("the server ends")
            .expect("without an error");
    }
}

fn headers(fields: &[(&str, &str)]) -> Bytes {
    let fields: Vec<_> = fields
        .iter()
        .map(|(name, value)| {
            Header::new(
                Bytes::copy_from_slice(name.as_bytes()),
                Bytes::copy_from_slice(value.as_bytes()),
            )
        })
        .collect();
    let mut wire = BytesMut::new();
    Frame::Headers(Encoder::new(0, false).encode_section(0, &fields).block).encode(&mut wire);
    wire.freeze()
}

fn data(payload: &'static [u8]) -> Bytes {
    let mut wire = BytesMut::new();
    Frame::Data(Bytes::from_static(payload)).encode(&mut wire);
    wire.freeze()
}

/// The response side of a request stream.
struct Reply {
    recv: quinn::RecvStream,
    decoder: FrameDecoder,
}

impl Reply {
    fn new(recv: quinn::RecvStream) -> Self {
        Self {
            recv,
            decoder: FrameDecoder::new(),
        }
    }

    /// The next frame, `None` at the end, or the code of a reset.
    async fn frame(&mut self) -> Result<Option<Frame>, u64> {
        loop {
            if let Some(frame) = self.decoder.next_frame().unwrap() {
                return Ok(Some(frame));
            }
            match self.recv.read_chunk(usize::MAX, true).await {
                Ok(Some(chunk)) => self.decoder.extend(chunk.bytes),
                Ok(None) => {
                    assert!(!self.decoder.is_mid_frame(), "a frame is cut short");
                    return Ok(None);
                }
                Err(quinn::ReadError::Reset(code)) => return Err(code.into_inner()),
                Err(error) => panic!("{error}"),
            }
        }
    }

    /// Reads a control stream up to its GOAWAY.
    async fn goaway(&mut self) -> u64 {
        loop {
            if let Some(Frame::Goaway(id)) = self.frame().await.unwrap() {
                return id;
            }
        }
    }

    /// The status of the next response head.
    async fn status(&mut self) -> Result<String, u64> {
        let fields = self.head().await?;
        assert_eq!(fields[0].name(), b":status");
        Ok(String::from_utf8(fields[0].value().to_vec()).unwrap())
    }

    /// Reads the head of a response.
    async fn head(&mut self) -> Result<Vec<Header>, u64> {
        let Some(Frame::Headers(block)) = self.frame().await? else {
            panic!("expected a response head");
        };
        Ok(Decoder::new(0, 0).decode_block(&block, 0).unwrap().unwrap())
    }

    /// Reads a response to its end.
    async fn read(mut self) -> Result<(String, Vec<u8>), u64> {
        let status = self.status().await?;
        let mut content = Vec::new();
        while let Some(frame) = self.frame().await? {
            let Frame::Data(data) = frame else {
                panic!("unexpected {frame:?}");
            };
            content.extend_from_slice(&data);
        }
        Ok((status, content))
    }
}

/// A test that waits for something that never happens fails.
async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), future)
        .await
        .expect("the test takes too long")
}

// Requirement: a handler that does not read the body holds the client back,
// and one that reads it gets all of it, also when it is one long frame.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_data_frame_is_streamed_with_backpressure() {
    const LEN: usize = 64 * 1024 * 1024;
    within(async {
        let (read, may_read) = kanal::bounded_async::<()>(1);
        let pair = Pair::new(Http3Options::new(), move |request| {
            let may_read = may_read.clone();
            Box::pin(async move {
                may_read.recv().await.unwrap();
                let len = body_len(request.into_body()).await;
                respond(format!("{len:?}"))
            })
        })
        .await;
        let _control = pair.settings().await;
        let (mut send, reply) = pair.open(&POST).await;
        // The type and a 4 byte length.
        let mut frame = BytesMut::from(&[0x00][..]);
        frame.extend_from_slice(&(u32::try_from(LEN).unwrap() | 0b10 << 30).to_be_bytes());
        send.write_all(&frame).await.unwrap();

        let chunk = vec![0; 64 * 1024];
        let mut written = 0;
        while let Ok(count) =
            tokio::time::timeout(Duration::from_millis(300), send.write(&chunk)).await
        {
            written += count.unwrap();
        }
        assert!(
            written < 8 * 1024 * 1024,
            "{written} bytes without a reader"
        );

        read.send(()).await.unwrap();
        while written < LEN {
            let len = chunk.len().min(LEN - written);
            send.write_all(&chunk[..len]).await.unwrap();
            written += len;
        }
        send.finish().unwrap();
        let expected = format!("Ok({LEN})").into_bytes();
        assert_eq!(reply.read().await.unwrap(), ("200".into(), expected));
        pair.stop().await;
    })
    .await;
}

// Requirement: a large response arrives whole.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_response_arrives_whole() {
    const LEN: usize = 32 * 1024 * 1024;
    within(async {
        let pair = Pair::new(Http3Options::new(), |_| {
            Box::pin(async { respond(vec![7; LEN]) })
        })
        .await;
        let _control = pair.settings().await;
        let (_, content) = pair.get().await;
        assert!(content.len() == LEN && content.iter().all(|byte| *byte == 7));
        pair.stop().await;
    })
    .await;
}

// Requirement: the response to HEAD, a 204 and a 304 have no content (RFC 9110
// Section 6.4.1). A 204 has no `Content-Length` either, and the one of a 304 is
// that of the content that the client has (Section 8.6).
#[tokio::test(flavor = "multi_thread")]
async fn responses_without_content_end_with_their_header_section() {
    within(async {
        let pair = Pair::new(Http3Options::new(), |request| {
            Box::pin(async move {
                let mut response = respond("hello")?;
                let headers = request.headers();
                *response.status_mut() = headers["x-status"].to_str().unwrap().parse().unwrap();
                if let Some(length) = headers.get("x-length") {
                    response
                        .headers_mut()
                        .insert(http::header::CONTENT_LENGTH, length.clone());
                }
                Ok(response)
            })
        })
        .await;
        let _control = pair.settings().await;
        for (method, status, length, expected_length, expected_content) in [
            ("GET", "200", None, Some("5"), &b"hello"[..]),
            ("HEAD", "200", None, Some("5"), b""),
            ("HEAD", "200", Some("7"), Some("7"), b""),
            ("GET", "204", None, None, b""),
            ("GET", "204", Some("5"), None, b""),
            ("GET", "304", None, None, b""),
            ("GET", "304", Some("7"), Some("7"), b""),
        ] {
            let case = format!("{method} {status} {length:?}");
            let mut fields = GET.to_vec();
            fields[0].1 = method;
            fields.push(("x-status", status));
            fields.extend(length.map(|length| ("x-length", length)));
            let (mut send, mut reply) = pair.open(&fields).await;
            send.finish().unwrap();
            let Some(Frame::Headers(block)) = reply.frame().await.unwrap() else {
                panic!("{case}: no response head");
            };
            let head = Decoder::new(0, 0).decode_block(&block, 0).unwrap().unwrap();
            assert_eq!(head[0].value(), status.as_bytes(), "{case}");
            let declared = head.iter().find(|field| field.name() == b"content-length");
            assert_eq!(
                declared.map(Header::value),
                expected_length.map(str::as_bytes),
                "{case}"
            );
            let mut content = Vec::new();
            while let Some(frame) = reply.frame().await.unwrap() {
                let Frame::Data(data) = frame else {
                    panic!("{case}: unexpected {frame:?}");
                };
                content.extend_from_slice(&data);
            }
            assert_eq!(content, expected_content, "{case}");
        }
        pair.stop().await;
    })
    .await;
}

// Requirement: a field that was received as never indexed is sent on as never
// indexed (RFC 9204 Section 4.5.4), and no other field becomes so.
#[tokio::test(flavor = "multi_thread")]
async fn forwarded_fields_stay_never_indexed() {
    within(async {
        let pair = Pair::new(Http3Options::new(), |request| {
            Box::pin(async {
                let (request, body) = request.into_parts();
                let trailers = body.collect().await.unwrap().trailers().cloned();
                let body = Full::new(Bytes::new()).with_trailers(async move { trailers.map(Ok) });
                let mut response = Response::new(body.boxed());
                *response.headers_mut() = request.headers;
                Ok(response)
            })
        })
        .await;
        let _control = pair.settings().await;
        let fields = [
            Header::new("x-token", "a").with_never_indexed(true),
            Header::new("x-plain", "b"),
        ];
        let mut head = GET.map(|(name, value)| Header::new(name, value)).to_vec();
        head.extend(fields.clone());
        let mut encoder = Encoder::new(0, false);
        let mut wire = BytesMut::new();
        for section in [&head[..], &fields] {
            Frame::Headers(encoder.encode_section(0, section).block).encode(&mut wire);
        }
        let (mut send, recv) = pair.client.open_bi().await.unwrap();
        send.write_all(&wire).await.unwrap();
        send.finish().unwrap();
        let mut reply = Reply::new(recv);
        let mut sections = Vec::new();
        while let Some(frame) = reply.frame().await.unwrap() {
            if let Frame::Headers(block) = frame {
                let mut section = Decoder::new(0, 0).decode_block(&block, 0).unwrap().unwrap();
                section.retain(|field| field.name().starts_with(b"x-"));
                sections.push(section);
            }
        }
        assert_eq!(sections, [fields.clone(), fields]);
        pair.stop().await;
    })
    .await;
}

// Requirement: trailers come after all data (RFC 9114 Section 4.1), also when
// the data waits for the flow-control window of the client.
#[tokio::test(flavor = "multi_thread")]
async fn trailers_follow_data_that_waited_for_the_client() {
    const LENGTH: usize = 4 * 1024 * 1024;
    within(async {
        let pair = Pair::new(Http3Options::new(), |_| {
            Box::pin(async {
                let trailers = http::HeaderMap::from_iter([(
                    http::HeaderName::from_static("x-sum"),
                    http::HeaderValue::from_static("1"),
                )]);
                let body = Full::new(Bytes::from(vec![0; LENGTH]))
                    .with_trailers(async move { Some(Ok(trailers)) });
                Ok(Response::new(body.boxed()))
            })
        })
        .await;
        let _control = pair.settings().await;
        let (_send, mut reply) = pair.open(&GET).await;
        assert_eq!(reply.status().await.unwrap(), "200");
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut length = 0;
        let mut trailers = false;
        while let Some(frame) = reply.frame().await.unwrap() {
            assert!(!trailers, "{frame:?} after the trailers");
            match frame {
                Frame::Data(data) => length += data.len(),
                Frame::Headers(_) => trailers = true,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!((length, trailers), (LENGTH, true));
        pair.stop().await;
    })
    .await;
}

// Requirement: content that is longer or shorter than `content-length` makes
// the request malformed (RFC 9114 Section 4.1.2). The application gets an
// error, never the end of a body, and no byte beyond the declared length.
#[tokio::test(flavor = "multi_thread")]
async fn content_must_match_content_length() {
    within(async {
        let (seen_tx, seen) = kanal::unbounded_async();
        let pair = Pair::new(Http3Options::new(), move |request| {
            let seen_tx = seen_tx.clone();
            Box::pin(async move {
                let mut body = request.into_body();
                let mut content = Vec::new();
                let mut failed = false;
                while let Some(frame) = body.frame().await {
                    match frame.map(http_body::Frame::into_data) {
                        Ok(Ok(data)) => content.extend_from_slice(&data),
                        Ok(Err(_trailers)) => {}
                        Err(_) => failed = true,
                    }
                }
                seen_tx.send((content, failed)).await.unwrap();
                respond("done")
            })
        })
        .await;
        let _control = pair.settings().await;
        let trailers = headers(&[("x-end", "1")]);
        for (length, body, content, malformed) in [
            ("5", vec![data(b"hel"), data(b"lo")], &b"hello"[..], false),
            ("5", vec![data(b"hello"), trailers.clone()], b"hello", false),
            ("0", vec![], b"", false),
            ("5", vec![data(b"hel")], b"hel", true),
            ("5", vec![], b"", true),
            ("5", vec![data(b"hel"), trailers], b"hel", true),
            ("5", vec![data(b"hello"), data(b"x")], b"hello", true),
        ] {
            let mut fields = POST.to_vec();
            fields.push(("content-length", length));
            let (mut send, reply) = pair.open(&fields).await;
            for frame in body {
                send.write_all(&frame).await.unwrap();
            }
            // Refused when the server has already stopped the stream.
            let _already_closed = send.finish();
            let expected = if malformed {
                Err(0x010e)
            } else {
                Ok(("200".into(), b"done".to_vec()))
            };
            assert_eq!(reply.read().await, expected, "{length} {content:?}");
            assert_eq!(seen.recv().await.unwrap(), (content.to_vec(), malformed));
        }
        // The connection goes on.
        assert_eq!(pair.get().await.0, "200");
        pair.stop().await;
    })
    .await;
}

// Requirement: a connection error in a request body closes the connection
// with its code, also when the application ignores the body error.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_error_in_a_body_closes_the_connection() {
    for (bytes, code) in [
        // A SETTINGS frame, and a DATA frame that the end cuts short.
        (&[0x04, 0x00][..], 0x0105),
        (&[0x00, 0x05, b'x'], 0x0106),
    ] {
        within(async {
            let pair = Pair::new(Http3Options::new(), |request| {
                Box::pin(async move {
                    let _body = body_len(request.into_body()).await;
                    std::future::pending().await
                })
            })
            .await;
            let _control = pair.settings().await;
            let (mut send, _reply) = pair.open(&POST).await;
            send.write_all(bytes).await.unwrap();
            send.finish().unwrap();
            assert_eq!(pair.close_code().await, code);
        })
        .await;
    }
}

// Requirement: a response does not wait for the SETTINGS of the client
// (RFC 9114 Section 7.2.4.2).
#[tokio::test(flavor = "multi_thread")]
async fn a_response_does_not_wait_for_settings() {
    within(async {
        let pair = Pair::new(Http3Options::new(), |_| Box::pin(async { respond("ok") })).await;
        assert_eq!(pair.get().await, ("200".into(), b"ok".to_vec()));
        pair.stop().await;
    })
    .await;
}

// Requirement: a response that waits for the client to read does not keep the
// request body from being read, as the client may wait for that first.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_is_read_while_the_response_waits() {
    const LEN: usize = 16 * 1024 * 1024;
    static CHUNK: [u8; 64 * 1024] = [0; 64 * 1024];
    within(async {
        let (read_tx, read) = kanal::bounded_async(1);
        let pair = Pair::new(Http3Options::new(), move |request| {
            let read_tx = read_tx.clone();
            Box::pin(async move {
                zincio::spawn(async move {
                    // Lets the response fill the window of the client first.
                    zincio::time::sleep(Duration::from_millis(300)).await;
                    let len = body_len(request.into_body()).await;
                    read_tx.send(len).await.unwrap();
                });
                respond(vec![7; LEN])
            })
        })
        .await;
        let _control = pair.settings().await;
        let (mut send, reply) = pair.open(&POST).await;
        for _ in 0..LEN / CHUNK.len() {
            send.write_all(&data(&CHUNK)).await.unwrap();
        }
        send.finish().unwrap();
        assert_eq!(read.recv().await.unwrap(), Ok(LEN as u64));
        assert_eq!(reply.read().await.unwrap().1.len(), LEN);
        pair.stop().await;
    })
    .await;
}

// Requirement: at a shutdown, the requests that were accepted are answered.
// The GOAWAY names the first request that is not, and such a request is
// rejected in both directions, so the client knows that it can retry it (RFC
// 9114 Sections 4.1.1 and 5.2).
#[tokio::test(flavor = "multi_thread")]
async fn a_shutdown_answers_accepted_requests_and_rejects_later_ones() {
    within(async {
        let (finish, may_finish) = kanal::bounded_async::<()>(1);
        let (started_tx, started) = kanal::bounded_async::<()>(1);
        let pair = Pair::new(Http3Options::new(), move |_| {
            let may_finish = may_finish.clone();
            let started_tx = started_tx.clone();
            Box::pin(async move {
                started_tx.send(()).await.unwrap();
                may_finish.recv().await.unwrap();
                respond("ok")
            })
        })
        .await;
        let _control = pair.settings().await;
        let (mut send, accepted) = pair.open(&GET).await;
        send.finish().unwrap();
        started.recv().await.unwrap();
        let mut control = Reply::new(pair.server_uni(0x00).await);
        pair.shutdown.cancel();
        assert_eq!(control.goaway().await, 4);

        let (send, rejected) = pair.open(&POST).await;
        assert_eq!(rejected.read().await, Err(0x010b));
        assert_eq!(
            send.stopped().await.unwrap().map(quinn::VarInt::into_inner),
            Some(0x010b)
        );

        finish.send(()).await.unwrap();
        assert_eq!(
            accepted.read().await.unwrap(),
            ("200".into(), b"ok".to_vec())
        );
        pair.stop().await;
    })
    .await;
}

// Requirement: uploads that a client starts during a shutdown don't keep the
// accepted requests from their end (RFC 9114 Section 5.2). Together, they are
// larger than the window of the connection.
#[tokio::test(flavor = "multi_thread")]
async fn uploads_that_cross_a_shutdown_do_not_end_the_connection() {
    within(async {
        let (started_tx, started) = kanal::bounded_async::<()>(1);
        let pair = Pair::new(Http3Options::new(), move |request| {
            let started_tx = started_tx.clone();
            Box::pin(async move {
                started_tx.send(()).await.unwrap();
                let len = body_len(request.into_body()).await.unwrap();
                respond(len.to_string())
            })
        })
        .await;
        let _control = pair.settings().await;
        let (mut send, accepted) = pair.open(&POST).await;
        send.write_all(&data(b"first")).await.unwrap();
        started.recv().await.unwrap();
        let mut control = Reply::new(pair.server_uni(0x00).await);
        pair.shutdown.cancel();
        assert_eq!(control.goaway().await, 4);

        for _ in 0..100 {
            let (mut late, rejected) = pair.open(&POST).await;
            // Ends as soon as the server refuses the stream.
            let _refused = late.write_all(&data(&LATE_BODY)).await;
            assert_eq!(rejected.read().await, Err(0x010b));
        }

        send.write_all(&data(b"second")).await.unwrap();
        send.finish().unwrap();
        assert_eq!(
            accepted.read().await.unwrap(),
            ("200".into(), b"11".to_vec())
        );
        pair.stop().await;
    })
    .await;
}

// Requirement: a GOAWAY of a server that accepted nothing says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_shutdown_without_requests_accepts_none() {
    within(async {
        let pair = Pair::new(Http3Options::new(), |_| Box::pin(async { respond("ok") })).await;
        let _control = pair.settings().await;
        let mut control = Reply::new(pair.server_uni(0x00).await);
        let (id, ()) = tokio::join!(control.goaway(), async { pair.shutdown.cancel() });
        assert_eq!(id, 0);
        pair.stop().await;
    })
    .await;
}

/// Accepts a CONNECT and runs `tunnel` on it.
fn tunnel<F, Fut>(mut request: Request<Incoming>, tunnel: F) -> HandlerFuture
where
    F: FnOnce(Upgraded) -> Fut + 'static,
    Fut: Future<Output = ()> + 'static,
{
    let upgrade = prepare_upgrade(&mut request).expect("a CONNECT can be upgraded");
    zincio::spawn(async move { tunnel(upgrade.await.expect("the upgrade")).await });
    let mut response = respond("");
    if let Ok(response) = &mut response {
        let length = http::HeaderValue::from_static("0");
        response
            .headers_mut()
            .insert(http::header::CONTENT_LENGTH, length);
    }
    Box::pin(std::future::ready(response))
}

impl Reply {
    /// Reads `len` bytes of a tunnel.
    async fn tunnel_data(&mut self, len: usize) -> Vec<u8> {
        let mut content = Vec::new();
        while content.len() < len {
            let Some(Frame::Data(data)) = self.frame().await.unwrap() else {
                panic!("the tunnel ended");
            };
            content.extend_from_slice(&data);
        }
        content
    }
}

// Requirement: a tunnel carries data in both directions at once, more than
// any buffer on the way holds, and each direction ends on its own (RFC 9114
// Section 4.4). The connection stays usable, and a shutdown waits for the
// tunnel, but no longer.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_echoes_and_closes_each_direction_on_its_own() {
    const LEN: usize = 8 * 1024 * 1024;
    static CHUNK: [u8; 64 * 1024] = [7; 64 * 1024];
    for connect in [&CONNECT[..], &WEBSOCKET] {
        within(async {
            let options = Http3Options::new().enable_connect_protocol(true);
            let pair = Pair::new(options, |request| {
                if request.method() != http::Method::CONNECT {
                    return Box::pin(async { respond("ok") });
                }
                tunnel(request, |upgraded| async {
                    let (mut read, mut write) = tokio::io::split(upgraded);
                    assert_eq!(
                        tokio::io::copy(&mut read, &mut write).await.unwrap(),
                        LEN as u64
                    );
                    // The client has ended its direction, this one still works.
                    write.write_all(b"last").await.unwrap();
                    write.shutdown().await.unwrap();
                })
            })
            .await;
            let _control = pair.settings().await;
            let (mut send, mut reply) = pair.open(connect).await;
            let head = reply.head().await.unwrap();
            assert_eq!(head[0].value(), b"200");
            // RFC 9110 Section 9.3.6.
            assert!(head.iter().all(|field| field.name() != b"content-length"));
            let ((), echo) = tokio::join!(
                async {
                    for _ in 0..LEN / CHUNK.len() {
                        send.write_all(&data(&CHUNK)).await.unwrap();
                    }
                },
                reply.tunnel_data(LEN)
            );
            assert!(echo.len() == LEN && echo.iter().all(|byte| *byte == 7));

            assert_eq!(pair.get().await.1, b"ok");
            pair.shutdown.cancel();
            send.finish().unwrap();
            assert_eq!(reply.tunnel_data(4).await, b"last");
            assert_eq!(reply.frame().await, Ok(None));
            pair.stop().await;
        })
        .await;
    }
}

// Requirement: the server can end its direction first and still read.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_can_read_after_its_shutdown() {
    within(async {
        let (seen_tx, seen) = kanal::bounded_async(1);
        let pair = Pair::new(Http3Options::new(), move |request| {
            let seen_tx = seen_tx.clone();
            tunnel(request, |mut upgraded| async move {
                upgraded.write_all(b"bye").await.unwrap();
                upgraded.shutdown().await.unwrap();
                let mut rest = Vec::new();
                upgraded.read_to_end(&mut rest).await.unwrap();
                seen_tx.send(rest).await.unwrap();
            })
        })
        .await;
        let _control = pair.settings().await;
        let (mut send, reply) = pair.open(&CONNECT).await;
        assert_eq!(reply.read().await.unwrap(), ("200".into(), b"bye".to_vec()));
        send.write_all(&data(b"still here")).await.unwrap();
        send.finish().unwrap();
        assert_eq!(seen.recv().await.unwrap(), b"still here");
        pair.stop().await;
    })
    .await;
}

// Requirement: a client whose tunnel is dropped before its own end learns that
// its data is lost.
#[tokio::test(flavor = "multi_thread")]
async fn dropping_a_tunnel_cancels_the_stream() {
    within(async {
        let pair = Pair::new(Http3Options::new(), |request| {
            tunnel(request, |mut upgraded| async move {
                upgraded.shutdown().await.unwrap();
            })
        })
        .await;
        let _control = pair.settings().await;
        let (send, reply) = pair.open(&CONNECT).await;
        assert_eq!(reply.read().await.unwrap(), ("200".into(), Vec::new()));
        let stopped = send.stopped().await.unwrap();
        assert_eq!(stopped.map(quinn::VarInt::into_inner), Some(0x010c));
        pair.stop().await;
    })
    .await;
}

// Requirement: a proxy tells the client that the connection to the target broke
// off with a reset of type H3_CONNECT_ERROR (RFC 9114 Section 4.4), and the
// client of an extended CONNECT with H3_REQUEST_CANCELLED (RFC 9220 Section 3).
// This does not wait for a client that takes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_aborted_tunnel_resets_the_stream() {
    for (connect, code) in [(&CONNECT[..], 0x010f), (&WEBSOCKET, 0x010c)] {
        for is_full in [false, true] {
            within(async {
                let options = Http3Options::new().enable_connect_protocol(true);
                let pair = Pair::new(options, move |request| {
                    tunnel(request, move |mut upgraded| async move {
                        if is_full {
                            fill(&mut upgraded).await;
                        }
                        upgraded.abort();
                    })
                })
                .await;
                let _control = pair.settings().await;
                let (send, reply) = pair.open(connect).await;
                let stopped = send.stopped().await.unwrap();
                assert_eq!(stopped.map(quinn::VarInt::into_inner), Some(code));
                assert_eq!(reply.read().await, Err(code));
                pair.stop().await;
            })
            .await;
        }
    }
}

/// Writes until the client takes nothing for some time. Returns how much was
/// written.
async fn fill(upgraded: &mut Upgraded) -> usize {
    let mut written = 0;
    while let Ok(count) =
        zincio::time::timeout(Duration::from_millis(300), upgraded.write(&[0; 16384])).await
    {
        written += count.unwrap();
    }
    written
}

// Requirement: after the application has let go of a tunnel, a client that takes
// nothing holds it for the write timeout at most. Until then the end is not lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_tunnel_does_not_wait_forever_for_the_client() {
    for reads in [true, false] {
        within(async {
            let options = Http3Options::new().write_timeout(Some(Duration::from_secs(1)));
            let (written_tx, written) = kanal::bounded_async(1);
            let pair = Pair::new(options, move |request| {
                let written_tx = written_tx.clone();
                tunnel(request, |mut upgraded| async move {
                    written_tx.send(fill(&mut upgraded).await).await.unwrap();
                })
            })
            .await;
            let _control = pair.settings().await;
            let (send, reply) = pair.open(&CONNECT).await;
            let written = written.recv().await.unwrap();
            if reads {
                let (_, content) = reply.read().await.unwrap();
                assert_eq!(content.len(), written);
            } else {
                let stopped = send.stopped().await.unwrap();
                assert_eq!(stopped.map(quinn::VarInt::into_inner), Some(0x010c));
                assert_eq!(reply.read().await, Err(0x010c));
            }
            pair.stop().await;
        })
        .await;
    }
}

// Requirement: a slow receiver holds the sender back in both directions, and all
// data arrives in the end.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_holds_the_sender_back() {
    const LIMIT: usize = 8 * 1024 * 1024;
    const LEN: usize = 32 * 1024 * 1024;
    within(async {
        let (count_tx, counts) = kanal::bounded_async(1);
        let (read, may_read) = kanal::bounded_async::<()>(1);
        let pair = Pair::new(Http3Options::new(), move |request| {
            let (count_tx, may_read) = (count_tx.clone(), may_read.clone());
            tunnel(request, |mut upgraded| async move {
                count_tx.send(fill(&mut upgraded).await).await.unwrap();
                may_read.recv().await.unwrap();
                let mut received = 0;
                let mut content = vec![0; 65536];
                loop {
                    match upgraded.read(&mut content).await.unwrap() {
                        0 => break,
                        count => received += count,
                    }
                }
                count_tx.send(received).await.unwrap();
                upgraded.shutdown().await.unwrap();
            })
        })
        .await;
        let _control = pair.settings().await;
        let (mut send, reply) = pair.open(&CONNECT).await;
        let downloaded = counts.recv().await.unwrap();
        assert!((1..LIMIT).contains(&downloaded), "{downloaded}");

        // One frame: its type and a 4 byte length.
        let mut frame = BytesMut::from(&[0x00][..]);
        frame.extend_from_slice(&(u32::try_from(LEN).unwrap() | 0b10 << 30).to_be_bytes());
        send.write_all(&frame).await.unwrap();
        let chunk = vec![0; 64 * 1024];
        let mut uploaded = 0;
        while let Ok(count) =
            tokio::time::timeout(Duration::from_millis(300), send.write(&chunk)).await
        {
            uploaded += count.unwrap();
        }
        assert!((1..LIMIT).contains(&uploaded), "{uploaded}");

        read.send(()).await.unwrap();
        while uploaded < LEN {
            let length = chunk.len().min(LEN - uploaded);
            send.write_all(&chunk[..length]).await.unwrap();
            uploaded += length;
        }
        send.finish().unwrap();
        assert_eq!(counts.recv().await.unwrap(), LEN);
        assert_eq!(reply.read().await.unwrap().1.len(), downloaded);
        pair.stop().await;
    })
    .await;
}

// Requirement: the end of a tunnel reaches a client that is far away, also when
// the server shuts down at that moment.
#[tokio::test(flavor = "multi_thread")]
async fn a_shutdown_does_not_cut_the_end_of_a_tunnel() {
    const LEN: usize = 100_000;
    within(async {
        let (ended_tx, ended) = kanal::bounded_async(1);
        let delay = Some(Duration::from_millis(150));
        let pair = Pair::with_delay(Http3Options::new(), delay, move |request| {
            let ended_tx = ended_tx.clone();
            tunnel(request, |mut upgraded| async move {
                upgraded.read_u8().await.unwrap_err();
                upgraded.write_all(&vec![7; LEN]).await.unwrap();
                upgraded.shutdown().await.unwrap();
                drop(upgraded);
                ended_tx.send(()).await.unwrap();
            })
        })
        .await;
        let _control = pair.settings().await;
        let (mut send, mut reply) = pair.open(&CONNECT).await;
        send.finish().unwrap();
        ended.recv().await.unwrap();
        pair.shutdown.cancel();
        assert_eq!(reply.status().await.unwrap(), "200");
        assert_eq!(reply.tunnel_data(LEN).await, vec![7; LEN]);
        assert_eq!(reply.frame().await, Ok(None));
        pair.stop().await;
    })
    .await;
}

// Requirement: a client that stops reading a silent tunnel, or is gone, ends it
// for the application in both directions, although nothing is sent (RFC 9114
// Section 4.4). What the client had sent before can still be read.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_tunnel_ends_with_its_client() {
    for end in ["stop", "close"] {
        within(async {
            let (seen_tx, seen) = kanal::bounded_async(1);
            let pair = Pair::new(Http3Options::new(), move |request| {
                let seen_tx = seen_tx.clone();
                tunnel(request, |mut upgraded| async move {
                    upgraded.client_left().await;
                    let mut content = Vec::new();
                    let read = upgraded.read_to_end(&mut content).await;
                    let written = upgraded.write_all(b"late").await;
                    upgraded.abort();
                    let errors = [read.map(drop), written].map(|end| end.unwrap_err().kind());
                    seen_tx.send((content, errors)).await.unwrap();
                })
            })
            .await;
            let _control = pair.settings().await;
            let (mut send, mut reply) = pair.open(&CONNECT).await;
            assert_eq!(reply.status().await.unwrap(), "200");
            send.write_all(&data(b"before")).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            if end == "stop" {
                reply.recv.stop(0x010c_u32.into()).unwrap();
                let stopped = send.stopped().await.unwrap();
                assert_eq!(stopped.map(quinn::VarInt::into_inner), Some(0x010c));
            } else {
                pair.client.close(0x0100_u32.into(), b"");
            }
            let (content, errors) = seen.recv().await.unwrap();
            assert_eq!(content, b"before", "{end}");
            assert_eq!(errors, [ErrorKind::ConnectionReset, ErrorKind::BrokenPipe]);
            if end == "stop" {
                pair.stop().await;
            }
        })
        .await;
    }
}

// Requirement: a client that resets its side of a tunnel gets a reset of the
// other one (RFC 9114 Section 4.4).
#[tokio::test(flavor = "multi_thread")]
async fn a_reset_of_a_tunnel_ends_both_directions() {
    within(async {
        let pair = Pair::new(Http3Options::new(), |request| {
            tunnel(request, |mut upgraded| async move {
                assert!(upgraded.read_u8().await.is_err());
                upgraded.abort();
            })
        })
        .await;
        let _control = pair.settings().await;
        let (mut send, mut reply) = pair.open(&CONNECT).await;
        assert_eq!(reply.status().await.unwrap(), "200");
        send.reset(0x010c_u32.into()).unwrap();
        assert_eq!(reply.read().await, Err(0x010c));
        pair.stop().await;
    })
    .await;
}

// Requirement: a tunnel has only DATA frames. Other known frames are an error of
// the connection, and unknown ones are skipped (RFC 9114 Sections 4.4 and 9).
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_takes_only_data_frames() {
    let wire = |frame: Frame| {
        let mut wire = BytesMut::new();
        frame.encode(&mut wire);
        wire.freeze()
    };
    let unknown = Bytes::from_static(&[0x21, 0x02, 0xff, 0xff]);
    for (frame, is_allowed) in [
        (unknown, true),
        (headers(&[("x-end", "1")]), false),
        (wire(Frame::Goaway(0)), false),
        (wire(Frame::Settings(Settings::new())), false),
    ] {
        within(async {
            let pair = Pair::new(Http3Options::new(), |request| {
                tunnel(request, |upgraded| async {
                    let (mut read, mut write) = tokio::io::split(upgraded);
                    let _copied = tokio::io::copy(&mut read, &mut write).await;
                    let _ended = write.shutdown().await;
                })
            })
            .await;
            let _control = pair.settings().await;
            let (mut send, mut reply) = pair.open(&CONNECT).await;
            send.write_all(&data(b"one")).await.unwrap();
            assert_eq!(reply.status().await.unwrap(), "200");
            assert_eq!(reply.tunnel_data(3).await, b"one");
            send.write_all(&frame).await.unwrap();
            if is_allowed {
                send.write_all(&data(b"two")).await.unwrap();
                assert_eq!(reply.tunnel_data(3).await, b"two");
                send.finish().unwrap();
                pair.stop().await;
            } else {
                assert_eq!(pair.close_code().await, 0x0105);
            }
        })
        .await;
    }
}

// Requirement: a client that resets a tunnel, stops reading it, breaks its
// framing or closes the connection ends it for the application, on the side
// that is concerned.
#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_reports_its_end_to_the_application() {
    for end in ["reset", "stop", "trailers", "close"] {
        within(async {
            let (seen_tx, seen) = kanal::bounded_async(1);
            let pair = Pair::new(Http3Options::new(), move |request| {
                let seen_tx = seen_tx.clone();
                tunnel(request, move |mut upgraded| async move {
                    let failed = if end == "stop" {
                        while upgraded.write_all(&[0; 4096]).await.is_ok() {}
                        true
                    } else {
                        upgraded.read_u8().await.is_err()
                    };
                    seen_tx.send(failed).await.unwrap();
                })
            })
            .await;
            let _control = pair.settings().await;
            let (mut send, mut reply) = pair.open(&CONNECT).await;
            assert_eq!(reply.status().await.unwrap(), "200");
            match end {
                "reset" => send.reset(0x010fu32.into()).unwrap(),
                "stop" => reply.recv.stop(0x010fu32.into()).unwrap(),
                "trailers" => send.write_all(&headers(&[("x-end", "1")])).await.unwrap(),
                _ => pair.client.close(0x0100u32.into(), b""),
            }
            assert!(seen.recv().await.unwrap(), "{end}");
            match end {
                "trailers" => assert_eq!(pair.close_code().await, 0x0105),
                "close" => {
                    let served = pair.result.recv_timeout(Duration::from_secs(5));
                    assert!(served.is_ok(), "the server ends");
                }
                _ => pair.stop().await,
            }
        })
        .await;
    }
}

// Requirement: the client learns at once which field sections were processed
// (RFC 9204 Sections 2.2.2.1 and 2.2.2.2), also when it sends nothing more on
// its encoder stream, as it can reuse the memory of its table only then.
#[tokio::test(flavor = "multi_thread")]
async fn qpack_acknowledgments_do_not_wait_for_the_encoder_stream() {
    within(async {
        let options = Http3Options::new()
            .qpack_max_table_capacity(4096)
            .qpack_blocked_streams(16);
        let pair = Pair::new(options, |_| {
            Box::pin(async {
                zincio::time::sleep(Duration::from_millis(100)).await;
                respond("ok")
            })
        })
        .await;
        let _control = pair.settings().await;
        let mut encoder = Encoder::new(4096, false);
        let mut fields: Vec<_> = GET
            .map(|(name, value)| Header::new(Bytes::from(name), Bytes::from(value)))
            .to_vec();
        fields.push(Header::new("x-name", "value"));
        let mut encoder_stream = pair.client.open_uni().await.unwrap();
        encoder_stream.write_all(&[0x02]).await.unwrap();
        let mut acknowledgments = Vec::new();
        // The type of the stream has been read, so only instructions are left.
        let mut decoder_stream = pair.server_uni(0x03).await;
        for (id, expected) in [(0u8, 0x80), (4, 0x84), (8, 0x48)] {
            let section = encoder.encode_section(id.into(), &fields);
            assert_eq!(section.encoder_stream.is_empty(), id != 0);
            encoder_stream
                .write_all(&section.encoder_stream)
                .await
                .unwrap();
            let mut wire = BytesMut::new();
            Frame::Headers(section.block).encode(&mut wire);
            let (mut send, recv) = pair.client.open_bi().await.unwrap();
            send.write_all(&wire).await.unwrap();
            if id != 8 {
                send.finish().unwrap();
            }
            // An Insert Count Increment may come before or after it.
            while !acknowledgments.contains(&expected) {
                let chunk = decoder_stream.read_chunk(64, true).await.unwrap();
                acknowledgments.extend_from_slice(&chunk.unwrap().bytes);
            }
            assert_eq!(Reply::new(recv).read().await.unwrap().0, "200");
            // The rest of the request was not needed.
            if id == 8 {
                let stopped = send.stopped().await.unwrap();
                assert_eq!(stopped.map(quinn::VarInt::into_inner), Some(0x0100));
            }
        }
        pair.stop().await;
    })
    .await;
}

// Requirement: a request whose headers or trailers wait for the client's
// encoder stream (RFC 9204 Section 2.2.1) goes on when that arrives, without
// anything else happening on the connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_request_goes_on_with_the_encoder_stream() {
    within(async {
        let options = Http3Options::new()
            .qpack_max_table_capacity(4096)
            .qpack_blocked_streams(16);
        let pair = Pair::new(options, |request| {
            Box::pin(async {
                let body = request.into_body().collect().await;
                let trailers = body.is_ok_and(|body| body.trailers().is_some());
                respond(if trailers { "trailers" } else { "none" })
            })
        })
        .await;
        let _control = pair.settings().await;
        let mut encoder_stream = pair.client.open_uni().await.unwrap();
        encoder_stream.write_all(&[0x02]).await.unwrap();
        let mut encoder = Encoder::new(4096, false);
        let fields = |fields: &[(&str, &str)]| -> Vec<Header> {
            fields
                .iter()
                .map(|(name, value)| Header::new(name.to_string(), value.to_string()))
                .collect()
        };
        let mut blocked_headers = GET.to_vec();
        blocked_headers.push(("x-first", "1"));
        for (id, head, trailers, answer) in [
            (0, blocked_headers, None, "none"),
            (4, POST.to_vec(), Some([("x-second", "2")]), "trailers"),
        ] {
            let mut wire = BytesMut::new();
            let mut instructions = BytesMut::new();
            let trailers = trailers.as_ref().map(|trailers| &trailers[..]);
            for section in [Some(&head[..]), trailers].into_iter().flatten() {
                let section = encoder.encode_section(id, &fields(section));
                Frame::Headers(section.block).encode(&mut wire);
                instructions.extend_from_slice(&section.encoder_stream);
            }
            assert!(!instructions.is_empty());
            let (mut send, recv) = pair.client.open_bi().await.unwrap();
            send.write_all(&wire).await.unwrap();
            send.finish().unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            encoder_stream.write_all(&instructions).await.unwrap();
            let (status, body) = Reply::new(recv).read().await.unwrap();
            assert_eq!((status.as_str(), &body[..]), ("200", answer.as_bytes()));
        }
        pair.stop().await;
    })
    .await;
}

// Requirement: the end of a control or QPACK stream closes the connection with
// H3_CLOSED_CRITICAL_STREAM, also when the client resets its own or refuses that
// of the server (RFC 9114 Section 6.2.1, RFC 9204 Section 4.2).
#[tokio::test(flavor = "multi_thread")]
async fn a_reset_or_refused_critical_stream_closes_the_connection() {
    within(async {
        for ty in [0x00, 0x02, 0x03] {
            for reset in [true, false] {
                let pair =
                    Pair::new(Http3Options::new(), |_| Box::pin(async { respond("ok") })).await;
                let mut control = pair.settings().await;
                assert_eq!(pair.get().await.1, b"ok");
                if !reset {
                    let mut stream = pair.server_uni(ty).await;
                    stream.stop(0x0100_u32.into()).unwrap();
                } else if ty == 0x00 {
                    control.reset(0x0100_u32.into()).unwrap();
                } else {
                    let mut stream = pair.client.open_uni().await.unwrap();
                    stream.write_all(&[ty]).await.unwrap();
                    // The server reads the type before this later request.
                    assert_eq!(pair.get().await.1, b"ok");
                    stream.reset(0x0100_u32.into()).unwrap();
                }
                assert_eq!(pair.close_code().await, 0x0104, "{ty}, reset: {reset}");
            }
        }
    })
    .await;
}

// Requirement: `Expect` is a list that can hold other expectations (RFC 9110
// Section 10.1.1). A client that waits for the response sends no body before.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_with_several_expectations_gets_100_continue() {
    within(async {
        let pair = Pair::new(Http3Options::new(), |request| {
            Box::pin(async move { respond(format!("{:?}", body_len(request.into_body()).await)) })
        })
        .await;
        let _control = pair.settings().await;
        let mut fields = POST.to_vec();
        fields.push(("expect", "x-other=1, 100-continue"));
        let (mut send, mut reply) = pair.open(&fields).await;
        assert_eq!(reply.status().await.unwrap(), "100");
        send.write_all(&data(b"body")).await.unwrap();
        send.finish().unwrap();
        assert_eq!(reply.read().await.unwrap().1, b"Ok(4)");
        pair.stop().await;
    })
    .await;
}

// Requirement: a stream of the client that ends without a request gets a reset
// response with H3_REQUEST_INCOMPLETE, not an empty one (RFC 9114 Section 4.1).
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_without_a_request_is_reset_as_incomplete() {
    within(async {
        let pair = Pair::new(Http3Options::new(), |_| Box::pin(async { respond("ok") })).await;
        let _control = pair.settings().await;
        // A frame of an unknown type is no request. The last one is cut short.
        for (sent, finished) in [
            (&[][..], true),
            (&[0x21, 0x01, 0x00], true),
            (&[0x01, 0x3f, 0x00], false),
        ] {
            let (mut send, recv) = pair.client.open_bi().await.unwrap();
            send.write_all(sent).await.unwrap();
            if finished {
                send.finish().unwrap();
            } else {
                send.reset(0x010c_u32.into()).unwrap();
            }
            assert_eq!(Reply::new(recv).frame().await, Err(0x010d), "{sent:?}");
        }
        assert_eq!(pair.get().await.1, b"ok");
        pair.stop().await;
    })
    .await;
}

// Requirement: a request whose headers wait for an encoder stream that never
// comes ends with the header read timeout, and no longer counts toward the
// streams that may wait (RFC 9204 Section 2.1.2).
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_request_ends_with_the_header_read_timeout() {
    const TIMEOUT: Duration = Duration::from_millis(300);
    within(async {
        let options = Http3Options::new()
            .qpack_max_table_capacity(4096)
            .qpack_blocked_streams(1)
            .header_read_timeout(Some(TIMEOUT));
        let pair = Pair::new(options, |_| Box::pin(async { respond("ok") })).await;
        let _control = pair.settings().await;
        let mut fields: Vec<_> = GET
            .map(|(name, value)| Header::new(Bytes::from(name), Bytes::from(value)))
            .to_vec();
        fields.push(Header::new("x-name", "value"));
        let mut decoder_stream = pair.server_uni(0x03).await;
        // More blocked requests than allowed at once, one after the other.
        for id in [0_u64, 4, 8] {
            let section = Encoder::new(4096, false).encode_section(id, &fields);
            assert!(!section.encoder_stream.is_empty());
            let mut wire = BytesMut::new();
            Frame::Headers(section.block).encode(&mut wire);
            let (mut send, recv) = pair.client.open_bi().await.unwrap();
            send.write_all(&wire).await.unwrap();
            // No handler has seen the request, so it is rejected and not
            // cancelled (RFC 9114 Section 4.1.1), which this test expected.
            assert_eq!(Reply::new(recv).read().await, Err(0x010b));
            // The Stream Cancellation shows that the section is gone.
            let mut cancellation = [0];
            decoder_stream.read_exact(&mut cancellation).await.unwrap();
            assert_eq!(cancellation, [0x40 | u8::try_from(id).unwrap()]);
        }
        assert_eq!(pair.get().await.1, b"ok");
        pair.stop().await;
    })
    .await;
}

/// Reports its drop.
struct Guard(kanal::Sender<()>);

impl Drop for Guard {
    fn drop(&mut self) {
        let _received = self.0.send(());
    }
}

/// A body that never gets its first frame.
struct Never(Guard);

impl http_body::Body for Never {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Infallible>>> {
        let _ = &self.0;
        std::task::Poll::Pending
    }
}

// Requirement: when the client no longer wants a response, or is gone, the
// handler and the response body are dropped, so they do no more work (RFC
// 9114 Section 4.1.1).
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_request_drops_its_handler_and_body() {
    for phase in ["handler", "body"] {
        for end in ["stop", "close"] {
            within(async {
                let (dropped_tx, dropped) = kanal::unbounded_async();
                let (started_tx, started) = kanal::bounded_async(1);
                let pair = Pair::new(Http3Options::new(), move |request| {
                    if request.method() == http::Method::GET {
                        return Box::pin(async { respond("ok") });
                    }
                    let guard = Guard(dropped_tx.clone_sync());
                    let started_tx = started_tx.clone();
                    Box::pin(async move {
                        started_tx.send(()).await.unwrap();
                        if phase == "handler" {
                            let _guard = guard;
                            return std::future::pending().await;
                        }
                        Ok(Response::new(BoxBody::new(Never(guard))))
                    })
                })
                .await;
                let _control = pair.settings().await;
                let (_send, mut reply) = pair.open(&POST).await;
                started.recv().await.unwrap();
                if phase == "body" {
                    assert_eq!(reply.status().await.unwrap(), "200");
                }
                assert!(dropped.is_empty());
                if end == "stop" {
                    reply.recv.stop(0x010cu32.into()).unwrap();
                    dropped.recv().await.unwrap();
                    assert_eq!(pair.get().await.1, b"ok");
                    pair.stop().await;
                } else {
                    pair.client.close(0x0100u32.into(), b"");
                    dropped.recv().await.unwrap();
                }
            })
            .await;
        }
    }
}

// Requirement: a unidirectional stream that ends before its type, or that has
// an unknown type, is no error, whether it is finished or reset (RFC 9114
// Section 6.2).
#[tokio::test(flavor = "multi_thread")]
async fn unknown_and_unused_streams_do_not_close_the_connection() {
    within(async {
        let pair = Pair::new(Http3Options::new(), |_| Box::pin(async { respond("ok") })).await;
        // The first byte of a two byte type, and a reserved type with data.
        for content in [&[][..], &[0x40], &[0x21, 0x00]] {
            for reset in [false, true] {
                let mut stream = pair.client.open_uni().await.unwrap();
                stream.write_all(content).await.unwrap();
                // Lets the server read what there is before the end.
                tokio::time::sleep(Duration::from_millis(20)).await;
                if reset {
                    stream.reset(0x0100u32.into()).unwrap();
                } else {
                    stream.finish().unwrap();
                }
            }
        }
        let _control = pair.settings().await;
        assert_eq!(pair.get().await.1, b"ok");
        pair.stop().await;
    })
    .await;
}

// Requirement: a stream of an unknown type that stays open does not keep the
// server from reading the control stream that follows, and the client is told
// that nobody reads it (RFC 9114 Section 6.2).
#[tokio::test(flavor = "multi_thread")]
async fn an_open_unknown_stream_does_not_block_the_control_stream() {
    within(async {
        let pair = Pair::new(Http3Options::new(), |_| Box::pin(async { respond("ok") })).await;
        let mut unknown = pair.client.open_uni().await.unwrap();
        unknown.write_all(&[0x21, 0x00]).await.unwrap();
        let stopped = unknown.stopped().await.unwrap();
        assert_eq!(stopped.map(quinn::VarInt::into_inner), Some(0x0103));
        let mut control = pair.client.open_uni().await.unwrap();
        // A control stream has to start with SETTINGS, not with GOAWAY.
        control.write_all(&[0x00, 0x07, 0x01, 0x00]).await.unwrap();
        assert_eq!(pair.close_code().await, 0x010a);
    })
    .await;
}

// Requirement: a client may close the connection at any time. It is an error
// only if the client says so; an unknown code stands for H3_NO_ERROR (RFC 9114
// Sections 5.3 and 8.1).
#[tokio::test(flavor = "multi_thread")]
async fn a_close_without_an_error_is_not_an_error() {
    within(async {
        for (code, is_error) in [
            (0x0100_u32, false),
            (0, false),
            (0x21, false),
            (0x0102, true),
            (0x0200, true),
        ] {
            for request in [None, Some(GET), Some(POST)] {
                let (started_tx, started) = kanal::bounded_async::<()>(1);
                let pair = Pair::new(Http3Options::new(), move |_| {
                    let started_tx = started_tx.clone();
                    Box::pin(async move {
                        started_tx.send(()).await.unwrap();
                        std::future::pending().await
                    })
                })
                .await;
                let _control = pair.settings().await;
                let _server_control = pair.server_uni(0x00).await;
                let _open = match &request {
                    Some(fields) => {
                        let open = pair.open(fields).await;
                        started.recv().await.unwrap();
                        Some(open)
                    }
                    None => None,
                };
                pair.client.close(code.into(), b"");
                let served = pair.result.recv_timeout(Duration::from_secs(5)).unwrap();
                assert_eq!(
                    served.is_err(),
                    is_error,
                    "{code:#x} {request:?} {served:?}"
                );
            }
        }
    })
    .await;
}

// Requirement: a client that takes nothing of a response for the write timeout
// loses that stream only, with H3_REQUEST_CANCELLED. A slow client, a handler
// that has nothing to send, and a tunnel don't end.
#[tokio::test(flavor = "multi_thread")]
async fn a_response_that_the_client_does_not_take_is_cancelled() {
    const TIMEOUT: Duration = Duration::from_millis(400);
    static LARGE: [u8; 4 << 20] = [0; 4 << 20];
    within(async {
        let options = Http3Options::new()
            .enable_connect_protocol(true)
            .write_timeout(Some(TIMEOUT));
        let pair = Pair::new(options, |request| {
            if request.method() == http::Method::CONNECT {
                return tunnel(request, |mut upgraded| async move {
                    upgraded.write_all(&LARGE).await.unwrap();
                    upgraded.shutdown().await.unwrap();
                });
            }
            Box::pin(async move {
                if request.method() == http::Method::POST {
                    zincio::time::sleep(TIMEOUT * 3).await;
                    return respond("late");
                }
                respond(&LARGE[..])
            })
        })
        .await;
        let _control = pair.settings().await;

        let (mut send, stalled) = pair.open(&GET).await;
        send.finish().unwrap();
        let (mut send, waiting) = pair.open(&POST).await;
        send.finish().unwrap();
        let (_tunnel_send, paused_tunnel) = pair.open(&CONNECT).await;
        let (mut send, slow) = pair.open(&GET).await;
        send.finish().unwrap();

        let slow = async {
            let mut slow = slow.recv;
            let mut taken = 0;
            // About twice as long as the timeout.
            let mut chunk = vec![0; 128 * 1024];
            while let Some(length) = slow.read(&mut chunk).await.unwrap() {
                taken += length;
                tokio::time::sleep(TIMEOUT / 20).await;
            }
            assert!(taken > LARGE.len(), "{taken}");
        };
        let ((), waiting) = tokio::join!(slow, waiting.read());
        assert_eq!(waiting.unwrap(), ("200".into(), b"late".to_vec()));
        tokio::time::sleep(TIMEOUT).await;

        assert_eq!(stalled.read().await, Err(0x010c));
        let (status, content) = paused_tunnel.read().await.unwrap();
        assert_eq!((status.as_str(), content.len()), ("200", LARGE.len()));
        pair.stop().await;
    })
    .await;
}

/// A server whose handler reports each request. It answers `/`, starts an
/// endless answer to `/started`, and never answers anything else.
async fn waiting_server(options: Http3Options) -> (Pair, kanal::AsyncReceiver<()>) {
    let (seen_tx, seen) = kanal::unbounded_async();
    let pair = Pair::new(options, move |request| {
        let _received = seen_tx.try_send(());
        Box::pin(async move {
            match request.uri().path() {
                "/" => respond("ok"),
                "/started" => {
                    let frames = futures_util::stream::pending();
                    Ok(Response::new(
                        http_body_util::StreamBody::new(frames).boxed(),
                    ))
                }
                _ => std::future::pending().await,
            }
        })
    })
    .await;
    (pair, seen)
}

impl Pair {
    /// Sends `count` requests for `path`, and cancels them once `seen` tells
    /// that all of them run.
    async fn cancel_requests(&self, count: usize, path: &str, seen: &kanal::AsyncReceiver<()>) {
        let mut replies = Vec::new();
        for _ in 0..count {
            let fields = [GET[0], GET[1], GET[2], (":path", path)];
            let (mut send, mut reply) = self.open(&fields).await;
            send.finish().unwrap();
            seen.recv().await.unwrap();
            if path == "/started" {
                assert_eq!(reply.status().await.unwrap(), "200");
            }
            replies.push(reply);
        }
        for reply in &mut replies {
            let _closed = reply.recv.stop(0x010cu32.into());
        }
    }
}

// Requirement: a client cannot make the server run handlers without end for
// requests that it cancels before their response (RFC 9114 Section 10.5). By
// default, 1000 may be cancelled in a burst, as the users of a proxy do together
// on its connection, and later ones at a lower rate.
#[tokio::test(flavor = "multi_thread")]
async fn cancelled_requests_are_limited() {
    within(async {
        let (pair, seen) = waiting_server(Http3Options::new()).await;
        let _control = pair.settings().await;
        // `quinn` holds back an eighth of the 100 streams that may be open.
        for _ in 0..20 {
            pair.cancel_requests(50, "/wait", &seen).await;
        }
        assert_eq!(pair.get().await.0, "200", "a burst of cancellations");
        pair.stop().await;

        let options = || Http3Options::new().max_pending_accept_reset_streams(Some(10));
        let (pair, seen) = waiting_server(options()).await;
        let _control = pair.settings().await;
        pair.cancel_requests(30, "/started", &seen).await;
        assert_eq!(pair.get().await.0, "200", "responses that had started");
        for _ in 0..4 {
            pair.cancel_requests(5, "/wait", &seen).await;
            tokio::time::sleep(Duration::from_millis(700)).await;
        }
        assert_eq!(pair.get().await.0, "200", "the limit is a rate");
        pair.stop().await;

        let (pair, seen) = waiting_server(options()).await;
        let _control = pair.settings().await;
        pair.cancel_requests(40, "/wait", &seen).await;
        assert_eq!(pair.close_code().await, 0x0107);
    })
    .await;
}

/// A server whose handler reads each request body on its own, and reports the
/// length of each part of it, or `None` for a reset. It answers like
/// [`waiting_server`].
async fn reading_server() -> (Pair, kanal::AsyncReceiver<Option<usize>>) {
    let (progress_tx, progress) = kanal::unbounded_async();
    let options = Http3Options::new().max_pending_accept_reset_streams(Some(10));
    let pair = Pair::new(options, move |request| {
        let progress_tx = progress_tx.clone();
        Box::pin(async move {
            let path = request.uri().path().to_owned();
            if path == "/" {
                return respond("ok");
            }
            zincio::spawn_detached(async move {
                let mut body = request.into_body();
                while let Some(frame) = body.frame().await {
                    let length = frame.ok().map(|frame| frame.into_data().unwrap().len());
                    progress_tx.try_send(length).unwrap();
                }
            });
            if path == "/wait" {
                return std::future::pending().await;
            }
            let frames = futures_util::stream::pending();
            Ok(Response::new(
                http_body_util::StreamBody::new(frames).boxed(),
            ))
        })
    })
    .await;
    (pair, progress)
}

/// Sends the start of a request, and resets it at once if `is_reset`, so that
/// this start is still delivered. Fails if the server has closed the connection.
async fn unfinished_request(
    client: &quinn::Connection,
    path: &str,
    is_reset: bool,
) -> Result<(quinn::SendStream, Reply), quinn::WriteError> {
    let (mut send, recv) = client.open_bi().await?;
    let mut start = headers(&[POST[0], GET[1], GET[2], (":path", path)]).to_vec();
    start.extend_from_slice(&data(b"a"));
    send.write_all(&start).await?;
    if is_reset {
        send.write_all(&data(b"rest")).await?;
        send.reset_at(0x010cu32.into(), start.len() as u64).unwrap();
    }
    Ok((send, Reply::new(recv)))
}

// Requirement: a client that only resets an unfinished request body cancels the
// request as well (RFC 9114 Section 4.1.1). It counts before the response has
// started, and once, also if the client stops the response too. A reset that
// still delivers the request (draft-ietf-quic-reliable-stream-reset) counts
// like any other.
#[tokio::test(flavor = "multi_thread")]
async fn requests_with_a_reset_body_are_limited() {
    within(async {
        for is_reliable in [false, true] {
            for (path, count, is_closed) in [
                ("/started", 30, false),
                ("/wait", 8, false),
                ("/wait", 30, true),
            ] {
                let (pair, progress) = reading_server().await;
                let _control = pair.settings().await;
                let mut requests = Vec::new();
                for _ in 0..count {
                    let request = unfinished_request(&pair.client, path, is_reliable).await;
                    let Ok((send, mut reply)) = request else {
                        assert!(is_closed && is_reliable, "a request failed");
                        break;
                    };
                    if path == "/started" {
                        assert_eq!(reply.status().await.unwrap(), "200");
                    }
                    requests.push((send, reply));
                }
                if !is_reliable {
                    // A reset that overtakes the headers would hide the request.
                    for _ in 0..count {
                        assert_eq!(progress.recv().await.unwrap(), Some(1));
                    }
                    for (send, _) in &mut requests {
                        let _closed = send.reset(0x010cu32.into());
                    }
                }
                if is_closed {
                    assert_eq!(pair.close_code().await, 0x0107);
                    continue;
                }
                let (mut received, mut resets) = (0, 0);
                while resets < count {
                    match progress.recv().await.unwrap() {
                        Some(length) => received += length,
                        None => resets += 1,
                    }
                }
                // What was sent before the reset can arrive beyond its size.
                assert!(received >= if is_reliable { count } else { 0 });
                for (_, reply) in &mut requests {
                    let _closed = reply.recv.stop(0x010cu32.into());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert_eq!(pair.get().await.0, "200", "{path}");
                pair.stop().await;
            }
        }
    })
    .await;
}

// Requirement: a request that was reset, but whose start is still delivered,
// takes one of the streams that a client may open until it is over (RFC 9000
// Section 4.6). So such resets do not start more handlers at once.
#[tokio::test(flavor = "multi_thread")]
async fn reliably_reset_requests_keep_their_stream() {
    within(async {
        let (pair, seen) = waiting_server(Http3Options::new()).await;
        let _control = pair.settings().await;
        let fields = [POST[0], GET[1], GET[2], (":path", "/wait")];
        let mut replies = Vec::new();
        for _ in 0..100 {
            let (mut send, reply) = pair.open(&fields).await;
            send.write_all(&data(b"unread")).await.unwrap();
            let size = headers(&fields).len() + 1;
            send.reset_at(0x010cu32.into(), size as u64).unwrap();
            replies.push(reply);
        }
        for _ in 0..100 {
            seen.recv().await.unwrap();
        }
        let another = tokio::time::timeout(Duration::from_millis(200), pair.client.open_bi());
        another.await.unwrap_err();
        for reply in &mut replies {
            reply.recv.stop(0x010cu32.into()).unwrap();
        }
        assert_eq!(pair.get().await.0, "200");
        pair.stop().await;
    })
    .await;
}

// Requirement: rare malformed requests never use up a connection, but a flood
// of them does (RFC 9114 Sections 4.1.2 and 10.5).
#[tokio::test(flavor = "multi_thread")]
async fn malformed_requests_are_limited_by_their_rate() {
    within(async {
        let options = Http3Options::new().max_local_error_reset_streams(Some(20));
        let (pair, _seen) = waiting_server(options).await;
        let _control = pair.settings().await;
        for _ in 0..30 {
            let (_send, reply) = pair.open(&GET[..1]).await;
            assert_eq!(reply.read().await, Err(0x010e));
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        assert_eq!(pair.get().await.0, "200");
        for _ in 0..60 {
            let Ok((mut send, _recv)) = pair.client.open_bi().await else {
                break;
            };
            let _closed = send.write_all(&headers(&GET[..1])).await;
        }
        assert_eq!(pair.close_code().await, 0x0107);
    })
    .await;
}

// Requirement: headers over the announced limit only fail their request, with
// 431 (RFC 9114 Section 4.2.2), whether their frame is too long or the list in
// it. Trailers over it make the request malformed. Other requests go on.
#[tokio::test(flavor = "multi_thread")]
async fn fields_over_the_limit_fail_only_their_request() {
    within(async {
        let (finish, finished) = kanal::bounded_async::<()>(1);
        let pair = Pair::new(
            Http3Options::new().max_field_section_size(Some(2000)),
            move |request| {
                let finished = finished.clone();
                Box::pin(async move {
                    if request.uri().path() == "/wait" {
                        finished.recv().await.unwrap();
                    }
                    match body_len(request.into_body()).await {
                        Ok(length) => respond(length.to_string()),
                        Err(error) => respond(error),
                    }
                })
            },
        )
        .await;
        let _control = pair.settings().await;
        let (mut waiting, reply) = pair
            .open(&[GET[0], GET[1], GET[2], (":path", "/wait")])
            .await;
        waiting.finish().unwrap();

        let long = "a".repeat(100_000);
        let long: Vec<_> = GET.into_iter().chain([("x-long", long.as_str())]).collect();
        let many: Vec<_> = GET.into_iter().chain([("x", ""); 100]).collect();
        for fields in [&long, &many] {
            let (mut send, recv) = pair.client.open_bi().await.unwrap();
            // The server may stop reading in the middle.
            let _stopped = send.write_all(&headers(fields)).await;
            let mut refused = Reply::new(recv);
            assert_eq!(refused.status().await.unwrap(), "431");
            assert_eq!(refused.frame().await, Ok(None));
        }

        for (trailers, answer) in [
            (100, Err(0x010e)),
            (1, Ok(("200".to_owned(), b"3".to_vec()))),
        ] {
            let (mut send, reply) = pair.open(&POST).await;
            send.write_all(&data(b"abc")).await.unwrap();
            let _stopped = send.write_all(&headers(&vec![("x", ""); trailers])).await;
            let _stopped = send.finish();
            assert_eq!(reply.read().await, answer);
        }

        finish.send(()).await.unwrap();
        assert_eq!(reply.read().await.unwrap(), ("200".into(), b"0".to_vec()));
        pair.stop().await;
    })
    .await;
}

// Requirement: frames without an effect are limited on every stream, and those
// of ordinary clients are not (RFC 9114 Section 10.5).
#[tokio::test(flavor = "multi_thread")]
async fn frames_without_an_effect_are_limited() {
    const UNKNOWN: &[u8] = &[0x21, 0];
    const EMPTY: &[u8] = &[0, 0];
    within(async {
        for (frame, on_control) in [(UNKNOWN, true), (UNKNOWN, false), (EMPTY, false)] {
            let options = Http3Options::new();
            let pair = Pair::new(options, |request| {
                Box::pin(
                    async move { respond(format!("{:?}", body_len(request.into_body()).await)) },
                )
            })
            .await;
            let mut control = pair.settings().await;
            let (mut send, reply) = pair.open(&POST).await;
            let stream = if on_control { &mut control } else { &mut send };
            stream.write_all(&frame.repeat(9000)).await.unwrap();
            assert_eq!(pair.get().await.0, "200");
            // The server may have closed the connection in the middle.
            let _closed = stream.write_all(&frame.repeat(9000)).await;
            assert_eq!(pair.close_code().await, 0x0107);
            drop(reply);
        }
    })
    .await;
}

// Requirement: RFC 9110 section 9.3.6. Only a 2xx starts the tunnel, also when the handler has
// taken it before another part of the server replaced its response.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_connect_has_no_tunnel() {
    within(async {
        let pair = Pair::new(Http3Options::new(), |mut request| {
            let upgrade = prepare_upgrade(&mut request).expect("a CONNECT can be upgraded");
            zincio::spawn(async move {
                if let Some(mut tunnel) = upgrade.await {
                    tunnel.write_all(b"tunnel").await.unwrap();
                    tunnel.shutdown().await.unwrap();
                }
            });
            Box::pin(async {
                let mut response = respond("page")?;
                *response.status_mut() = http::StatusCode::FORBIDDEN;
                Ok(response)
            })
        })
        .await;
        let _control = pair.settings().await;
        let (_send, reply) = pair.open(&CONNECT).await;
        assert_eq!(
            reply.read().await.unwrap(),
            ("403".into(), b"page".to_vec())
        );
        pair.stop().await;
    })
    .await;
}
