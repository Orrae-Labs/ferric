//! WebTransport sessions (draft-ietf-webtrans-http3-17) of the server and of the client,
//! also with peers that do not keep to the protocol. Those are plain `quinn` connections,
//! which write the bytes themselves.

#![cfg(feature = "h3-quinn")]
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a failed step must fail the test"
)]

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(super)` is the narrowest scope that reaches the tests; `pub` would trip `unreachable_pub`"
)]
mod quic;

use std::convert::Infallible;
use std::future::poll_fn;
use std::task::Poll;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Empty;
use quinn::{ConnectionError, Endpoint, ReadError, RecvStream, SendStream, StoppedError, VarInt};
use tokio::io::AsyncReadExt as _;
use tokio_util::sync::CancellationToken;
use zincio_http::hpack::Header;
use zincio_http::qpack::{Decoder, Encoder};
use zincio_http::{
    Frame, FrameDecoder, Http3, Http3Client, Http3ClientOptions, Http3Options, HttpProtocol as _,
    Incoming, Protocol, Settings, TransportError, WEBTRANSPORT_PROTOCOL, WebTransport,
    WebTransportOffer, WebTransportStream, WebTransportStreamKind, prepare_upgrade,
};

const STREAM_CREATION_ERROR: u32 = 0x103;
const FRAME_UNEXPECTED: u32 = 0x105;
const ID_ERROR: u32 = 0x108;
const SETTINGS_ERROR: u32 = 0x109;
const REQUEST_REJECTED: u32 = 0x10b;
const MESSAGE_ERROR: u32 = 0x10e;
const DATAGRAM_ERROR: u32 = 0x33;
const BUFFERED_STREAM_REJECTED: u32 = 0x3994_bd84;
const SESSION_GONE: u32 = 0x170d_7b68;

const ENABLE_CONNECT_PROTOCOL: u64 = 0x8;
const H3_DATAGRAM: u64 = 0x33;
const WT_ENABLED: u64 = 0x20b8_933b;
/// `SETTINGS_ENABLE_WEBTRANSPORT` of draft-ietf-webtrans-http3-02.
const DRAFT02_ENABLED: u64 = 0x2b60_3742;

/// The signal of a bidirectional stream, 0x41, as a variable-length integer.
const BIDI: [u8; 2] = [0x40, 0x41];
/// The type of a unidirectional stream, 0x54.
const UNI: [u8; 2] = [0x40, 0x54];

const LONG: Duration = Duration::from_secs(20);

const fn code(code: u32) -> VarInt {
    VarInt::from_u32(code)
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(LONG, future).await.unwrap()
}

/// Both ends of a connection, server first.
async fn connect(
    client_transport: quinn::TransportConfig,
) -> ((Endpoint, Endpoint), quinn::Connection, quinn::Connection) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der: quinn::rustls::pki_types::CertificateDer<'static> = cert.cert.into();
    let key = quinn::rustls::pki_types::PrivateKeyDer::from(cert.signing_key);
    let mut config = quic::server_config(der.clone(), key);
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_uni_streams(1000u32.into());
    config.transport_config(transport.into());
    let server = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut config = quic::client_config(der);
    config.transport_config(client_transport.into());
    endpoint.set_default_client_config(config);
    let connecting = endpoint
        .connect(server.local_addr().unwrap(), "localhost")
        .unwrap();
    let (at_server, at_client) = tokio::join!(
        async { server.accept().await.unwrap().await.unwrap() },
        async { connecting.await.unwrap() },
    );
    ((server, endpoint), at_server, at_client)
}

/// Sends everything of a stream back: on the same one, or on a new one if it has only one
/// direction.
#[expect(
    clippy::future_not_send,
    reason = "a session is not `Sync`, and stays on the thread of its connection"
)]
async fn echo(mut stream: WebTransportStream, session: &WebTransport) {
    let mut content = BytesMut::new();
    let end = loop {
        match poll_fn(|cx| stream.poll_receive(cx)).await {
            Ok(Some(data)) if stream.kind() == WebTransportStreamKind::Bidirectional => {
                if poll_fn(|cx| stream.poll_send(cx, &data)).await.is_err() {
                    return;
                }
            }
            Ok(Some(data)) => content.extend_from_slice(&data),
            Ok(None) => break Ok(()),
            Err(error) => break Err(error),
        }
    };
    if stream.kind() == WebTransportStreamKind::Unidirectional {
        let Ok(answer) = session.open(WebTransportStreamKind::Unidirectional).await else {
            return;
        };
        stream = answer;
        if poll_fn(|cx| stream.poll_send(cx, &content)).await.is_err() {
            return;
        }
    }
    match end {
        Ok(()) => stream.finish(),
        Err(TransportError::Reset { code }) => stream.reset(code),
        Err(error) => panic!("{error}"),
    }
}

/// Echoes the streams and datagrams of a session until its tunnel ends.
#[expect(
    clippy::future_not_send,
    reason = "a session is not `Sync`, and stays on the thread of its connection"
)]
async fn echo_session(mut session: WebTransport, mut tunnel: zincio_http::Upgraded) {
    let mut byte = [0];
    let mut end = std::pin::pin!(tunnel.read(&mut byte));
    loop {
        let event = poll_fn(|cx| {
            if end.as_mut().poll(cx).is_ready() {
                return Poll::Ready(None);
            }
            if let Poll::Ready(stream) = session.poll_accept(cx) {
                return Poll::Ready(Some(Ok(stream)));
            }
            let datagram = session.poll_datagram(cx);
            datagram.map(|datagram| datagram.ok().map(Err))
        })
        .await;
        let stream = match event {
            None => return,
            Some(Ok(stream)) => stream,
            Some(Err(datagram)) => {
                session.send_datagram(&datagram);
                continue;
            }
        };
        let mut echo = std::pin::pin!(echo(stream, &session));
        let has_ended = poll_fn(|cx| {
            if end.as_mut().poll(cx).is_ready() {
                return Poll::Ready(true);
            }
            echo.as_mut().poll(cx).map(|()| false)
        });
        if has_ended.await {
            return;
        }
    }
}

/// Serves echo sessions on a thread of its own, and ordinary requests with 204.
fn serve(connection: quinn::Connection) -> CancellationToken {
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    std::thread::spawn(move || {
        let runtime = zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap();
        runtime.block_on(async move {
            let options = Http3Options::default().webtransport(true);
            let connection = zincio_http::quinn::Connection::new(connection);
            let _ended_as_the_test_wants = Http3::new(connection, options)
                .graceful_shutdown_token(token)
                .handle(async |mut request: Request<Incoming>| {
                    let mut response = Response::new(Empty::<Bytes>::new());
                    let offer = request.extensions().get::<WebTransportOffer>();
                    let Some(session) = offer.and_then(WebTransportOffer::take) else {
                        *response.status_mut() = StatusCode::NO_CONTENT;
                        return Ok::<_, Infallible>(response);
                    };
                    if request.uri().path() == "/refused" {
                        *response.status_mut() = StatusCode::FORBIDDEN;
                        return Ok(response);
                    }
                    let upgrade = prepare_upgrade(&mut request).unwrap();
                    zincio::spawn(async move {
                        echo_session(session, upgrade.await.unwrap()).await;
                    });
                    Ok(response)
                })
                .await;
        });
    });
    cancel
}

/// The start of a control stream with these settings.
fn control(settings: &[(u64, u64)]) -> BytesMut {
    let mut frame = Settings::new();
    for &(id, value) in settings {
        frame.insert(id, value);
    }
    let mut wire = BytesMut::from(&[0][..]);
    Frame::Settings(frame).encode(&mut wire);
    wire
}

fn headers(fields: &[(&'static str, &'static str)]) -> BytesMut {
    let fields: Vec<_> = fields
        .iter()
        .map(|(name, value)| {
            Header::new(
                Bytes::from_static(name.as_bytes()),
                Bytes::from_static(value.as_bytes()),
            )
        })
        .collect();
    let mut wire = BytesMut::new();
    let section = Encoder::new(0, false).encode_section(0, &fields);
    Frame::Headers(section.block).encode(&mut wire);
    wire
}

fn connect_request(path: &'static str) -> BytesMut {
    headers(&[
        (":method", "CONNECT"),
        (":protocol", WEBTRANSPORT_PROTOCOL),
        (":scheme", "https"),
        (":authority", "localhost"),
        (":path", path),
    ])
}

/// The value of a field in a head.
fn field(section: &[u8], name: &str) -> Option<String> {
    let fields = Decoder::new(0, 0).decode_block(section, 0);
    let fields = fields.unwrap().unwrap();
    let field = fields
        .iter()
        .find(|field| field.name() == name.as_bytes())?;
    Some(String::from_utf8(field.value().to_vec()).unwrap())
}

/// The status of a response.
async fn status(stream: &mut RecvStream) -> Result<String, ReadError> {
    Ok(field(&head(stream).await?, ":status").unwrap())
}

/// The head of a message, still encoded.
async fn head(stream: &mut RecvStream) -> Result<Bytes, ReadError> {
    let mut decoder = FrameDecoder::new();
    loop {
        if let Some(Frame::Headers(section)) = decoder.next_frame().unwrap() {
            return Ok(section);
        }
        let chunk = within(stream.read_chunk(4096, true)).await?;
        decoder.extend(chunk.unwrap().bytes);
    }
}

/// A client that writes the bytes itself.
struct RawClient {
    connection: quinn::Connection,
    cancel: CancellationToken,
    _control: SendStream,
    /// The control stream of the server and those of QPACK.
    _critical: Vec<RecvStream>,
    _endpoints: (Endpoint, Endpoint),
}

impl RawClient {
    async fn new() -> Self {
        Self::with_settings(&[(H3_DATAGRAM, 1), (WT_ENABLED, 1)], |_| {}).await
    }

    async fn with_settings(
        settings: &[(u64, u64)],
        change: impl FnOnce(&mut quinn::TransportConfig),
    ) -> Self {
        let mut transport = quinn::TransportConfig::default();
        change(&mut transport);
        let (endpoints, at_server, connection) = connect(transport).await;
        let cancel = serve(at_server);
        let mut stream = connection.open_uni().await.unwrap();
        stream.write_all(&control(settings)).await.unwrap();
        let mut critical = Vec::new();
        // The server closes the connection at once for settings that it cannot accept.
        while critical.len() < 3
            && let Ok(stream) = within(connection.accept_uni()).await
        {
            critical.push(stream);
        }
        Self {
            connection,
            cancel,
            _control: stream,
            _critical: critical,
            _endpoints: endpoints,
        }
    }

    async fn open(&self, parts: &[&[u8]]) -> (SendStream, RecvStream) {
        let (mut send, recv) = self.connection.open_bi().await.unwrap();
        send.write_all(&parts.concat()).await.unwrap();
        (send, recv)
    }

    async fn close_code(&self) -> VarInt {
        let end = within(self.connection.closed()).await;
        let ConnectionError::ApplicationClosed(close) = end else {
            panic!("{end}");
        };
        close.error_code
    }
}

/// Whether the server refused both directions, with this code.
async fn assert_refused(mut stream: (SendStream, RecvStream), expected: u32) {
    let read = within(stream.1.read_to_end(100)).await;
    let reset = quinn::ReadToEndError::Read(ReadError::Reset(code(expected)));
    assert_eq!(read, Err(reset));
    assert_eq!(within(stream.0.stopped()).await, Ok(Some(code(expected))));
}

fn webtransport_request() -> Request<Empty<Bytes>> {
    let mut request = Request::new(Empty::new());
    *request.method_mut() = Method::CONNECT;
    *request.uri_mut() = "https://localhost/".parse().unwrap();
    request
        .extensions_mut()
        .insert(Protocol::from_static(WEBTRANSPORT_PROTOCOL));
    request
}

fn start_client(connection: quinn::Connection) -> Http3Client<Empty<Bytes>> {
    let opener = zincio_http::quinn::RequestOpener::new(connection.clone());
    let (client, driver) = zincio_http::client(
        zincio_http::quinn::Connection::new(connection),
        opener,
        Http3ClientOptions::default().webtransport(true),
    );
    tokio::spawn(driver);
    client
}

async fn read_all(stream: &mut WebTransportStream) -> Result<Vec<u8>, TransportError> {
    let mut content = Vec::new();
    while let Some(data) = within(poll_fn(|cx| stream.poll_receive(cx))).await? {
        content.extend_from_slice(&data);
    }
    Ok(content)
}

// Requirement: both ends together carry streams of either kind and datagrams (Sections 4.2
// to 4.4), and the end of the session ends its streams (Section 6).
#[tokio::test]
async fn a_session_carries_streams_and_datagrams() {
    let (_endpoints, at_server, at_client) = connect(quinn::TransportConfig::default()).await;
    let _cancel = serve(at_server);
    let client = start_client(at_client);
    assert!(within(client.does_webtransport()).await);
    let mut response = client
        .send_request(webtransport_request(), |_, _| {})
        .await
        .unwrap();
    let offer = response.extensions_mut().remove::<WebTransportOffer>();
    let mut session = offer.unwrap().take().unwrap();
    let Ok((tunnel, sending)) = response.into_body().into_tunnel(None) else {
        panic!("the server accepted it");
    };

    let exchange = async {
        let kind = WebTransportStreamKind::Bidirectional;
        let mut stream = within(session.open(kind)).await.unwrap();
        poll_fn(|cx| stream.poll_send(cx, b"both ways"))
            .await
            .unwrap();
        stream.finish();
        assert_eq!(read_all(&mut stream).await.unwrap(), b"both ways");

        let kind = WebTransportStreamKind::Unidirectional;
        let mut stream = within(session.open(kind)).await.unwrap();
        poll_fn(|cx| stream.poll_send(cx, b"one way"))
            .await
            .unwrap();
        // The server gets what was sent before, and so does its answer.
        stream.reset(0x1234);
        let mut answer = within(poll_fn(|cx| session.poll_accept(cx))).await;
        assert_eq!(answer.kind(), kind);
        let first = within(poll_fn(|cx| answer.poll_receive(cx))).await;
        assert_eq!(first.unwrap().unwrap(), "one way");
        let end = within(poll_fn(|cx| answer.poll_receive(cx))).await;
        assert_eq!(end, Err(TransportError::Reset { code: 0x1234 }));

        session.send_datagram(b"quick");
        let datagram = within(poll_fn(|cx| session.poll_datagram(cx))).await;
        assert_eq!(datagram.unwrap(), "quick");

        let mut open = within(session.open(WebTransportStreamKind::Bidirectional))
            .await
            .unwrap();
        poll_fn(|cx| open.poll_send(cx, b"x")).await.unwrap();
        within(poll_fn(|cx| open.poll_receive(cx))).await.unwrap();
        drop(tunnel);
        let gone = u64::from(SESSION_GONE);
        let end = read_all(&mut open).await;
        assert_eq!(end, Err(TransportError::Reset { code: gone }));
    };
    tokio::join!(sending, exchange);
}

// Requirement: streams and datagrams can come before their session (Section 4.6), and other
// requests go on beside it.
#[tokio::test]
async fn streams_can_overtake_their_session() {
    let client = RawClient::new().await;
    // The session will be on stream 0, which is opened but not sent yet.
    let (mut connect, mut response) = client.connection.open_bi().await.unwrap();
    let (mut early, mut echoed) = client.open(&[&BIDI, &[0], b"early"]).await;
    early.finish().unwrap();
    let mut early = client.connection.open_uni().await.unwrap();
    early.write_all(&UNI[..1]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    connect.write_all(&connect_request("/")).await.unwrap();
    assert_eq!(status(&mut response).await.unwrap(), "200");
    assert_eq!(within(echoed.read_to_end(100)).await.unwrap(), b"early");

    early.write_all(&[UNI[1], 0, b'!']).await.unwrap();
    early.finish().unwrap();
    let mut answer = within(client.connection.accept_uni()).await.unwrap();
    let answer = within(answer.read_to_end(100)).await.unwrap();
    assert_eq!(answer, [UNI[0], UNI[1], 0, b'!']);

    let ordinary = headers(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "localhost"),
        (":path", "/"),
    ]);
    let (mut send, mut response) = client.open(&[&ordinary]).await;
    send.finish().unwrap();
    assert_eq!(status(&mut response).await.unwrap(), "204");

    client
        .connection
        .send_datagram(Bytes::from_static(b"\0hi"))
        .unwrap();
    let datagram = within(client.connection.read_datagram()).await.unwrap();
    assert_eq!(datagram, "\0hi");
}

// Requirement: without flow control a connection has one session (Section 5.2), and nothing
// goes on after the end of one (Section 6). Another one can follow.
#[tokio::test]
async fn one_session_at_a_time() {
    let client = RawClient::new().await;
    let (mut first, mut response) = client.open(&[&connect_request("/")]).await;
    assert_eq!(status(&mut response).await.unwrap(), "200");
    let (_send, mut echoed) = client.open(&[&BIDI, &[0], b"x"]).await;
    assert_eq!(
        within(echoed.read_chunk(9, true))
            .await
            .unwrap()
            .unwrap()
            .bytes,
        "x"
    );
    let second = client.open(&[&connect_request("/")]).await;
    assert_refused(second, REQUEST_REJECTED).await;
    // The refused session was on stream 8. Nobody else would read this one.
    let orphan = client.open(&[&BIDI, &[8], b"orphan"]).await;
    assert_refused(orphan, SESSION_GONE).await;

    first.finish().unwrap();
    let end = within(echoed.read_to_end(100)).await;
    let gone = quinn::ReadToEndError::Read(ReadError::Reset(code(SESSION_GONE)));
    assert_eq!(end, Err(gone));
    let late = client.open(&[&BIDI, &[0], b"late"]).await;
    assert_refused(late, SESSION_GONE).await;

    let refused = client.open(&[&connect_request("/refused")]).await;
    let (_send, mut response) = refused;
    assert_eq!(status(&mut response).await.unwrap(), "403");
    let (_send, mut response) = client.open(&[&connect_request("/")]).await;
    assert_eq!(status(&mut response).await.unwrap(), "200");
}

// Requirement: a session can open streams after a GOAWAY (Section 4.7), but there are no new
// requests.
#[tokio::test]
async fn a_session_goes_on_after_goaway() {
    let client = RawClient::new().await;
    let (_first, mut response) = client.open(&[&connect_request("/")]).await;
    assert_eq!(status(&mut response).await.unwrap(), "200");
    client.cancel.cancel();
    let refused = client.open(&[&connect_request("/")]).await;
    assert_refused(refused, REQUEST_REJECTED).await;
    let (mut send, mut echoed) = client.open(&[&BIDI, &[0], b"still"]).await;
    send.finish().unwrap();
    assert_eq!(within(echoed.read_to_end(100)).await.unwrap(), b"still");
}

// Requirement: a client without what WebTransport needs gets no session (Section 3.1).
#[tokio::test]
async fn a_client_must_support_all_of_it() {
    let client = RawClient::with_settings(&[], |_| {}).await;
    let stream = client.open(&[&connect_request("/")]).await;
    assert_refused(stream, MESSAGE_ERROR).await;

    let client = RawClient::with_settings(&[(H3_DATAGRAM, 1), (WT_ENABLED, 1)], |transport| {
        transport.datagram_receive_buffer_size(None);
    })
    .await;
    let stream = client.open(&[&connect_request("/")]).await;
    assert_refused(stream, MESSAGE_ERROR).await;
}

// Requirement: these end the connection (Sections 3.1 and 4.3, RFC 9297 Section 2.1).
#[tokio::test]
async fn violations_close_the_connection() {
    for setting in [H3_DATAGRAM, WT_ENABLED, DRAFT02_ENABLED] {
        let client = RawClient::with_settings(&[(setting, 2)], |_| {}).await;
        assert_eq!(client.close_code().await, code(SETTINGS_ERROR));
    }

    // A session on a stream that the server opens.
    let client = RawClient::new().await;
    let _stream = client.open(&[&BIDI, &[1]]).await;
    assert_eq!(client.close_code().await, code(ID_ERROR));

    let client = RawClient::new().await;
    let mut stream = client.connection.open_uni().await.unwrap();
    stream.write_all(&[UNI[0], UNI[1], 2]).await.unwrap();
    assert_eq!(client.close_code().await, code(ID_ERROR));

    // The signal in place of a frame.
    let client = RawClient::new().await;
    let _stream = client.open(&[&connect_request("/"), &BIDI, &[0]]).await;
    assert_eq!(client.close_code().await, code(FRAME_UNEXPECTED));

    let client = RawClient::new().await;
    let (_send, mut response) = client.open(&[&connect_request("/")]).await;
    assert_eq!(status(&mut response).await.unwrap(), "200");
    let datagram = Bytes::from_static(&[0x40]);
    client.connection.send_datagram(datagram).unwrap();
    assert_eq!(client.close_code().await, code(DATAGRAM_ERROR));
}

// Requirement: a flood of streams without a session is bounded, and the session still works.
#[tokio::test]
async fn waiting_streams_are_limited() {
    let client = RawClient::new().await;
    let mut streams = Vec::new();
    for _ in 0..300 {
        let mut stream = within(client.connection.open_uni()).await.unwrap();
        // Session 1000 does not exist.
        stream
            .write_all(&[UNI[0], UNI[1], 0x43, 0xe8])
            .await
            .unwrap();
        streams.push(stream);
    }
    let last = within(streams.last().unwrap().stopped()).await;
    assert_eq!(last, Ok(Some(code(BUFFERED_STREAM_REJECTED))));
    let mut kept = 0;
    for stream in &streams {
        let stopped = tokio::time::timeout(Duration::from_millis(1), stream.stopped()).await;
        kept += usize::from(stopped.is_err());
    }
    assert_eq!(kept, 256);
    let (_send, mut response) = client.open(&[&connect_request("/")]).await;
    assert_eq!(status(&mut response).await.unwrap(), "200");
}

// Requirement: the client looks at what the server supports, and closes the connection for a
// stream that belongs to no session.
#[tokio::test]
async fn the_client_checks_the_server() {
    let full = [
        (ENABLE_CONNECT_PROTOCOL, 1),
        (H3_DATAGRAM, 1),
        (WT_ENABLED, 1),
    ];
    for missing in 0..=full.len() {
        let mut settings = full.to_vec();
        if missing < full.len() {
            settings.remove(missing);
        }
        let (_endpoints, server, at_client) = connect(quinn::TransportConfig::default()).await;
        let client = start_client(at_client);
        let mut stream = server.open_uni().await.unwrap();
        stream.write_all(&control(&settings)).await.unwrap();
        let expected = missing == full.len();
        assert_eq!(within(client.does_webtransport()).await, expected);
        if !expected {
            continue;
        }
        let (mut wrong, _recv) = server.open_bi().await.unwrap();
        wrong
            .write_all(&headers(&[(":status", "200")]))
            .await
            .unwrap();
        let end = within(server.closed()).await;
        let ConnectionError::ApplicationClosed(close) = end else {
            panic!("{end}");
        };
        assert_eq!(close.error_code, code(STREAM_CREATION_ERROR));
    }
}

// Requirement: the peer learns that nobody wants its data (Section 4.4).
#[tokio::test]
async fn a_stop_reaches_the_sender() {
    let (_endpoints, at_server, at_client) = connect(quinn::TransportConfig::default()).await;
    let client = start_client(at_client);
    let mut stream = at_server.open_uni().await.unwrap();
    let settings = [
        (ENABLE_CONNECT_PROTOCOL, 1),
        (H3_DATAGRAM, 1),
        (WT_ENABLED, 1),
    ];
    stream.write_all(&control(&settings)).await.unwrap();
    assert!(within(client.does_webtransport()).await);
    let (response, _connect) = tokio::join!(
        client.send_request(webtransport_request(), |_, _| {}),
        async {
            let (mut send, recv) = within(at_server.accept_bi()).await.unwrap();
            send.write_all(&headers(&[(":status", "200")]))
                .await
                .unwrap();
            (send, recv)
        }
    );
    let response = response.unwrap();
    let offer = response.extensions().get::<WebTransportOffer>().unwrap();
    let session = offer.take().unwrap();

    let mut to_client = at_server.open_uni().await.unwrap();
    to_client.write_all(&[UNI[0], UNI[1], 0, 1]).await.unwrap();
    let mut accepted = within(poll_fn(|cx| session.poll_accept(cx))).await;
    accepted.stop(77);
    let stopped: Result<_, StoppedError> = within(to_client.stopped()).await;
    assert_eq!(stopped, Ok(Some(code(77))));

    let kind = WebTransportStreamKind::Unidirectional;
    let mut from_client = within(session.open(kind)).await.unwrap();
    // The control stream and those of QPACK, which have to stay open, come first.
    let mut streams = Vec::new();
    while streams.len() < 4 {
        streams.push(within(at_server.accept_uni()).await.unwrap());
    }
    streams[3].stop(code(88)).unwrap();
    let stopped = within(poll_fn(|cx| from_client.poll_stopped(cx))).await;
    assert_eq!(stopped, Err(TransportError::Stopped { code: 88 }));
}

// Requirement: a client of draft-ietf-webtrans-http3-02 says so in its settings and names the
// version in its request, and the server names it in its response (Sections 3.1, 3.3 and 6
// of that draft). The settings of another version are not enough.
#[tokio::test]
async fn a_server_accepts_the_version_of_browsers() {
    let request = |path| {
        headers(&[
            (":method", "CONNECT"),
            (":protocol", "webtransport"),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":path", path),
            ("sec-webtransport-http3-draft02", "1"),
        ])
    };
    let client = RawClient::with_settings(&[(H3_DATAGRAM, 1), (DRAFT02_ENABLED, 1)], |_| {}).await;
    let (_send, mut response) = client.open(&[&request("/refused")]).await;
    let refused = head(&mut response).await.unwrap();
    assert_eq!(field(&refused, ":status").unwrap(), "403");
    assert_eq!(field(&refused, "sec-webtransport-http3-draft"), None);

    let (_connect, mut response) = client.open(&[&request("/")]).await;
    let accepted = head(&mut response).await.unwrap();
    assert_eq!(field(&accepted, ":status").unwrap(), "200");
    let selected = field(&accepted, "sec-webtransport-http3-draft");
    assert_eq!(selected.as_deref(), Some("draft02"));
    let (mut send, mut echoed) = client.open(&[&BIDI, &[4], b"echo"]).await;
    send.finish().unwrap();
    assert_eq!(within(echoed.read_to_end(100)).await.unwrap(), b"echo");

    let client = RawClient::new().await;
    let stream = client.open(&[&request("/")]).await;
    assert_refused(stream, MESSAGE_ERROR).await;
}

// Requirement: a client asks for the newest version that both sides support (Section 6 of
// draft-ietf-webtrans-http3-02), which is also what its request then says.
#[tokio::test]
async fn a_client_speaks_the_version_of_the_server() {
    let draft02 = [(H3_DATAGRAM, 1), (DRAFT02_ENABLED, 1)];
    let both = [
        (ENABLE_CONNECT_PROTOCOL, 1),
        (H3_DATAGRAM, 1),
        (WT_ENABLED, 1),
        (DRAFT02_ENABLED, 1),
    ];
    let expected = [
        (&draft02[..], "webtransport", Some("1")),
        (&both, "webtransport-h3", None),
    ];
    for (settings, protocol, offer) in expected {
        let (_endpoints, server, at_client) = connect(quinn::TransportConfig::default()).await;
        let client = start_client(at_client);
        let mut stream = server.open_uni().await.unwrap();
        stream.write_all(&control(settings)).await.unwrap();
        assert!(within(client.does_webtransport()).await);
        for asked in ["webtransport", "webtransport-h3"] {
            let mut request = webtransport_request();
            request
                .extensions_mut()
                .insert(Protocol::from_static(asked));
            let response = client.send_request(request, |_, _| {});
            let answer = async {
                let (mut send, mut recv) = within(server.accept_bi()).await.unwrap();
                let request = head(&mut recv).await.unwrap();
                assert_eq!(field(&request, ":protocol").as_deref(), Some(protocol));
                let offered = field(&request, "sec-webtransport-http3-draft02");
                assert_eq!(offered.as_deref(), offer);
                let answer = headers(&[
                    (":status", "200"),
                    ("sec-webtransport-http3-draft", "draft02"),
                ]);
                send.write_all(&answer).await.unwrap();
                (send, recv)
            };
            let (response, _connect) = tokio::join!(response, answer);
            let response = response.unwrap();
            assert!(response.extensions().get::<WebTransportOffer>().is_some());
            assert!(response.headers().is_empty());
        }
    }
}
