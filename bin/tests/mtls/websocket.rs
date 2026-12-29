//! WebSocket and other upgrades, when the client and the backend speak
//! different versions of HTTP.

use std::future::poll_fn;
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use h2::ext::Protocol;
use h2::server::SendResponse;
use h2::{RecvStream, SendStream};
use http::{Method, Request, Response, StatusCode};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite};

use super::support::{
    Ferric, RawBackend, block_on, connect, free_port, get, http3_client, read_head, wait_until,
    websocket_accept,
};
use super::{GLOBAL, Lab, upstream};

/// The key and its answer in RFC 6455 section 1.3.
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

/// More than every window and buffer on the way.
const LARGE: usize = 3_000_000;

/// The body of a message whose bytes tell their place.
fn pattern(length: usize) -> Vec<u8> {
    (0_u8..251).cycle().take(length).collect()
}

/// Sends `bytes` as far as the peer takes them.
async fn send_all(stream: &mut SendStream<Bytes>, mut bytes: Bytes) -> Result<(), h2::Error> {
    while !bytes.is_empty() {
        stream.reserve_capacity(bytes.len());
        while stream.capacity() == 0 {
            match poll_fn(|cx| stream.poll_capacity(cx)).await {
                Some(capacity) => capacity?,
                None => return Ok(()),
            };
        }
        let length = stream.capacity().min(bytes.len());
        stream.send_data(bytes.split_to(length), false)?;
    }
    Ok(())
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn receive(stream: &mut RecvStream) -> Option<Bytes> {
    let chunk = stream.data().await?.unwrap();
    stream.flow_control().release_capacity(chunk.len()).unwrap();
    Some(chunk)
}

#[expect(clippy::expect_used, reason = "a failed step must fail the test")]
async fn receive_exact(stream: &mut RecvStream, length: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    while bytes.len() < length {
        bytes.extend(receive(stream).await.expect("the tunnel ended early"));
    }
    bytes
}

async fn receive_to_end(stream: &mut RecvStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    while let Some(chunk) = receive(stream).await {
        bytes.extend(chunk);
    }
    bytes
}

/// What a [`TunnelBackend`] saw of one request.
#[derive(Debug, PartialEq, Eq)]
struct Asked {
    connection: usize,
    method: Method,
    protocol: Option<String>,
    uri: String,
    has_key: bool,
    has_client_cert: bool,
}

/// An HTTP/2 backend. The path of an extended CONNECT says what it does.
struct TunnelBackend {
    address: SocketAddr,
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl TunnelBackend {
    fn start(tls: Option<rustls::ServerConfig>, does_extended_connect: bool) -> Self {
        Self::with_max_streams(tls, does_extended_connect, None)
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn with_max_streams(
        tls: Option<rustls::ServerConfig>,
        does_extended_connect: bool,
        max_streams: Option<u32>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&asked);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let acceptor = tls.map(|tls| tokio_rustls::TlsAcceptor::from(Arc::new(tls)));
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let mut connection = 0;
                while let Ok((stream, _)) = listener.accept().await {
                    connection += 1;
                    let serve = Serve {
                        connection,
                        does_extended_connect,
                        max_streams,
                        has_client_cert: false,
                        log: Arc::clone(&log),
                    };
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Some(acceptor) = acceptor else {
                            return serve.run(stream).await.ok();
                        };
                        let stream = acceptor.accept(stream).await.ok()?;
                        let has_client_cert = stream.get_ref().1.peer_certificates().is_some();
                        Serve {
                            has_client_cert,
                            ..serve
                        }
                        .run(stream)
                        .await
                        .ok()
                    });
                }
            });
        });
        Self { address, asked }
    }

    fn take_asked(&self) -> Vec<Asked> {
        std::mem::take(&mut *self.asked.lock())
    }
}

struct Serve {
    connection: usize,
    does_extended_connect: bool,
    max_streams: Option<u32>,
    has_client_cert: bool,
    log: Arc<Mutex<Vec<Asked>>>,
}

impl Serve {
    async fn run(self, stream: impl AsyncRead + AsyncWrite + Unpin) -> Result<(), h2::Error> {
        let mut builder = h2::server::Builder::new();
        if self.does_extended_connect {
            builder.enable_connect_protocol();
        }
        if let Some(max_streams) = self.max_streams {
            builder.max_concurrent_streams(max_streams);
        }
        let mut connection = builder.handshake(stream).await?;
        while let Some(request) = connection.accept().await {
            let (request, respond) = request?;
            self.log.lock().push(Asked {
                connection: self.connection,
                method: request.method().clone(),
                protocol: request
                    .extensions()
                    .get::<Protocol>()
                    .map(|protocol| protocol.as_str().to_owned()),
                uri: request.uri().to_string(),
                has_key: request.headers().contains_key("sec-websocket-key"),
                has_client_cert: self.has_client_cert,
            });
            tokio::spawn(answer(request, respond));
        }
        Ok(())
    }
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn answer(
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
) -> Result<(), h2::Error> {
    let status = |status| {
        Response::builder()
            .status(status)
            .header("sec-websocket-protocol", "chat")
            .body(())
            .unwrap()
    };
    let path = request.uri().path().to_owned();
    let mut body = request.into_body();
    match path.as_str() {
        "/refuse" => respond
            .send_response(status(403), false)?
            .send_data(Bytes::from_static(b"no tunnel"), true),
        "/no-content" => respond.send_response(status(204), true).map(drop),
        // Sends at once, and ends the tunnel right after that.
        "/push" => {
            let mut stream = respond.send_response(status(200), false)?;
            send_all(&mut stream, pattern(LARGE).into()).await?;
            stream.send_data(Bytes::new(), true)
        }
        // Echoes, and says goodbye when the client has ended its half.
        _ => {
            let mut stream = respond.send_response(status(200), false)?;
            while let Some(chunk) = body.data().await {
                let chunk = chunk?;
                body.flow_control().release_capacity(chunk.len())?;
                send_all(&mut stream, chunk).await?;
            }
            stream.send_data(Bytes::from_static(b"goodbye"), true)
        }
    }
}

/// An edge whose clients speak cleartext HTTP/2 with extended CONNECT.
fn http2_edge(lab: &Lab, proxy: &str) -> (u16, Ferric) {
    let port = free_port();
    let config = http2_edge_config(port, proxy);
    (port, Ferric::start(lab.path(), "edge", port, &config))
}

fn http2_edge_config(port: u16, proxy: &str) -> String {
    format!(
        "{GLOBAL}\n*:{port} {{\nconsole_log\nhttp {{\nprotocols h2c\n\
         h2_enable_connect_protocol\n}}\nproxy {{\n{proxy}\n}}\n}}\n"
    )
}

type Tunnel = (Response<RecvStream>, SendStream<Bytes>);

/// Asks the edge for a tunnel over HTTP/2.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn open(port: u16, protocol: &'static str, path: &str) -> Tunnel {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (client, mut connection) = h2::client::handshake(stream).await.unwrap();
    // The edge has to announce extended CONNECT first.
    let mut pings = connection.ping_pong().unwrap();
    tokio::spawn(connection);
    pings.ping(h2::Ping::opaque()).await.unwrap();
    let mut client = client.ready().await.unwrap();
    assert!(client.is_extended_connect_protocol_enabled());
    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("http://app.example{path}"))
        .header("sec-websocket-version", "13")
        .extension(Protocol::from_static(protocol))
        .body(())
        .unwrap();
    let (response, stream) = client.send_request(request, false).unwrap();
    (response.await.unwrap(), stream)
}

/// Echoes messages in both directions, and ends the tunnel from the client.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn use_tunnel((response, mut to_edge): Tunnel, goodbye: &[u8]) {
    let mut from_edge = response.into_body();
    for length in [1, 125, 70_000, LARGE] {
        let message = pattern(length);
        let sent = Bytes::from(message.clone());
        // At the same time, because the message does not fit in the buffers.
        let sender = tokio::spawn(async move {
            send_all(&mut to_edge, sent).await.unwrap();
            to_edge
        });
        let echo = receive_exact(&mut from_edge, length).await;
        assert!(echo == message, "{length} bytes came back changed");
        to_edge = sender.await.unwrap();
    }
    to_edge.send_data(Bytes::new(), true).unwrap();
    assert_eq!(receive_to_end(&mut from_edge).await, goodbye);
}

/// Sends an upgrade over HTTP/1.1, and returns the head of the response.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn upgrade(port: u16, protocol: &str, path: &str, fields: &str) -> (String, TcpStream) {
    let mut stream = connect(port).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: app.example\r\nConnection: Upgrade\r\n\
         Upgrade: {protocol}\r\n{fields}\r\n"
    )
    .unwrap();
    (read_lowercase_head(&mut stream), stream)
}

/// Reads the head of a message in lower case, and nothing of what follows it.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn read_lowercase_head(stream: &mut TcpStream) -> String {
    let head = String::from_utf8(read_head(stream).unwrap()).unwrap();
    head.to_lowercase()
}

fn websocket(port: u16, path: &str) -> (String, TcpStream) {
    let fields = format!("Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {KEY}\r\n");
    upgrade(port, "websocket", path, &fields)
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn echo(stream: &mut TcpStream, message: &[u8]) {
    let mut sender = stream.try_clone().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(move || sender.write_all(message).unwrap());
        let mut echo = vec![0; message.len()];
        stream.read_exact(&mut echo).unwrap();
        assert!(echo == message, "{} bytes came back changed", message.len());
    });
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn mtls_server(lab: &Lab, alpn: &[&[u8]]) -> rustls::ServerConfig {
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        lab.ca.roots(),
        Arc::new(ferric_tls::builder::post_quantum_provider()),
    )
    .build()
    .unwrap();
    let mut config = ferric_tls::builder::server_config_builder()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(lab.server.chain(), lab.server.private_key())
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
    config
}

fn mtls_upstream(lab: &Lab, address: SocketAddr) -> String {
    let url = format!("https://localhost:{}", address.port());
    upstream(&url, &lab.ca, &lab.ca.client("edge"), "")
}

// Requirement: an HTTP/1.1 client gets the answer to its key, which the proxy
// computes, because the backend does not get the key (RFC 8441 section 5).
#[test]
fn an_http1_websocket_reaches_an_http2_backend_over_mtls() {
    let lab = Lab::new();
    let backend = TunnelBackend::start(Some(mtls_server(&lab, &[b"h2"])), true);
    let (port, _edge) = lab.edge(&format!(
        "http2 true\n{}",
        mtls_upstream(&lab, backend.address)
    ));

    let (head, mut stream) = websocket(port, "/chat?a=b");
    assert!(head.starts_with("http/1.1 101 "), "{head}");
    for field in [
        "connection: upgrade".to_owned(),
        "upgrade: websocket".to_owned(),
        format!("sec-websocket-accept: {}", ACCEPT.to_lowercase()),
        "sec-websocket-protocol: chat".to_owned(),
    ] {
        assert_eq!(
            head.lines().filter(|line| *line == field).count(),
            1,
            "{field} in {head}"
        );
    }
    assert_eq!(
        backend.take_asked(),
        [Asked {
            connection: 1,
            method: Method::CONNECT,
            protocol: Some("websocket".to_owned()),
            uri: "https://app.example/chat?a=b".to_owned(),
            has_key: false,
            has_client_cert: true,
        }]
    );

    for length in [1, 125, 70_000, LARGE] {
        echo(&mut stream, &pattern(length));
    }
    // The backend can still send after the client has ended its half.
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"goodbye");
}

#[test]
fn a_large_message_right_before_the_end_arrives_in_full() {
    let lab = Lab::new();
    let backend = TunnelBackend::start(None, true);
    let proxy = format!("http2_only true\nupstream \"http://{}\"", backend.address);

    let (port, _edge) = lab.edge(&proxy);
    let (head, mut stream) = websocket(port, "/push");
    assert!(head.starts_with("http/1.1 101 "), "{head}");
    let mut message = Vec::new();
    stream.read_to_end(&mut message).unwrap();
    assert!(message == pattern(LARGE), "{} bytes", message.len());

    let (port, _edge) = http2_edge(&lab, &proxy);
    for _ in 0..5 {
        block_on(async {
            let (response, _to_edge) = open(port, "websocket", "/push").await;
            assert_eq!(response.status(), 200);
            let message = receive_to_end(&mut response.into_body()).await;
            assert!(message == pattern(LARGE), "{} bytes", message.len());
        });
    }
}

#[test]
fn an_http2_websocket_reaches_an_http2_backend() {
    let lab = Lab::new();
    let backend = TunnelBackend::start(None, true);
    let (port, _edge) = http2_edge(
        &lab,
        &format!("http2_only true\nupstream \"http://{}\"", backend.address),
    );
    for protocol in ["websocket", "echo"] {
        block_on(async {
            let tunnel = open(port, protocol, "/chat").await;
            assert_eq!(tunnel.0.status(), 200);
            let fields = tunnel.0.headers();
            assert_eq!(fields.get("sec-websocket-protocol").unwrap(), "chat");
            for name in ["upgrade", "connection", "sec-websocket-accept"] {
                assert!(!fields.contains_key(name), "{fields:?}");
            }
            use_tunnel(tunnel, b"goodbye").await;
        });
        let asked = backend.take_asked();
        assert_eq!(asked[0].protocol.as_deref(), Some(protocol), "{asked:?}");
    }
}

// Requirement: an HTTP/2 client sends no key, but an HTTP/1.1 backend needs
// one, and the client takes only a 200 for an open tunnel.
#[test]
fn an_http2_websocket_reaches_an_http1_backend() {
    let lab = Lab::new();
    let backend_port = free_port();
    let backend = std::thread::spawn({
        let listener = TcpListener::bind(("127.0.0.1", backend_port)).unwrap();
        move || {
            // One connection with the right answer, and one with a wrong one.
            for is_right in [true, false] {
                let (mut stream, _) = listener.accept().unwrap();
                let head = String::from_utf8(read_head(&mut stream).unwrap()).unwrap();
                assert!(head.starts_with("GET /chat HTTP/1.1\r\n"), "{head}");
                let key = websocket_key(&head);
                assert_eq!(key.len(), KEY.len(), "{head}");
                let accept = if is_right {
                    websocket_accept(key)
                } else {
                    ACCEPT.to_owned()
                };
                write!(
                    stream,
                    "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n\
                     Upgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                )
                .unwrap();
                let mut reader = stream.try_clone().unwrap();
                std::io::copy(&mut reader, &mut stream).unwrap();
            }
        }
    });
    let (port, edge) = http2_edge(
        &lab,
        &format!("upstream \"http://127.0.0.1:{backend_port}\""),
    );
    block_on(async {
        let tunnel = open(port, "websocket", "/chat").await;
        assert_eq!(tunnel.0.status(), 200);
        for name in ["upgrade", "connection", "sec-websocket-accept"] {
            assert!(!tunnel.0.headers().contains_key(name), "{:?}", tunnel.0);
        }
        use_tunnel(tunnel, b"").await;

        let (response, _to_edge) = open(port, "websocket", "/chat").await;
        assert_eq!(response.status(), 502);
    });
    backend.join().unwrap();
    wait_until("the wrong answer is in the log", || {
        edge.log().contains("did not accept it")
    });
}

#[expect(clippy::expect_used, reason = "a failed step must fail the test")]
fn websocket_key(head: &str) -> &str {
    head.lines()
        .find_map(|line| {
            let (name, value) = line.split_once(": ")?;
            name.eq_ignore_ascii_case("sec-websocket-key")
                .then_some(value)
        })
        .expect("no key")
}

// Requirement: Ferric opens no tunnel over HTTP/3, whatever the configuration
// says, and goes on with other requests. The client library cannot send a CONNECT
// without a protocol, so a test of the request handler covers that.
#[test]
fn a_tunnel_over_http3_is_refused() {
    let lab = Lab::new();
    let backend = TunnelBackend::start(None, true);
    let port = free_port();
    let config = format!(
        "{GLOBAL}\nlocalhost:{port} {{\nconsole_log\ntls \"{}\" \"{}\"\nhttp {{\n\
         protocols h1 h3\nh3_enable_connect_protocol\n}}\n\
         proxy {{\nhttp2_only true\nupstream \"http://{}\"\n}}\n}}\n",
        lab.server.cert.display(),
        lab.server.key.display(),
        backend.address,
    );
    let _edge = Ferric::start(lab.path(), "edge", port, &config);
    block_on(async {
        let mut client = http3_client(lab.ca.roots(), port).await;
        let request = Request::connect(format!("https://localhost:{port}/chat"))
            .extension(h3::ext::Protocol::CONNECT_UDP)
            .body(())
            .unwrap();
        let mut stream = client.send_request(request).await.unwrap();
        let response = stream.recv_response().await;
        assert!(response.is_err(), "{response:?}");

        let request = Request::get(format!("https://localhost:{port}/"))
            .body(())
            .unwrap();
        let mut stream = client.send_request(request).await.unwrap();
        stream.finish().await.unwrap();
        assert_eq!(stream.recv_response().await.unwrap().status(), 200);
    });
    let asked = backend.take_asked();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].method, Method::GET);
}

// Requirement: only an open tunnel is a success for an HTTP/2 client.
#[test]
fn a_backend_can_refuse_a_tunnel() {
    let lab = Lab::new();
    let backend = TunnelBackend::start(None, true);
    let proxy = format!("http2_only true\nupstream \"http://{}\"", backend.address);
    let (port, _edge) = http2_edge(&lab, &proxy);
    block_on(async {
        let (response, _to_edge) = open(port, "websocket", "/refuse").await;
        assert_eq!(response.status(), 403);
        assert_eq!(
            receive_to_end(&mut response.into_body()).await,
            b"no tunnel"
        );
        let (response, _to_edge) = open(port, "websocket", "/no-content").await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    });

    let (port, _edge) = lab.edge(&proxy);
    let (head, _stream) = websocket(port, "/refuse");
    assert!(head.starts_with("http/1.1 403 "), "{head}");
    backend.take_asked();
    let (head, _stream) = upgrade(port, "websocket", "/chat", "Sec-WebSocket-Key: short\r\n");
    assert!(head.starts_with("http/1.1 400 "), "{head}");
    assert_eq!(backend.take_asked(), []);
}

// Requirement: an upgrade that fails is no reason to end the HTTP/2 connection
// that other requests share.
#[test]
fn a_failed_upgrade_keeps_the_shared_connection() {
    let lab = Lab::new();
    let backend = TunnelBackend::start(None, true);
    let proxy = format!("http2_only true\nupstream \"http://{}\"", backend.address);
    let (port, _edge) = lab.edge(&proxy);
    let key = format!("Sec-WebSocket-Key: {KEY}\r\n");
    for (path, key, status) in [
        ("/chat", "Sec-WebSocket-Key: short\r\n", 400),
        ("/no-content", key.as_str(), 502),
    ] {
        assert_eq!(get(port, "app.example", &[]).status, 200);
        let (head, _stream) = upgrade(port, "websocket", path, key);
        assert!(head.starts_with(&format!("http/1.1 {status} ")), "{head}");
        assert_eq!(get(port, "app.example", &[]).status, 200);
    }
    let asked = backend.take_asked();
    assert!(asked.iter().all(|asked| asked.connection == 1), "{asked:?}");
}

// Requirement: a backend that does no extended CONNECT gets the upgrade over
// HTTP/1.1, if it speaks that too.
#[test]
fn an_upgrade_uses_http1_if_the_backend_cannot_do_it_over_http2() {
    let lab = Lab::new();
    let backend = TunnelBackend::start(Some(mtls_server(&lab, &[b"h2"])), false);
    let http1 = RawBackend::start(
        "127.0.0.1:0",
        &lab.ca,
        &lab.server,
        "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n",
    );
    // Stands in for one backend with both versions, and looks at ALPN.
    let front = AlpnSwitch::start(backend.address, http1.address);
    let (port, _edge) = lab.edge(&format!(
        "http2 true\n{}",
        mtls_upstream(&lab, front.address)
    ));
    for _ in 0..2 {
        assert_eq!(get(port, "app.example", &[]).status, 200);
        let (head, mut stream) = upgrade(port, "echo", "/", "");
        assert!(head.starts_with("http/1.1 101 "), "{head}");
        echo(&mut stream, b"over HTTP/1.1");
    }
    // Ordinary requests still share the HTTP/2 connection.
    let asked = backend.take_asked();
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert!(
        asked
            .iter()
            .all(|asked| asked.connection == 1 && asked.method == Method::GET)
    );
    let seen = http1.take_seen();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|seen| seen.client_cert.is_some()));
}

/// Passes each connection on to one of two TLS servers, depending on whether
/// the client offers HTTP/2 in ALPN.
struct AlpnSwitch {
    address: SocketAddr,
}

impl AlpnSwitch {
    #[expect(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        reason = "a failed step must fail the test"
    )]
    fn start(http2: SocketAddr, http1: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                std::thread::spawn(move || {
                    let mut client = stream?;
                    let mut hello = vec![0; 5];
                    client.read_exact(&mut hello)?;
                    let length = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
                    hello.resize(5 + length, 0);
                    client.read_exact(&mut hello[5..])?;
                    let offers_http2 = hello.windows(3).any(|name| name == b"\x02h2");
                    let mut server = TcpStream::connect(if offers_http2 { http2 } else { http1 })?;
                    server.write_all(&hello)?;
                    let (mut from_client, mut to_server) =
                        (client.try_clone()?, server.try_clone()?);
                    std::thread::spawn(move || {
                        let copied = std::io::copy(&mut from_client, &mut to_server);
                        to_server.shutdown(std::net::Shutdown::Write)?;
                        copied
                    });
                    std::io::copy(&mut server, &mut client)?;
                    client.shutdown(std::net::Shutdown::Write)
                });
            }
        });
        Self { address }
    }
}

// Requirement: if no version can carry the upgrade, the client gets a 502 and
// the log says why. That is no failure of the backend, so it stays in use.
#[test]
fn an_upgrade_that_the_backend_cannot_do_is_a_clear_502() {
    let lab = Lab::new();
    let tls = TunnelBackend::start(Some(mtls_server(&lab, &[b"h2"])), false);
    let cleartext = TunnelBackend::start(None, false);
    for (backend, proxy) in [
        (
            &tls,
            format!("http2 true\n{}", mtls_upstream(&lab, tls.address)),
        ),
        (
            &tls,
            format!("http2_only true\n{}", mtls_upstream(&lab, tls.address)),
        ),
        (
            &cleartext,
            format!("http2 true\nupstream \"http://{}\"", cleartext.address),
        ),
    ] {
        let (port, edge) = lab.edge(&format!("circuit_breaker {{\nmax_fails 2\n}}\n{proxy}"));
        for _ in 0..4 {
            let (head, _stream) = websocket(port, "/chat");
            assert!(head.starts_with("http/1.1 502 "), "{head}");
        }
        assert!(
            edge.log()
                .contains("does not support upgrades such as WebSocket over HTTP/2"),
            "{}",
            edge.log()
        );
        assert_eq!(get(port, "app.example", &[]).status, 200);
        let asked = backend.take_asked();
        assert_eq!(asked.len(), 1, "{asked:?}");
    }
}

// Requirement: a backend that never says whether it does extended CONNECT holds
// an attempt for ten seconds at most, also without a `connection_timeout`.
#[test]
fn an_upgrade_does_not_wait_forever_for_the_settings() {
    let lab = Lab::new();
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = silent.local_addr().unwrap();
    let (port, _edge) = lab.edge(&format!(
        "http2_only true\nmax_retries_per_upstream 0\n\
         upstream \"http://{address}\" {{\nconnection_timeout false\n}}"
    ));
    let (head, _stream) = websocket(port, "/chat");
    assert!(head.starts_with("http/1.1 504 "), "{head}");
}

// Requirement: only the proxy opens a tunnel. Another module that has a page
// for the URL does not, because the client would take the page for the tunnel.
#[test]
fn a_page_is_no_tunnel() {
    let lab = Lab::new();
    std::fs::write(lab.path().join("page.txt"), "a page").unwrap();
    let port = free_port();
    let config = format!(
        "{GLOBAL}\n*:{port} {{\nconsole_log\nroot \"{}\"\nhttp {{\nprotocols h2c\n\
         h2_enable_connect_protocol\n}}\nlocation /status {{\nstatus 204\n}}\n}}\n",
        lab.path().display()
    );
    let edge = Ferric::start(lab.path(), "edge", port, &config);
    block_on(async {
        for (path, status) in [("/page.txt", 501), ("/status", 501), ("/missing", 404)] {
            let (response, _to_edge) = open(port, "websocket", path).await;
            assert_eq!(response.status(), status, "{path}");
        }
    });
    let log = edge.log();
    let mut refusals = log.lines().filter(|line| line.contains("opens no tunnel"));
    // Any client can send such a request, so it is no error of the server.
    let is_warning = |line: &str| line.contains("WARN") && !line.contains("ERROR");
    assert!(refusals.next().is_some_and(is_warning), "{log}");
    assert!(refusals.all(is_warning), "{log}");
}

// Requirement: a plain CONNECT gets a success only if it opens a tunnel, which
// the forward proxy does.
#[test]
fn only_the_forward_proxy_accepts_a_connect() {
    let lab = Lab::new();
    let target = http1_backend("target");
    let forward_proxy = format!(
        "forward_proxy {{\nallow_domains \"127.0.0.1\"\nallow_ports {}\n\
         deny_ips \"192.0.2.0/24\"\n}}",
        target.port()
    );
    for (directive, status) in [("status 200", 501), (forward_proxy.as_str(), 200)] {
        let port = free_port();
        let config = format!("{GLOBAL}\n*:{port} {{\nconsole_log\n{directive}\n}}\n");
        let _edge = Ferric::start(lab.path(), "edge", port, &config);
        let mut stream = connect(port).unwrap();
        write!(
            stream,
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
        )
        .unwrap();
        let head = read_lowercase_head(&mut stream);
        assert!(head.starts_with(&format!("http/1.1 {status} ")), "{head}");
        if status == 200 {
            stream.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
            let head = read_lowercase_head(&mut stream);
            assert!(head.starts_with("http/1.1 200 "), "{head}");
        }
    }
}

// Requirement: tunnels count toward the streams that an HTTP/2 backend allows on
// a connection. Requests beyond them use another connection instead of waiting
// for a tunnel to end, and streams that have ended are free again.
#[test]
fn tunnels_do_not_use_up_the_streams_of_other_requests() {
    let lab = Lab::new();
    let backend = TunnelBackend::with_max_streams(None, true, Some(2));
    let url = format!("http://{}", backend.address);
    let (port, _edge) = lab.edge(&format!("http2_only true\nupstream \"{url}\""));
    let mut tunnels: Vec<_> = (0..5).map(|_| websocket(port, "/chat").1).collect();
    for _ in 0..20 {
        assert_eq!(get(port, "app.example", &[]).status, 200);
    }
    for tunnel in &mut tunnels {
        echo(tunnel, b"still here");
    }
    let asked = backend.take_asked();
    let connections: Vec<_> = asked.iter().map(|asked| asked.connection).collect();
    assert_eq!(connections[..5], [1, 1, 2, 2, 3]);
    assert!(
        connections[5..].iter().all(|used| *used == 3),
        "{connections:?}"
    );

    drop(tunnels);
    wait_until("the streams of the first connections are free", || {
        let _open: Vec<_> = (0..4).map(|_| websocket(port, "/chat").1).collect();
        let asked = backend.take_asked();
        asked.iter().all(|asked| asked.connection <= 3)
    });
}

/// An HTTP/1.1 backend that accepts every upgrade, and answers other requests
/// with `name`.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn http1_backend(name: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            std::thread::spawn(move || {
                while let Ok(head) = read_head(&mut stream) {
                    if head.starts_with(b"GET /chat ") {
                        stream
                            .write_all(
                                b"HTTP/1.1 101 Switching Protocols\r\n\
                                  Connection: upgrade\r\nUpgrade: websocket\r\n\r\n",
                            )
                            .unwrap();
                        let mut reader = stream.try_clone().unwrap();
                        let _ended = std::io::copy(&mut reader, &mut stream);
                        return;
                    }
                    let length = name.len();
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{name}"
                    )
                    .unwrap();
                }
            });
        }
    });
    address
}

// Requirement: an open tunnel takes one connection of the `limit`, whatever the
// version of the backend, and gives it back when it ends.
#[test]
fn a_tunnel_counts_toward_the_limit() {
    let lab = Lab::new();
    let http1 = http1_backend("http1");
    let http2 = TunnelBackend::start(None, true);
    for (version, address) in [("", http1), ("http2_only true\n", http2.address)] {
        let (port, _edge) = lab.edge(&format!(
            "{version}upstream \"http://{address}\" {{\nlimit 2\n\
             connection_timeout \"1s\"\n}}"
        ));
        let (head, first) = websocket(port, "/chat");
        assert!(head.starts_with("http/1.1 101 "), "{head}");
        assert_eq!(get(port, "app.example", &[]).status, 200);
        let (_, mut second) = websocket(port, "/chat");
        assert_eq!(get(port, "app.example", &[]).status, 503, "{version}");

        drop(first);
        wait_until("the connection of the first tunnel is free", || {
            get(port, "app.example", &[]).status == 200
        });
        echo(&mut second, b"still here");
    }
}

// Requirement: a tunnel without a byte in either direction for the
// `tunnel_timeout` gives its connection back, whatever the version of the
// backend. Bytes keep it open.
#[test]
fn a_silent_tunnel_ends() {
    let lab = Lab::new();
    let http1 = http1_backend("http1");
    let http2 = TunnelBackend::start(None, true);
    for (version, address) in [("", http1), ("http2_only true\n", http2.address)] {
        let (port, _edge) = lab.edge(&format!(
            "{version}tunnel_timeout \"2s\"\nupstream \"http://{address}\" {{\nlimit 1\n\
             connection_timeout \"1s\"\n}}"
        ));
        let (head, mut tunnel) = websocket(port, "/chat");
        assert!(head.starts_with("http/1.1 101 "), "{head}");
        for _ in 0..6 {
            std::thread::sleep(Duration::from_millis(500));
            echo(&mut tunnel, b"still here");
        }
        assert_eq!(get(port, "app.example", &[]).status, 503, "{version}");
        wait_until("the connection of the silent tunnel is free", || {
            get(port, "app.example", &[]).status == 200
        });
        assert_eq!(tunnel.read(&mut [0]).unwrap(), 0, "{version}");
    }
}

/// How many bytes go through a tunnel after one side has ended, and the time
/// between them.
const LATE_BYTES: usize = 10;
const LATE_INTERVAL: Duration = Duration::from_millis(300);

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn send_late_bytes(stream: &mut TcpStream) {
    for _ in 0..LATE_BYTES {
        stream.write_all(b"x").unwrap();
        std::thread::sleep(LATE_INTERVAL);
    }
}

/// An HTTP/1.1 backend that never closes the connection of a tunnel. It ends its
/// side of `/ended` at once. In other tunnels it sends some bytes after the
/// client has ended its side. It counts the bytes that it gets.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn stubborn_backend() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&received);
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let count = Arc::clone(&count);
            std::thread::spawn(move || {
                let head = read_lowercase_head(&mut stream);
                if !head.contains("upgrade: websocket") {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .unwrap();
                    return;
                }
                stream
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\n\
                          Connection: upgrade\r\nUpgrade: websocket\r\n\r\n",
                    )
                    .unwrap();
                let has_ended = head.starts_with("get /ended ");
                if has_ended {
                    stream.shutdown(Shutdown::Write).unwrap();
                }
                while matches!(stream.read(&mut [0]), Ok(1)) {
                    count.fetch_add(1, Ordering::Relaxed);
                }
                if !has_ended {
                    send_late_bytes(&mut stream);
                }
                loop {
                    std::thread::park();
                }
            });
        }
    });
    (address, received)
}

// Requirement: once one side of a tunnel has ended, the tunnel goes on while the
// other side sends, and then gives its connection back although that side never
// ends its own.
#[test]
fn a_half_closed_tunnel_ends_once_it_is_silent() {
    let lab = Lab::new();
    let (address, received) = stubborn_backend();
    let (port, _edge) = lab.edge(&format!(
        "tunnel_timeout \"1s\"\nupstream \"http://{address}\" {{\nlimit 1\n\
         connection_timeout \"1s\"\n}}"
    ));
    let is_free = || get(port, "app.example", &[]).status == 200;

    let (head, mut client) = websocket(port, "/client");
    assert!(head.starts_with("http/1.1 101 "), "{head}");
    client.shutdown(Shutdown::Write).unwrap();
    client.read_exact(&mut [0]).unwrap();
    assert!(!is_free());
    client.read_exact(&mut [0; LATE_BYTES - 1]).unwrap();
    wait_until("the backend that ignores the end holds nothing", is_free);

    let (head, mut client) = websocket(port, "/ended");
    assert!(head.starts_with("http/1.1 101 "), "{head}");
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
    let mut sender = client.try_clone().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(move || send_late_bytes(&mut sender));
        std::thread::sleep(LATE_INTERVAL);
        assert!(!is_free());
    });
    wait_until("the client that ignores the end holds nothing", is_free);
    assert_eq!(received.load(Ordering::Relaxed), LATE_BYTES);
    drop(client);
}

/// The status of a request over an HTTP/2 connection of its own.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn http2_status(port: u16) -> u16 {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (client, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(connection);
    let request = Request::get("http://app.example/").body(()).unwrap();
    let mut client = client.ready().await.unwrap();
    let (response, _) = client.send_request(request, true).unwrap();
    response.await.unwrap().status().as_u16()
}

// Requirement: a tunnel whose backend ends first, as WebSocket servers do, gives
// its connection back as soon as the HTTP/2 client has ended its side too.
#[test]
fn an_http2_tunnel_that_the_backend_ends_first_is_over_at_once() {
    let lab = Lab::new();
    let backend = TunnelBackend::start(None, true);
    let (port, _edge) = http2_edge(
        &lab,
        &format!(
            "http2_only true\nupstream \"http://{}\" {{\nlimit 1\n\
             connection_timeout \"1s\"\n}}",
            backend.address
        ),
    );
    block_on(async move {
        let (response, mut to_edge) = open(port, "websocket", "/push").await;
        assert_eq!(response.status(), 200);
        let mut from_edge = response.into_body();
        assert!(receive_to_end(&mut from_edge).await == pattern(LARGE));
        // The edge may have reset its stream already.
        let _reset = to_edge.send_data(Bytes::new(), true);
        // The client is still connected. `block_on` limits the time.
        while http2_status(port).await != 200 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
}

// Requirement: what an HTTP/2 client sends after the backend has ended its side
// still arrives, as over HTTP/1.1.
#[test]
fn a_backend_that_ends_first_gets_the_rest_of_the_client() {
    let lab = Lab::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let backend = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let head = String::from_utf8(read_head(&mut stream).unwrap()).unwrap();
        let accept = websocket_accept(websocket_key(&head));
        write!(
            stream,
            "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\n\
             upgrade: websocket\r\nsec-websocket-accept: {accept}\r\n\r\nbye"
        )
        .unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).unwrap();
        rest
    });
    let (port, _edge) = http2_edge(&lab, &format!("upstream \"http://{address}\""));
    block_on(async move {
        let (response, mut to_edge) = open(port, "websocket", "/").await;
        assert_eq!(response.status(), 200);
        assert_eq!(receive_to_end(&mut response.into_body()).await, b"bye");
        // The edge has seen the end of the backend for some time.
        tokio::time::sleep(Duration::from_millis(200)).await;
        send_all(&mut to_edge, pattern(LARGE).into()).await.unwrap();
        to_edge.send_data(Bytes::new(), true).unwrap();
        let rest = tokio::task::spawn_blocking(|| backend.join().unwrap());
        assert!(rest.await.unwrap() == pattern(LARGE));
    });
}

// Requirement: `least_conn` counts an open tunnel as a connection.
#[test]
fn least_conn_avoids_the_backend_with_the_tunnel() {
    let lab = Lab::new();
    let (port, _edge) = lab.edge(&format!(
        "algorithm least_conn\nupstream \"http://{}\"\nupstream \"http://{}\"",
        http1_backend("first"),
        http1_backend("second")
    ));
    let texts = || -> Vec<_> {
        (0..10)
            .map(|_| {
                let response = get(port, "app.example", &[]).text;
                // Without the header fields, as the date changes.
                response.split_once("\r\n\r\n").unwrap().1.to_owned()
            })
            .collect()
    };
    let (_, one) = websocket(port, "/chat");
    let seen = texts();
    let free = &seen[0];
    assert!(seen.iter().all(|text| text == free), "{seen:?}");
    // This one goes to the free backend, and the end of the first tunnel then
    // makes the other one free.
    let (_, _two) = websocket(port, "/chat");
    drop(one);
    wait_until("the other backend is the free one", || {
        texts().iter().all(|text| text != free)
    });
}

// Requirement: a tunnel shares its connection, and neither a timeout nor a
// reload cuts it off, as with an HTTP/1.1 backend.
#[test]
fn a_tunnel_stays_open_beside_other_requests() {
    let lab = Lab::new();
    let backend = TunnelBackend::start(None, true);
    let url = format!("http://{}", backend.address);
    for keepalive in [true, false] {
        let proxy = format!(
            "http2_only true\nkeepalive {keepalive}\nupstream \"{url}\" {{\nlimit 3\n\
             idle_timeout \"1s\"\n}}"
        );
        let port = free_port();
        let config = |proxy: &str| {
            super::edge_config(port, proxy).replacen(
                "console_log",
                "console_log\nhttp {\ntimeout \"1s\"\n}",
                1,
            )
        };
        let edge = Ferric::start(lab.path(), "edge", port, &config(&proxy));
        let (head, mut stream) = websocket(port, "/chat");
        assert!(head.starts_with("http/1.1 101 "), "{head}");
        let (_, mut second) = websocket(port, "/chat");
        for _ in 0..3 {
            assert_eq!(get(port, "app.example", &[]).status, 200);
        }
        echo(&mut stream, b"one");
        echo(&mut second, b"two");
        let asked = backend.take_asked();
        let connections = asked.iter().map(|asked| asked.connection);
        let shared = connections.clone().max() == connections.min();
        assert_eq!(shared, keepalive, "{asked:?}");

        std::thread::sleep(Duration::from_millis(2500));
        echo(&mut stream, b"after the timeouts");
        edge.reload_with(&config(&format!("{proxy}\nrequest_header +X-New \"1\"")));
        // A reload retires the pooled connections.
        let newest = |asked: &[Asked]| asked.iter().map(|asked| asked.connection).max();
        let before = newest(&asked);
        wait_until("a request uses a new connection", || {
            assert_eq!(get(port, "app.example", &[]).status, 200);
            newest(&backend.take_asked()) > before
        });
        echo(&mut stream, &pattern(100_000));
        echo(&mut second, b"still here");
        backend.take_asked();
    }
}
