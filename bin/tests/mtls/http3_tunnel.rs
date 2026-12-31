//! WebSocket (RFC 9220) and `CONNECT` (RFC 9114 section 4.4) over HTTP/3. The
//! client writes the frames itself, because the client library can open neither.

#![expect(
    unreachable_pub,
    reason = "`pub(crate)` in this private module trips `redundant_pub_crate`"
)]

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use zincio_http::hpack::Header;
use zincio_http::qpack::{Decoder, Encoder};
use zincio_http::{Frame, FrameDecoder, Settings};

use super::support::{
    Ferric, block_on, connect, free_port, get_tls, read_head, wait_until, websocket_accept,
};
use super::websocket::{LARGE, TunnelBackend, open as open_http2, pattern, websocket_key};
use super::{GLOBAL, Lab};

/// The setting of RFC 9220 section 5.
const ENABLE_CONNECT_PROTOCOL: u64 = 0x08;

const REQUEST_CANCELLED: u64 = 0x010c;
const MESSAGE_ERROR: u64 = 0x010e;
const CONNECT_ERROR: u64 = 0x010f;

/// The login of `alice` in [`LOGIN`].
const CREDENTIALS: &str = "Basic YWxpY2U6c2VjcmV0MTIz";
const LOGIN: &str = r#"basic_auth {
    users {
        alice "$argon2id$v=19$m=19456,t=2,p=1$1XZH7AjwFRBV5f1z+BirSw$aHX2OgWWGHjtMy07YE+a6YOK0UQKS7GK5ZUMEcWGE74"
    }
}"#;

/// A connection over HTTP/3.
pub struct Client {
    pub connection: quinn::Connection,
    authority: String,
    does_extended_connect: bool,
    /// Streams that have to stay open.
    _critical: (quinn::SendStream, Vec<quinn::RecvStream>),
}

impl Client {
    pub async fn new(lab: &Lab, port: u16) -> Self {
        Self::with_transport(lab, port, quinn::TransportConfig::default()).await
    }

    pub async fn with_settings(lab: &Lab, port: u16, settings: Settings) -> Self {
        Self::start(lab, port, quinn::TransportConfig::default(), settings).await
    }

    async fn with_transport(lab: &Lab, port: u16, transport: quinn::TransportConfig) -> Self {
        Self::start(lab, port, transport, Settings::new()).await
    }

    #[expect(
        clippy::panic,
        clippy::unwrap_used,
        reason = "a failed step must fail the test"
    )]
    async fn start(
        lab: &Lab,
        port: u16,
        transport: quinn::TransportConfig,
        settings: Settings,
    ) -> Self {
        let mut tls = ferric_tls::builder::client_config_builder()
            .unwrap()
            .with_root_certificates(lab.ca.roots())
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut endpoint = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
        let mut config = quinn::ClientConfig::new(Arc::new(tls));
        config.transport_config(Arc::new(transport));
        endpoint.set_default_client_config(config);
        let connection = endpoint
            .connect(([127, 0, 0, 1], port).into(), "localhost")
            .unwrap()
            .await
            .unwrap();

        let mut wire = BytesMut::from(&[0x00][..]);
        Frame::Settings(settings).encode(&mut wire);
        let mut control = connection.open_uni().await.unwrap();
        control.write_all(&wire).await.unwrap();

        // The control stream and those of QPACK.
        let mut streams = Vec::new();
        let mut settings = Ok(None);
        while streams.len() < 3 {
            let mut stream = connection.accept_uni().await.unwrap();
            let mut kind = [0xff];
            stream.read_exact(&mut kind).await.unwrap();
            let mut from_edge = FromEdge::new(stream);
            if kind == [0x00] {
                settings = from_edge.frame().await;
            }
            streams.push(from_edge.stream);
        }
        let Ok(Some(Frame::Settings(settings))) = settings else {
            panic!("not the settings: {settings:?}");
        };
        Self {
            connection,
            authority: format!("localhost:{port}"),
            does_extended_connect: settings.get(ENABLE_CONNECT_PROTOCOL) == Some(1),
            _critical: (control, streams),
        }
    }

    /// Sends a request that stays open, and waits for the head of the response.
    #[expect(
        clippy::panic,
        clippy::unwrap_used,
        reason = "a failed step must fail the test"
    )]
    pub async fn send(&self, fields: &[(&str, &str)]) -> Result<Tunnel, u64> {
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
        let section = Encoder::new(0, false).encode_section(0, &fields);
        Frame::Headers(section.block).encode(&mut wire);
        let (mut stream, response) = self.connection.open_bi().await.unwrap();
        stream.write_all(&wire).await.unwrap();

        let mut from_edge = FromEdge::new(response);
        let head = from_edge.frame().await?;
        let Some(Frame::Headers(section)) = head else {
            panic!("not the head of a response: {head:?}");
        };
        let head = Decoder::new(0, 0).decode_block(&section, 0);
        let head = head.unwrap().unwrap();
        let head = head.iter().map(|field| {
            let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
            (text(field.name()), text(field.value()))
        });
        Ok(Tunnel {
            head: head.collect(),
            to_edge: ToEdge(stream),
            from_edge,
        })
    }

    /// Asks for an upgrade with an extended `CONNECT`.
    pub async fn upgrade(
        &self,
        protocol: &str,
        path: &str,
        more: &[(&str, &str)],
    ) -> Result<Tunnel, u64> {
        let mut fields = vec![
            (":method", "CONNECT"),
            (":protocol", protocol),
            (":scheme", "https"),
            (":authority", self.authority.as_str()),
            (":path", path),
            ("sec-websocket-version", "13"),
        ];
        fields.extend_from_slice(more);
        self.send(&fields).await
    }

    /// Opens a WebSocket.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub async fn websocket(&self, path: &str) -> Tunnel {
        let tunnel = self.upgrade("websocket", path, &[]).await.unwrap();
        assert_eq!(tunnel.status(), "200");
        tunnel
    }

    async fn connect(&self, target: &str, more: &[(&str, &str)]) -> Result<Tunnel, u64> {
        let mut fields = vec![(":method", "CONNECT"), (":authority", target)];
        fields.extend_from_slice(more);
        self.send(&fields).await
    }

    /// The status of an ordinary request.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    async fn get(&self) -> String {
        let fields = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", self.authority.as_str()),
            (":path", "/"),
        ];
        let mut answer = self.send(&fields).await.unwrap();
        answer.to_edge.finish();
        answer.status().to_owned()
    }
}

pub struct ToEdge(quinn::SendStream);

impl ToEdge {
    /// Sends `bytes` in one frame.
    pub async fn write(&mut self, bytes: Vec<u8>) -> Result<(), quinn::WriteError> {
        let mut wire = BytesMut::new();
        Frame::Data(bytes.into()).encode(&mut wire);
        self.0.write_all(&wire).await
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn finish(&mut self) {
        self.0.finish().unwrap();
    }

    /// The code with which the edge refuses what this side sends.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    async fn stopped(&self) -> Option<u64> {
        let code = self.0.stopped().await.unwrap();
        code.map(quinn::VarInt::into_inner)
    }
}

pub struct FromEdge {
    pub stream: quinn::RecvStream,
    decoder: FrameDecoder,
}

impl FromEdge {
    fn new(stream: quinn::RecvStream) -> Self {
        Self {
            stream,
            decoder: FrameDecoder::new(),
        }
    }

    /// The next frame, `None` at the end, or the code of a reset.
    #[expect(
        clippy::panic,
        clippy::unwrap_used,
        reason = "a failed step must fail the test"
    )]
    pub async fn frame(&mut self) -> Result<Option<Frame>, u64> {
        loop {
            if let Some(frame) = self.decoder.next_frame().unwrap() {
                return Ok(Some(frame));
            }
            match self.stream.read_chunk(usize::MAX, true).await {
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

    /// Everything up to the end, or the code of a reset.
    pub async fn read_to_end(&mut self) -> Result<Vec<u8>, u64> {
        let mut bytes = Vec::new();
        while let Some(frame) = self.frame().await? {
            bytes.extend_from_slice(&data(frame));
        }
        Ok(bytes)
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub async fn read_exact(&mut self, length: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        while bytes.len() < length {
            bytes.extend_from_slice(&data(self.frame().await.unwrap().unwrap()));
        }
        bytes
    }
}

/// The content of a frame in a tunnel, which carries nothing else.
#[expect(clippy::panic, reason = "a failed step must fail the test")]
fn data(frame: Frame) -> Bytes {
    let Frame::Data(data) = frame else {
        panic!("{frame:?} in a tunnel");
    };
    data
}

/// An open request stream after the head of its response.
pub struct Tunnel {
    head: Vec<(String, String)>,
    pub to_edge: ToEdge,
    pub from_edge: FromEdge,
}

impl Tunnel {
    pub fn field(&self, name: &str) -> Option<&str> {
        let field = self.head.iter().find(|field| field.0 == name);
        field.map(|field| field.1.as_str())
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn status(&self) -> &str {
        self.field(":status").unwrap()
    }

    /// Sends `message` and gets it back at the same time.
    async fn echo(&mut self, message: Vec<u8>) {
        let length = message.len();
        let (sent, echo) = tokio::join!(
            self.to_edge.write(message.clone()),
            self.from_edge.read_exact(length)
        );
        assert_eq!(sent, Ok(()));
        assert!(echo == message, "{length} bytes came back changed");
    }

    /// Echoes messages, and ends the tunnel from the client.
    async fn use_up(mut self, goodbye: &[u8]) {
        for length in [1, 125, 70_000, LARGE] {
            self.echo(pattern(length)).await;
        }
        self.to_edge.finish();
        assert_eq!(self.from_edge.read_to_end().await.as_deref(), Ok(goodbye));
    }
}

/// The configuration of a host with HTTP/3 on `port`.
pub fn host(lab: &Lab, port: u16, http: &str, directives: &str) -> String {
    format!(
        "*:{port} {{\ntls \"{}\" \"{}\"\nhttp {{\nprotocols h1 h3\n\
         h3_enable_connect_protocol\n{http}\n}}\n{directives}\n}}\n",
        lab.server.cert.display(),
        lab.server.key.display(),
    )
}

fn edge_with(lab: &Lab, directives: &str) -> (u16, Ferric) {
    let port = free_port();
    let config = format!("{GLOBAL}\n{}", host(lab, port, "", directives));
    (port, Ferric::start(lab.path(), "edge", port, &config))
}

fn edge(lab: &Lab, proxy: &str) -> (u16, Ferric) {
    edge_with(lab, &format!("console_log\nproxy {{\n{proxy}\n}}"))
}

/// A backend that does the handshake of a WebSocket over HTTP/1.1, and then gives
/// the connection to `serve`. It answers other requests with 200.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
pub fn http1_backend(serve: impl Fn(TcpStream) + Clone + Send + 'static) -> SocketAddr {
    target(move |mut stream| {
        let head = String::from_utf8(read_head(&mut stream).unwrap()).unwrap();
        if !head.to_lowercase().contains("upgrade: websocket") {
            let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(answer).unwrap();
            return;
        }
        let accept = websocket_accept(websocket_key(&head));
        write!(
            stream,
            "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n\
             Upgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        )
        .unwrap();
        serve(stream);
    })
}

/// A server that gives each connection to `serve` in a thread of its own.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
pub fn target(serve: impl Fn(TcpStream) + Clone + Send + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            let serve = serve.clone();
            std::thread::spawn(move || serve(stream));
        }
    });
    address
}

/// Sends everything back up to the end of the client, and then ends its side.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the drop closes the connection"
)]
fn echo(stream: TcpStream) {
    let _broken_off = std::io::copy(&mut &stream, &mut &stream);
}

/// Waits for a report of a backend, while the client goes on.
#[expect(
    clippy::future_not_send,
    reason = "`block_on` keeps the test on its thread"
)]
async fn receive<T>(reports: &std::sync::mpsc::Receiver<T>) -> T {
    loop {
        if let Ok(report) = reports.try_recv() {
            return report;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Allows a `CONNECT` to two addresses and `ports`, but denies the second one.
pub fn forward_proxy(ports: &str, more: &str) -> String {
    format!(
        "forward_proxy {{\nallow_domains \"127.0.0.1\" \"127.0.0.2\"\nallow_ports {ports}\n\
         deny_ips \"127.0.0.2/32\"\n{more}\n}}"
    )
}

// Requirement: an extended CONNECT over HTTP/3 opens a WebSocket to a backend of
// either version, the client gets a 200, and each side ends its own half (RFC 9220
// section 3). An HTTP/1.1 backend gets a key and a right answer to it is needed.
#[test]
fn a_websocket_over_http3_reaches_both_kinds_of_backends() {
    let lab = Lab::new();
    let http2 = TunnelBackend::start(None, true);
    let (http1_edge, _one) = edge(
        &lab,
        &format!("upstream \"http://{}\"", http1_backend(echo)),
    );
    let (http2_edge, _two) = edge(
        &lab,
        &format!("http2_only true\nupstream \"http://{}\"", http2.address),
    );
    for (port, goodbye) in [(http1_edge, &b""[..]), (http2_edge, b"goodbye")] {
        block_on(async {
            let client = Client::new(&lab, port).await;
            assert!(client.does_extended_connect);
            let tunnel = client.websocket("/chat").await;
            for name in [
                "upgrade",
                "connection",
                "sec-websocket-accept",
                "content-length",
            ] {
                assert_eq!(tunnel.field(name), None, "{:?}", tunnel.head);
            }
            tunnel.use_up(goodbye).await;
            assert_eq!(client.get().await, "200");
        });
    }
}

// Requirement: the data right before the end of a tunnel arrives, also when the
// client is slow to take it.
#[test]
fn a_large_message_right_before_the_end_arrives_over_http3() {
    let lab = Lab::new();
    let backend = TunnelBackend::start(None, true);
    let (port, _edge) = edge(
        &lab,
        &format!("http2_only true\nupstream \"http://{}\"", backend.address),
    );
    block_on(async {
        let client = Client::new(&lab, port).await;
        for _ in 0..5 {
            let mut tunnel = client.websocket("/push").await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            let message = tunnel.from_edge.read_to_end().await.unwrap();
            assert!(message == pattern(LARGE), "{} bytes", message.len());
        }
    });
}

// Requirement: what the client sends after the backend has ended its side still
// arrives (RFC 9114 section 4.4).
#[test]
fn a_backend_that_ends_first_gets_the_rest_over_http3() {
    let lab = Lab::new();
    let (seen, uploads) = std::sync::mpsc::channel();
    let end_first = move |mut stream: TcpStream| {
        stream.write_all(b"bye").unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).unwrap();
        seen.send(rest).unwrap();
    };
    let backend = http1_backend(end_first.clone());
    let target = target(end_first);
    let (port, _edge) = edge(&lab, &format!("upstream \"http://{backend}\""));
    let (proxy_port, _proxy) = edge_with(&lab, &forward_proxy(&target.port().to_string(), ""));
    block_on(async {
        let websocket = Client::new(&lab, port).await;
        let proxy = Client::new(&lab, proxy_port).await;
        for mut tunnel in [
            websocket.websocket("/").await,
            proxy.connect(&target.to_string(), &[]).await.unwrap(),
        ] {
            assert_eq!(tunnel.from_edge.read_to_end().await.unwrap(), b"bye");
            tokio::time::sleep(Duration::from_millis(200)).await;
            tunnel.to_edge.write(pattern(LARGE)).await.unwrap();
            tunnel.to_edge.finish();
            // Nothing of it was refused.
            assert_eq!(tunnel.to_edge.stopped().await, None);
            let rest = receive(&uploads).await;
            assert!(rest == pattern(LARGE), "{} bytes", rest.len());
        }
    });
}

// Requirement: a client that cancels either direction of a tunnel, or vanishes,
// ends the connection to the backend and gives its slot back, although the tunnel
// is silent (RFC 9114 section 4.4).
#[test]
fn a_client_that_leaves_over_http3_ends_the_backend_side() {
    let lab = Lab::new();
    let (seen, ends) = std::sync::mpsc::channel();
    let read = move |mut stream: TcpStream| {
        let end = stream.read_to_end(&mut Vec::new());
        seen.send(end.map_err(|error| error.kind())).unwrap();
    };
    let backend = http1_backend(read.clone());
    let target = target(read);
    let (port, _edge) = edge(
        &lab,
        &format!("upstream \"http://{backend}\" {{\nlimit 1\nconnection_timeout \"1s\"\n}}"),
    );
    let (proxy_port, _proxy) = edge_with(&lab, &forward_proxy(&target.port().to_string(), ""));
    block_on(async {
        for is_websocket in [true, false] {
            for end in ["reset", "stop", "close", "vanish"] {
                let port = if is_websocket { port } else { proxy_port };
                let mut transport = quinn::TransportConfig::default();
                if end == "vanish" {
                    // Without packets, the server gives up after this time.
                    let limit = Duration::from_secs(1).try_into().unwrap();
                    transport.max_idle_timeout(Some(limit));
                }
                let client = Client::with_transport(&lab, port, transport).await;
                let mut tunnel = if is_websocket {
                    client.websocket("/").await
                } else {
                    client.connect(&target.to_string(), &[]).await.unwrap()
                };
                tunnel.to_edge.write(pattern(10)).await.unwrap();
                match end {
                    "reset" => tunnel.to_edge.0.reset(0x010c_u32.into()).unwrap(),
                    "stop" => tunnel.from_edge.stream.stop(0x010c_u32.into()).unwrap(),
                    "close" => client.connection.close(0x0100_u32.into(), b""),
                    _ => {}
                }
                match end {
                    "reset" => {
                        assert_eq!(tunnel.from_edge.read_to_end().await, Err(REQUEST_CANCELLED));
                    }
                    "stop" => {
                        assert_eq!(tunnel.to_edge.stopped().await, Some(REQUEST_CANCELLED));
                    }
                    _ => {}
                }
                let seen = receive(&ends).await;
                if !is_websocket && cfg!(target_os = "linux") {
                    assert_eq!(seen, Err(std::io::ErrorKind::ConnectionReset), "{end}");
                }
                if is_websocket {
                    let next = Client::new(&lab, port).await;
                    while next.get().await != "200" {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    });
}

// Requirement: a client does not take a connection to the backend or the target
// that breaks off for the end of the data. The stream gets a reset with
// H3_REQUEST_CANCELLED for an extended CONNECT (RFC 9220 section 3), and with
// H3_CONNECT_ERROR for another (RFC 9114 section 4.4).
#[test]
fn an_http3_client_learns_that_the_backend_broke_off() {
    let lab = Lab::new();
    // A byte that is never read makes the close a reset.
    let reset = |stream: TcpStream| assert_eq!(stream.peek(&mut [0]).unwrap(), 1);
    let backend = http1_backend(reset);
    let target = target(reset);
    let (port, _edge) = edge(&lab, &format!("upstream \"http://{backend}\""));
    let (proxy_port, _proxy) = edge_with(&lab, &forward_proxy(&target.port().to_string(), ""));
    block_on(async {
        let websocket = Client::new(&lab, port).await;
        let proxy = Client::new(&lab, proxy_port).await;
        for (mut tunnel, code) in [
            (websocket.websocket("/").await, REQUEST_CANCELLED),
            (
                proxy.connect(&target.to_string(), &[]).await.unwrap(),
                CONNECT_ERROR,
            ),
        ] {
            tunnel.to_edge.write(pattern(1)).await.unwrap();
            assert_eq!(tunnel.from_edge.read_to_end().await, Err(code));
            assert_eq!(tunnel.to_edge.stopped().await, Some(code));
        }
    });
}

// Requirement: a receiver that takes nothing holds the sender back in both
// directions, and gets everything once it does.
#[test]
fn a_tunnel_over_http3_holds_the_sender_back() {
    const CHUNK: usize = 64 * 1024;
    const TOTAL: usize = 64 * 1024 * 1024;
    /// What the sockets and Ferric may hold.
    const HELD: usize = TOTAL / 2;

    let lab = Lab::new();
    let written = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&written);
    let (go, may_read) = std::sync::mpsc::channel();
    let may_read = Arc::new(parking_lot::Mutex::new(may_read));
    let backend = http1_backend(move |mut stream| {
        for _ in 0..TOTAL / CHUNK {
            stream.write_all(&vec![7; CHUNK]).unwrap();
            count.fetch_add(CHUNK, Ordering::Relaxed);
        }
        may_read.lock().recv().unwrap();
        let read = std::io::copy(&mut stream, &mut std::io::sink()).unwrap();
        stream.write_all(&read.to_be_bytes()).unwrap();
    });
    let (port, _edge) = edge(&lab, &format!("upstream \"http://{backend}\""));
    block_on(async {
        let client = Client::new(&lab, port).await;
        let mut tunnel = client.websocket("/").await;
        let mut before = 0;
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let now = written.load(Ordering::Relaxed);
            if now > 0 && now == before {
                break;
            }
            before = now;
        }
        assert!(before < HELD, "{before} bytes without a reader");
        let received = tunnel.from_edge.read_exact(TOTAL).await;
        assert_eq!(received.len(), TOTAL);
        drop(received);

        let mut frame = BytesMut::new();
        Frame::Data(vec![7; TOTAL].into()).encode(&mut frame);
        let mut rest = frame.freeze();
        while let Ok(sent) =
            tokio::time::timeout(Duration::from_millis(500), tunnel.to_edge.0.write(&rest)).await
        {
            drop(rest.split_to(sent.unwrap()));
        }
        assert!(
            rest.len() > TOTAL - HELD,
            "{} bytes are left without a reader",
            rest.len()
        );
        go.send(()).unwrap();
        tunnel.to_edge.0.write_all(&rest).await.unwrap();
        tunnel.to_edge.finish();
        let read = tunnel.from_edge.read_to_end().await.unwrap();
        assert_eq!(read, u64::try_from(TOTAL).unwrap().to_be_bytes());
    });
}

// Requirement: neither the `timeout` of requests nor a reload ends a tunnel, also
// one that turns HTTP/3 off. The connection ends with its last tunnel.
#[test]
fn a_tunnel_over_http3_outlives_timeouts_and_reloads() {
    let lab = Lab::new();
    let backend = http1_backend(echo);
    let port = free_port();
    let proxy = format!("proxy {{\nupstream \"http://{backend}\"\n}}");
    let config = |directives: &str| {
        let host = host(&lab, port, "timeout \"1s\"", directives);
        format!("{GLOBAL}\n{host}")
    };
    let edge = Ferric::start(lab.path(), "edge", port, &config(&proxy));
    block_on(async {
        let client = Client::new(&lab, port).await;
        let mut tunnel = client.websocket("/").await;
        tokio::time::sleep(Duration::from_millis(2500)).await;
        tunnel.echo(pattern(1000)).await;

        let changed = config("header X-New \"1\"\nstatus 204");
        for config in [changed.clone(), changed.replace("h1 h3", "h1")] {
            let has_http3 = config.contains("h1 h3");
            edge.reload_with(&config);
            wait_until("the new configuration is in use", || {
                get_tls(port, &lab.ca.roots(), None, "localhost", &[]).is_ok_and(|response| {
                    let head = response.text.to_lowercase();
                    response.status == 204 && head.contains("alt-svc") == has_http3
                })
            });
            tunnel.echo(pattern(100_000)).await;
        }
        tunnel.use_up(b"").await;
        let end = client.connection.closed().await;
        assert!(
            matches!(&end, quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code.into_inner() == 0x0100),
            "{end}"
        );
    });
}

// Requirement: a stream without a tunnel is no success for the client, a request
// for another protocol or resource gets a 501, and a backend can refuse.
#[test]
fn only_an_open_tunnel_is_a_success_over_http3() {
    let lab = Lab::new();
    std::fs::write(lab.path().join("page.txt"), "a page").unwrap();
    let (port, page_edge) = edge_with(
        &lab,
        &format!(
            "console_log\nroot \"{}\"\nstatus 200 {{\nurl /\n}}\nlocation /status {{\nstatus 204\n}}",
            lab.path().display()
        ),
    );
    block_on(async {
        let client = Client::new(&lab, port).await;
        for (protocol, path, status) in [
            ("websocket", "/page.txt", "501"),
            ("no-such-protocol", "/page.txt", "501"),
            ("websocket", "/status", "501"),
            ("websocket", "/missing", "404"),
        ] {
            let answer = client.upgrade(protocol, path, &[]).await.unwrap();
            assert_eq!(answer.status(), status, "{protocol} {path}");
        }
        let answer = client.connect("example.com:443", &[]).await.unwrap();
        assert_eq!(answer.status(), "501");
    });
    assert!(page_edge.log().contains("opens no tunnel"));

    let backend = TunnelBackend::start(None, true);
    let (port, _edge) = edge(
        &lab,
        &format!("http2_only true\nupstream \"http://{}\"", backend.address),
    );
    block_on(async {
        let client = Client::new(&lab, port).await;
        let mut refusal = client.upgrade("websocket", "/refuse", &[]).await.unwrap();
        assert_eq!(refusal.status(), "403");
        let page = refusal.from_edge.read_to_end().await;
        assert_eq!(page.as_deref(), Ok(&b"no tunnel"[..]));
        let answer = client.upgrade("websocket", "/no-content", &[]).await;
        assert_eq!(answer.unwrap().status(), "502");
    });
}

// Requirement: without `h3_enable_connect_protocol`, Ferric does not announce
// extended CONNECT, and a request that uses it is malformed (RFC 9220 section 3).
#[test]
fn extended_connect_over_http3_is_off_by_default() {
    let lab = Lab::new();
    let port = free_port();
    let config = host(&lab, port, "", "status 200").replace("h3_enable_connect_protocol\n", "");
    let _edge = Ferric::start(lab.path(), "edge", port, &format!("{GLOBAL}\n{config}"));
    block_on(async {
        let client = Client::new(&lab, port).await;
        assert!(!client.does_extended_connect);
        let answer = client.upgrade("websocket", "/", &[]).await;
        assert_eq!(answer.err(), Some(MESSAGE_ERROR));
        assert_eq!(client.get().await, "200");
    });
}

// Requirement: a tunnel counts toward the `limit` until it ends. A silent one ends
// after `tunnel_timeout`, with a reset, and bytes keep it open.
#[test]
fn a_silent_tunnel_over_http3_is_reset() {
    let lab = Lab::new();
    let backend = http1_backend(echo);
    let target = target(echo);
    let (port, _edge) = edge(
        &lab,
        &format!(
            "tunnel_timeout \"2s\"\nupstream \"http://{backend}\" {{\nlimit 1\n\
             connection_timeout \"1s\"\n}}"
        ),
    );
    let (proxy_port, _proxy) = edge_with(
        &lab,
        &forward_proxy(&target.port().to_string(), "tunnel_timeout \"2s\""),
    );
    block_on(async {
        let websocket = Client::new(&lab, port).await;
        let proxy = Client::new(&lab, proxy_port).await;
        for (client, code) in [(&websocket, REQUEST_CANCELLED), (&proxy, CONNECT_ERROR)] {
            let is_websocket = code == REQUEST_CANCELLED;
            let mut tunnel = if is_websocket {
                client.websocket("/").await
            } else {
                client.connect(&target.to_string(), &[]).await.unwrap()
            };
            for _ in 0..6 {
                tokio::time::sleep(Duration::from_millis(500)).await;
                tunnel.echo(pattern(10)).await;
            }
            if is_websocket {
                assert_eq!(client.get().await, "503");
            }
            assert_eq!(tunnel.from_edge.read_to_end().await, Err(code));
        }
        assert_eq!(websocket.get().await, "200");
    });
}

// Requirement: a CONNECT over HTTP/3 opens a tunnel only to a target that the
// forward proxy allows and reaches, and only after the login (RFC 9110 section
// 9.3.6).
#[test]
fn a_connect_over_http3_obeys_the_forward_proxy() {
    let lab = Lab::new();
    let target = target(echo);
    let port = target.port();
    let closed = free_port();
    let forward_proxy = forward_proxy(&format!("{port} {closed}"), "");
    let (edge_port, _edge) = edge_with(&lab, &format!("{LOGIN}\n{forward_proxy}"));
    block_on(async {
        let client = Client::new(&lab, edge_port).await;
        let login = ("proxy-authorization", CREDENTIALS);
        for (address, fields, status) in [
            (format!("127.0.0.1:{port}"), &[login][..], "200"),
            (format!("127.0.0.1:{port}"), &[], "407"),
            (format!("127.0.0.1:{closed}"), &[login], "502"),
            ("127.0.0.1:1".to_owned(), &[login], "403"),
            (format!("127.0.0.2:{port}"), &[login], "403"),
            (format!("other.example:{port}"), &[login], "403"),
        ] {
            let tunnel = client.connect(&address, fields).await.unwrap();
            assert_eq!(tunnel.status(), status, "{address} {fields:?}");
            if status == "200" {
                tunnel.use_up(b"").await;
            }
        }
    });
}

// Requirement: every check of a request applies to a tunnel over HTTP/3 as it does
// over HTTP/2.
#[test]
fn the_checks_of_http2_tunnels_apply_over_http3() {
    let lab = Lab::new();
    let upstream = format!("upstream \"http://{}\"", http1_backend(echo));
    let proxy = format!("proxy {{\n{upstream}\n}}");
    for (directives, statuses) in [
        (proxy.clone(), [200, 200]),
        (format!("{LOGIN}\n{proxy}"), [401, 401]),
        (format!("block \"127.0.0.1\"\n{proxy}"), [403, 403]),
        (
            format!("rate_limit {{\nrate 1\nkey uri\n}}\n{proxy}"),
            [200, 429],
        ),
        (
            format!("proxy {{\n{upstream} {{\nlimit 1\nconnection_timeout \"1s\"\n}}\n}}"),
            [200, 503],
        ),
    ] {
        let (http2, http3) = (free_port(), free_port());
        let config = format!(
            "{GLOBAL}\n*:{http2} {{\nhttp {{\nprotocols h2c\nh2_enable_connect_protocol\n}}\n\
             {directives}\n}}\n{}",
            host(&lab, http3, "", &directives)
        );
        let _edge = Ferric::start(lab.path(), "edge", http3, &config);
        block_on(async {
            wait_until("the port of HTTP/2 is open", || connect(http2).is_ok());
            let first = open_http2(http2, "websocket", "/").await;
            let second = open_http2(http2, "websocket", "/").await;
            let over_http2 = [&first, &second].map(|tunnel| tunnel.0.status().as_u16());
            assert_eq!(over_http2, statuses, "{directives}");
            drop((first, second));
            // Gives back the only connection of the `limit`.
            tokio::time::sleep(Duration::from_millis(1500)).await;

            let client = Client::new(&lab, http3).await;
            let first = client.upgrade("websocket", "/", &[]).await.unwrap();
            let second = client.upgrade("websocket", "/", &[]).await.unwrap();
            let over_http3 =
                [&first, &second].map(|tunnel| tunnel.status().parse::<u16>().unwrap());
            assert_eq!(over_http3, statuses, "{directives}");
        });
    }
}

// Requirement: a host with `client_auth` opens no tunnel over an HTTP/3 connection
// whose handshake was for a host without it, whatever name the tunnel is for.
#[test]
fn a_host_with_client_auth_opens_no_tunnel_for_an_unknown_client() {
    let lab = Lab::new();
    let target = target(echo);
    let port = free_port();
    let proxy = format!("proxy {{\nupstream \"http://{}\"\n}}", http1_backend(echo));
    let public = host(&lab, port, "", &proxy).replacen('*', "localhost", 1);
    let forward_proxy = forward_proxy(&target.port().to_string(), "");
    let with_client_auth = format!(
        "*:{port} {{\ntls {{\nprovider manual\ncert \"{}\"\nkey \"{}\"\n\
         client_auth\nclient_auth_ca \"{}\"\n}}\nhttp {{\nprotocols h1 h3\n\
         h3_enable_connect_protocol\n}}\n{forward_proxy}\n{proxy}\n}}\n",
        lab.server.cert.display(),
        lab.server.key.display(),
        lab.ca.cert.display(),
    );
    let config = format!("{GLOBAL}\n{public}{with_client_auth}");
    let _edge = Ferric::start(lab.path(), "edge", port, &config);
    block_on(async {
        let client = Client::new(&lab, port).await;
        client.websocket("/chat").await.use_up(b"").await;
        let connect = client.connect(&target.to_string(), &[]).await.unwrap();
        assert_eq!(connect.status(), "421");
        let websocket = client
            .send(&[
                (":method", "CONNECT"),
                (":protocol", "websocket"),
                (":scheme", "https"),
                (":authority", "private.example"),
                (":path", "/chat"),
                ("sec-websocket-version", "13"),
            ])
            .await
            .unwrap();
        assert_eq!(websocket.status(), "421");
    });
}

// Requirement: the access log has one line for each tunnel, with the same fields
// as over HTTP/2.
#[test]
fn a_tunnel_over_http3_is_in_the_access_log() {
    let lab = Lab::new();
    let (http2, http3) = (free_port(), free_port());
    let proxy = format!("proxy {{\nupstream \"http://{}\"\n}}", http1_backend(echo));
    let log = |name: &str| {
        let path = lab.path().join(name);
        let directive = format!(
            "log \"{}\" {{\nformat json\nfields method path status version\n}}",
            path.display()
        );
        (path, directive)
    };
    let (path2, log2) = log("http2.log");
    let (path3, log3) = log("http3.log");
    let config = format!(
        "{GLOBAL}\n*:{http2} {{\nhttp {{\nprotocols h2c\nh2_enable_connect_protocol\n}}\n\
         {log2}\n{proxy}\n}}\n{}",
        host(&lab, http3, "", &format!("{log3}\n{proxy}"))
    );
    let _edge = Ferric::start(lab.path(), "edge", http3, &config);
    block_on(async {
        wait_until("the port of HTTP/2 is open", || connect(http2).is_ok());
        assert_eq!(
            open_http2(http2, "websocket", "/chat").await.0.status(),
            200
        );
        let client = Client::new(&lab, http3).await;
        client.websocket("/chat").await.use_up(b"").await;
    });
    let read = |path| std::fs::read_to_string(path).unwrap_or_default();
    wait_until("both logs have a line", || {
        !read(&path2).is_empty() && !read(&path3).is_empty()
    });
    let (over_http2, over_http3) = (read(&path2), read(&path3));
    assert_eq!(over_http3.lines().count(), 1, "{over_http3}");
    assert!(over_http3.contains("HTTP/3"), "{over_http3}");
    assert!(over_http3.contains("/chat"), "{over_http3}");
    assert_eq!(
        over_http3.replace("HTTP/3.0", "HTTP/2.0"),
        over_http2,
        "{over_http3}"
    );
}

// Requirement: clients can send larger packets than those of Ethernet where the network
// lets them through (RFC 9000 sections 14.3 and 18.2).
#[test]
fn clients_can_send_large_packets() {
    let lab = Lab::new();
    let port = free_port();
    let config = host(&lab, port, "", "status 200");
    let _edge = Ferric::start(lab.path(), "edge", port, &format!("{GLOBAL}\n{config}"));
    let mut tls = ferric_tls::builder::client_config_builder()
        .unwrap()
        .with_root_certificates(lab.ca.roots())
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut discovery = quinn::MtuDiscoveryConfig::default();
    discovery.upper_bound(4096);
    let mut transport = quinn::TransportConfig::default();
    transport.mtu_discovery_config(Some(discovery));
    let mut client = quinn::ClientConfig::new(Arc::new(tls));
    client.transport_config(Arc::new(transport));
    block_on(async {
        let endpoint = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
        let address = ([127, 0, 0, 1], port).into();
        let connecting = endpoint.connect_with(client, address, "localhost").unwrap();
        let connection = connecting.await.unwrap();
        let grown = async {
            while connection.stats().path.current_mtu < 4096 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let grown = tokio::time::timeout(Duration::from_secs(10), grown).await;
        assert!(grown.is_ok(), "{:?}", connection.stats().path);
    });
}
