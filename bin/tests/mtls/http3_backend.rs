//! An HTTP/3 backend that writes and reads the frames itself, and can break every rule.

#![expect(
    unreachable_pub,
    reason = "`pub(crate)` in this private module trips `redundant_pub_crate`"
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use bytes::{Bytes, BytesMut};
use h3_quinn::quinn;
use parking_lot::Mutex;
use quinn::{RecvStream, SendStream, VarInt};
use rustls::pki_types::CertificateDer;
use rustls::server::{ServerSessionMemoryCache, StoresServerSessions};
use tokio::sync::Semaphore;
use zincio_http::hpack::Header;
use zincio_http::qpack::{Decoder, Encoder};
use zincio_http::{Frame, FrameDecoder, Settings};

use super::Lab;
use super::support::free_port;

pub const NO_ERROR: u32 = 0x100;
pub const REQUEST_REJECTED: u32 = 0x10b;
pub const REQUEST_CANCELLED: u64 = 0x10c;

/// A repeating pattern whose content shows where a part is missing.
pub fn pattern(length: usize) -> Vec<u8> {
    (0u8..=250).cycle().take(length).collect()
}

/// How the body of a request ended, with what came before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Upload {
    Complete(Bytes),
    Reset(u64),
    ConnectionLost,
}

/// One request, as it came.
#[derive(Clone, Debug)]
pub struct Seen {
    /// The index of the connection, from 0.
    pub connection: usize,
    pub fields: Vec<(String, String)>,
    pub client_cert: Option<CertificateDer<'static>>,
}

impl Seen {
    pub fn field(&self, name: &str) -> Option<&str> {
        let field = self.fields.iter().find(|field| field.0 == name);
        field.map(|field| field.1.as_str())
    }
}

#[derive(Debug, Default)]
struct State {
    seen: Mutex<Vec<Seen>>,
    uploads: Mutex<Vec<Upload>>,
    connections: Mutex<Vec<quinn::Connection>>,
    /// The control streams, which have to stay open.
    controls: Mutex<Vec<SendStream>>,
    /// How many bytes the client has let through of `/endless`.
    sent: AtomicU64,
    accepted: AtomicUsize,
    resumed: AtomicUsize,
}

/// Counts the TLS sessions that connections resume.
#[derive(Debug)]
struct CountedSessions {
    sessions: Arc<ServerSessionMemoryCache>,
    state: Arc<State>,
}

impl StoresServerSessions for CountedSessions {
    fn put(&self, key: Vec<u8>, session: Vec<u8>) -> bool {
        self.sessions.put(key, session)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.sessions.get(key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        let session = self.sessions.take(key)?;
        self.state.resumed.fetch_add(1, Ordering::Relaxed);
        Some(session)
    }

    fn can_cache(&self) -> bool {
        self.sessions.can_cache()
    }
}

#[derive(Clone, Copy)]
pub struct Options {
    pub max_requests: u32,
    pub extended_connect: bool,
    /// The most bytes of header fields that it accepts, if it says so.
    pub max_fields: Option<u64>,
    pub port: u16,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_requests: 100,
            extended_connect: true,
            max_fields: None,
            // A port from the system could belong to the client of another test after a restart.
            port: free_port(),
        }
    }
}

/// The backend. Its drop loses all connections without a word to the clients.
pub struct Backend {
    pub address: SocketAddr,
    state: Arc<State>,
    /// Lets one request to `/hold` go on for each permit.
    held: Arc<Semaphore>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl Drop for Backend {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(std::time::Duration::from_secs(5));
        }
        // They keep the socket open.
        self.state.connections.lock().clear();
        self.state.controls.lock().clear();
    }
}

impl Backend {
    /// Starts it with the certificate of `lab`. It asks for a client certificate of the
    /// same authority.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn start(lab: &Lab, options: Options) -> Self {
        let provider = Arc::new(ferric_tls::builder::post_quantum_provider());
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(lab.ca.roots(), provider)
                .build()
                .unwrap();
        let mut tls = ferric_tls::builder::server_config_builder()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(lab.server.chain(), lab.server.private_key())
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let state = Arc::new(State::default());
        tls.session_storage = Arc::new(CountedSessions {
            sessions: ServerSessionMemoryCache::new(32),
            state: Arc::clone(&state),
        });
        let tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let mut transport = quinn::TransportConfig::default();
        // As large as Ferric makes them. The loopback interface lets more through.
        let mut discovery = quinn::MtuDiscoveryConfig::default();
        discovery.upper_bound(4096);
        transport
            .mtu_discovery_config(Some(discovery))
            .max_concurrent_bidi_streams(options.max_requests.into())
            .stream_receive_window(1_000_000_u32.into());
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(tls));
        config.transport_config(Arc::new(transport));

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let held = Arc::new(Semaphore::new(0));
        let _context = runtime.enter();
        let mut endpoint = quinn::EndpointConfig::default();
        endpoint.max_udp_payload_size(4096).unwrap();
        let address = std::net::SocketAddr::from(([0, 0, 0, 0], options.port));
        let socket = std::net::UdpSocket::bind(address).unwrap();
        let runtime_of_quinn = Arc::new(quinn::TokioRuntime);
        let endpoint =
            quinn::Endpoint::new(endpoint, Some(config), socket, runtime_of_quinn).unwrap();
        let address = endpoint.local_addr().unwrap();
        runtime.spawn(serve(
            endpoint,
            options,
            Arc::clone(&state),
            Arc::clone(&held),
        ));
        Self {
            address,
            state,
            held,
            runtime: Some(runtime),
        }
    }

    pub fn url(&self) -> String {
        format!("https://localhost:{}", self.address.port())
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.state.seen.lock().clone()
    }

    pub fn uploads(&self) -> Vec<Upload> {
        self.state.uploads.lock().clone()
    }

    pub fn sent(&self) -> u64 {
        self.state.sent.load(Ordering::Relaxed)
    }

    /// How many connections resumed a TLS session.
    pub fn resumed(&self) -> usize {
        self.state.resumed.load(Ordering::Relaxed)
    }

    /// Answers `count` requests to `/hold`.
    pub fn release(&self, count: usize) {
        self.held.add_permits(count);
    }

    /// What each connection has sent and received.
    pub fn stats(&self) -> Vec<quinn::ConnectionStats> {
        let connections = self.state.connections.lock();
        connections.iter().map(quinn::Connection::stats).collect()
    }

    /// Why each connection ended, or `None` while it is open.
    pub fn ends(&self) -> Vec<Option<quinn::ConnectionError>> {
        let connections = self.state.connections.lock();
        connections
            .iter()
            .map(quinn::Connection::close_reason)
            .collect()
    }

    /// Writes `frame` on the control stream of the first connection.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn send_control(&self, frame: &Frame) {
        let mut control = self.state.controls.lock().remove(0);
        let runtime = self.runtime.as_ref().unwrap();
        runtime
            .block_on(control.write_all(&encoded(frame)))
            .unwrap();
        self.state.controls.lock().insert(0, control);
    }
}

fn encoded(frame: &Frame) -> Vec<u8> {
    let mut wire = BytesMut::new();
    frame.encode(&mut wire);
    wire.to_vec()
}

fn head(fields: &[(&str, &str)]) -> Vec<u8> {
    let fields: Vec<_> = fields
        .iter()
        .map(|(name, value)| Header::new(name.as_bytes().to_vec(), value.as_bytes().to_vec()))
        .collect();
    encoded(&Frame::Headers(
        Encoder::new(0, true).encode_section(0, &fields).block,
    ))
}

fn data(content: impl Into<Bytes>) -> Vec<u8> {
    encoded(&Frame::Data(content.into()))
}

async fn serve(
    endpoint: quinn::Endpoint,
    options: Options,
    state: Arc<State>,
    held: Arc<Semaphore>,
) {
    while let Some(incoming) = endpoint.accept().await {
        let state = Arc::clone(&state);
        let held = Arc::clone(&held);
        tokio::spawn(async move {
            let conn = incoming.await?;
            let connection = state.accepted.fetch_add(1, Ordering::SeqCst);
            state.connections.lock().push(conn.clone());
            let mut settings = Settings::new();
            if options.extended_connect {
                settings.insert(0x8, 1);
            }
            if let Some(max) = options.max_fields {
                settings.insert(0x6, max);
            }
            let mut control = conn.open_uni().await?;
            let start = [vec![0], encoded(&Frame::Settings(settings))].concat();
            // The connection can be gone by now.
            let _lost = control.write_all(&start).await;
            state.controls.lock().push(control);
            let uni = conn.clone();
            tokio::spawn(async move {
                let mut streams = Vec::new();
                while let Ok(stream) = uni.accept_uni().await {
                    streams.push(stream);
                }
                // Before the end, this would refuse them.
                drop(streams);
            });
            let client_cert = conn
                .peer_identity()
                .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
                .and_then(|chain| chain.first().cloned());
            loop {
                let (to_edge, from_edge) = conn.accept_bi().await?;
                let request = Request {
                    connection,
                    client_cert: client_cert.clone(),
                    conn: conn.clone(),
                    to_edge,
                    from_edge,
                    decoder: FrameDecoder::new(),
                    state: Arc::clone(&state),
                    held: Arc::clone(&held),
                };
                tokio::spawn(request.answer());
            }
            #[expect(unreachable_code, reason = "it names the type of the errors above")]
            Ok::<(), quinn::ConnectionError>(())
        });
    }
}

struct Request {
    connection: usize,
    client_cert: Option<CertificateDer<'static>>,
    conn: quinn::Connection,
    to_edge: SendStream,
    from_edge: RecvStream,
    decoder: FrameDecoder,
    state: Arc<State>,
    held: Arc<Semaphore>,
}

impl Request {
    /// The next frame, or how the stream ended.
    #[expect(clippy::unwrap_used, reason = "Ferric sends no malformed frame")]
    async fn frame(&mut self) -> Result<Option<Frame>, Upload> {
        loop {
            if let Some(frame) = self.decoder.next_frame().unwrap() {
                return Ok(Some(frame));
            }
            match self.from_edge.read_chunk(usize::MAX, true).await {
                Ok(Some(chunk)) => self.decoder.extend(chunk.bytes),
                Ok(None) => return Ok(None),
                Err(quinn::ReadError::Reset(code)) => return Err(Upload::Reset(code.into_inner())),
                Err(_) => return Err(Upload::ConnectionLost),
            }
        }
    }

    /// Reads the body, and records how it ended.
    async fn upload(&mut self) -> Bytes {
        let mut content = BytesMut::new();
        let upload = loop {
            match self.frame().await {
                Ok(Some(Frame::Data(part))) => content.extend_from_slice(&part),
                Ok(Some(_)) => {}
                Ok(None) => break Upload::Complete(content.clone().freeze()),
                Err(end) => break end,
            }
        };
        self.state.uploads.lock().push(upload);
        content.freeze()
    }

    /// Answers at once, and records how the edge ends the body that nobody reads.
    async fn leave_upload_unread(&mut self) {
        self.send(&[head(&[(":status", "413")]), data("too long")])
            .await;
        let _finished = self.to_edge.finish();
        let end = match self.from_edge.received_reset().await {
            Ok(Some(code)) => Upload::Reset(code.into_inner()),
            Ok(None) => Upload::Complete(Bytes::new()),
            Err(_) => Upload::ConnectionLost,
        };
        self.state.uploads.lock().push(end);
    }

    async fn send(&mut self, parts: &[Vec<u8>]) {
        // The edge can have cancelled the request.
        let _cancelled = self.to_edge.write_all(&parts.concat()).await;
    }

    #[expect(clippy::unwrap_used, reason = "Ferric sends no malformed request")]
    async fn answer(mut self) {
        const OK: (&str, &str) = (":status", "200");
        let Ok(Some(Frame::Headers(block))) = self.frame().await else {
            return;
        };
        let fields = Decoder::new(0, 0).decode_block(&block, 0).unwrap().unwrap();
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
        let seen = Seen {
            connection: self.connection,
            fields: fields
                .iter()
                .map(|field| (text(field.name()), text(field.value())))
                .collect(),
            client_cert: self.client_cert.clone(),
        };
        let count = {
            let mut all = self.state.seen.lock();
            all.push(seen.clone());
            all.len()
        };
        if seen.field(":method") == Some("CONNECT") {
            return self.tunnel(seen.field(":path")).await;
        }
        let path = seen.field(":path").unwrap_or_default();
        match path {
            "/hold" => {
                if let Ok(permit) = self.held.clone().acquire_owned().await {
                    permit.forget();
                }
                self.send(&[head(&[OK, ("content-length", "4")]), data("held")])
                    .await;
            }
            "/upload" => {
                let content = self.upload().await;
                self.send(&[head(&[OK]), data(content)]).await;
            }
            "/ignored-upload" => {
                self.send(&[head(&[(":status", "413")]), data("too long")])
                    .await;
                let _finished = self.to_edge.finish();
                self.upload().await;
                return;
            }
            "/unread-upload" => return self.leave_upload_unread().await,
            "/endless" => {
                self.send(&[head(&[OK])]).await;
                let part = data(pattern(65_536));
                while self.to_edge.write_all(&part).await.is_ok() {
                    self.state.sent.fetch_add(65_536, Ordering::Relaxed);
                }
                self.state.uploads.lock().push(Upload::ConnectionLost);
                return;
            }
            "/cut" => {
                self.send(&[head(&[OK]), data("the first part")]).await;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                let _ended = self.to_edge.reset(VarInt::from_u32(0x102));
                return;
            }
            "/hints" => {
                let hints = head(&[(":status", "103"), ("link", "</a.css>; rel=preload")]);
                self.send(&[hints, head(&[OK]), data("page")]).await;
            }
            "/trailers" => {
                let trailers = head(&[("grpc-status", "0")]);
                self.send(&[head(&[OK]), data("message"), trailers]).await;
            }
            "/reject-first" if count == 1 => {
                let code = VarInt::from_u32(REQUEST_REJECTED);
                let _ended = self.to_edge.reset(code);
                let _ended = self.from_edge.stop(code);
                return;
            }
            "/close-first" if count == 1 => {
                self.conn.close(VarInt::from_u32(NO_ERROR), b"");
                return;
            }
            "/huge" => {
                let huge = "x".repeat(1_000_000);
                self.send(&[head(&[OK, ("x-huge", &huge)])]).await;
            }
            "/endless-interim" => {
                let interim = head(&[(":status", "102")]);
                while self.to_edge.write_all(&interim).await.is_ok() {}
                return;
            }
            "/push" => {
                let promise = Frame::PushPromise {
                    push_id: 0,
                    field_section: Bytes::from_static(b"\0\0"),
                };
                self.send(&[encoded(&promise)]).await;
            }
            "/garbage" => self.send(&[vec![0x04, 0xff, 0xff]]).await,
            _ => self.send(&[head(&[OK]), data("page")]).await,
        }
        // The edge can have cancelled the request.
        let _finished = self.to_edge.finish();
        let _delivered = self.to_edge.stopped().await;
    }

    /// Echoes the frames of a tunnel until the edge ends it.
    async fn tunnel(mut self, path: Option<&str>) {
        if path == Some("/refuse") {
            self.send(&[head(&[(":status", "403")]), data("no")]).await;
            let _finished = self.to_edge.finish();
            return;
        }
        self.send(&[head(&[(":status", "200")])]).await;
        let upload = loop {
            match self.frame().await {
                Ok(Some(Frame::Data(part))) => self.send(&[data(part)]).await,
                Ok(Some(_)) => {}
                Ok(None) => break Upload::Complete(Bytes::new()),
                Err(end) => break end,
            }
        };
        self.send(&[data("bye")]).await;
        let _finished = self.to_edge.finish();
        self.state.uploads.lock().push(upload);
        let _delivered = self.to_edge.stopped().await;
    }
}
