//! WebTransport sessions (draft-ietf-webtrans-http3-17) through the edge. The client and
//! the backend are plain QUIC connections, which write the bytes themselves.

use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use quinn::{ConnectionError, ReadError, ReadToEndError, RecvStream, SendStream, VarInt};
use zincio_http::hpack::Header;
use zincio_http::qpack::{Decoder, Encoder};
use zincio_http::{Frame, FrameDecoder, Settings};

use super::http3_backend::{Backend, Options};
use super::http3_tunnel::{Client, Tunnel, host};
use super::support::{Ferric, block_on, free_port, wait_until};
use super::{GLOBAL, Lab, upstream};

const ENABLE_CONNECT_PROTOCOL: u64 = 0x8;
const H3_DATAGRAM: u64 = 0x33;
const WT_ENABLED: u64 = 0x20b8_933b;
/// `SETTINGS_ENABLE_WEBTRANSPORT` of draft-ietf-webtrans-http3-02.
const DRAFT02_ENABLED: u64 = 0x2b60_3742;

/// The settings of a backend with the current version.
const CURRENT: &[u64] = &[ENABLE_CONNECT_PROTOCOL, H3_DATAGRAM, WT_ENABLED];
/// The settings of a client or backend with the version of Chrome 158.
const DRAFT02: &[u64] = &[H3_DATAGRAM, DRAFT02_ENABLED];

/// What comes before the content of a bidirectional stream of the session on stream 0.
const BIDI: &[u8] = &[0x40, 0x41, 0];
const UNI: &[u8] = &[0x40, 0x54, 0];

/// `WT_DRAIN_SESSION`.
const DRAIN: &[u8] = b"\x80\0\x78\xae\0";
/// `WT_MAX_DATA` with the value 9.
const MAX_DATA: &[u8] = b"\x99\x0b\x4d\x3d\x01\x09";
/// `WT_CLOSE_SESSION` with code 7 and the message `bye`.
const CLOSE: &[u8] = b"\x68\x43\x07\0\0\0\x07bye";

const SESSION_GONE: u32 = 0x170d_7b68;
/// Codes 3 and 4 of the application (section 4.4).
const CODE_3: u32 = 0xe4a4_0fab;
const CODE_4: u32 = 0xe4a4_0fac;

fn settings(ids: &[u64]) -> Settings {
    let mut settings = Settings::new();
    for &id in ids {
        settings.insert(id, 1);
    }
    settings
}

fn encoded(frame: &Frame) -> BytesMut {
    let mut wire = BytesMut::new();
    frame.encode(&mut wire);
    wire
}

/// A backend for one connection at a time.
struct RawBackend {
    endpoint: quinn::Endpoint,
    settings: &'static [u64],
}

/// A session at the backend, before its answer.
struct Offered {
    connection: quinn::Connection,
    fields: Vec<(String, String)>,
    send: SendStream,
    recv: RecvStream,
    decoder: FrameDecoder,
    /// Streams that have to stay open.
    _critical: (SendStream, Vec<RecvStream>),
}

impl RawBackend {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn start(lab: &Lab, settings: &'static [u64]) -> Self {
        let mut tls = ferric_tls::builder::server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(lab.server.chain(), lab.server.private_key())
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let config = quinn::ServerConfig::with_crypto(Arc::new(tls));
        let endpoint = quinn::Endpoint::server(config, ([127, 0, 0, 1], 0).into()).unwrap();
        Self { endpoint, settings }
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn url(&self) -> String {
        format!(
            "https://localhost:{}",
            self.endpoint.local_addr().unwrap().port()
        )
    }

    #[expect(
        clippy::panic,
        clippy::unwrap_used,
        reason = "a failed step must fail the test"
    )]
    async fn accept(&self) -> Offered {
        let connection = self.endpoint.accept().await.unwrap().await.unwrap();
        let mut control = connection.open_uni().await.unwrap();
        let settings = settings(self.settings);
        let start = [&[0], &encoded(&Frame::Settings(settings))[..]].concat();
        control.write_all(&start).await.unwrap();
        let (send, mut recv) = connection.accept_bi().await.unwrap();
        let mut critical = Vec::new();
        while critical.len() < 3 {
            critical.push(connection.accept_uni().await.unwrap());
        }
        let mut decoder = FrameDecoder::new();
        let head = loop {
            if let Some(frame) = decoder.next_frame().unwrap() {
                break frame;
            }
            let chunk = recv.read_chunk(4096, true).await.unwrap().unwrap();
            decoder.extend(chunk.bytes);
        };
        let Frame::Headers(section) = head else {
            panic!("not the head of a request: {head:?}");
        };
        let head = Decoder::new(0, 0).decode_block(&section, 0);
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
        let fields = head.unwrap().unwrap();
        let fields = fields.iter();
        let fields = fields.map(|field| (text(field.name()), text(field.value())));
        Offered {
            connection,
            fields: fields.collect(),
            send,
            recv,
            decoder,
            _critical: (control, critical),
        }
    }
}

impl Offered {
    fn field(&self, name: &str) -> Option<&str> {
        let field = self.fields.iter().find(|field| field.0 == name);
        field.map(|field| field.1.as_str())
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    async fn answer(&mut self, status: &'static str) {
        let fields = [Header::new(
            Bytes::from_static(b":status"),
            Bytes::from_static(status.as_bytes()),
        )];
        let section = Encoder::new(0, false).encode_section(0, &fields);
        let head = encoded(&Frame::Headers(section.block));
        self.send.write_all(&head).await.unwrap();
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    async fn write(&mut self, capsules: &[u8]) {
        let frame = Frame::Data(Bytes::copy_from_slice(capsules));
        self.send.write_all(&encoded(&frame)).await.unwrap();
    }

    /// The capsules up to the end of the session.
    #[expect(
        clippy::panic,
        clippy::unwrap_used,
        reason = "a failed step must fail the test"
    )]
    async fn read_to_end(&mut self) -> Result<Vec<u8>, ReadError> {
        let mut capsules = Vec::new();
        while let Some(chunk) = self.recv.read_chunk(4096, true).await? {
            self.decoder.extend(chunk.bytes);
            while let Some(frame) = self.decoder.next_frame().unwrap() {
                let Frame::Data(data) = frame else {
                    panic!("{frame:?} in a session");
                };
                capsules.extend_from_slice(&data);
            }
        }
        Ok(capsules)
    }
}

fn edge(lab: &Lab, http: &str, proxy: &str) -> (u16, Ferric) {
    let port = free_port();
    let site = host(lab, port, http, &format!("proxy {{\n{proxy}\n}}"));
    let config = format!("{GLOBAL}\n{site}");
    (port, Ferric::start(lab.path(), "edge", port, &config))
}

fn webtransport_edge(lab: &Lab, url: &str, more: &str) -> (u16, Ferric) {
    let upstream = upstream(url, &lab.ca, &lab.ca.client("edge"), "");
    let proxy = format!("http3_only\n{more}\n{upstream}");
    edge(lab, "h3_webtransport", &proxy)
}

async fn client(lab: &Lab, port: u16) -> Client {
    Client::with_settings(lab, port, settings(&[H3_DATAGRAM, WT_ENABLED])).await
}

async fn ask(client: &Client) -> Result<Tunnel, u64> {
    let more = [("origin", "https://site.example")];
    client.upgrade("webtransport-h3", "/chat", &more).await
}

/// Opens a session from the client through the edge to the backend.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn open(client: &Client, backend: &RawBackend) -> (Tunnel, Offered) {
    let (at_client, at_backend) = tokio::join!(ask(client), async {
        let mut offered = backend.accept().await;
        offered.answer("200").await;
        offered
    });
    let at_client = at_client.unwrap();
    assert_eq!(at_client.status(), "200");
    (at_client, at_backend)
}

const fn gone() -> ReadToEndError {
    ReadToEndError::Read(ReadError::Reset(VarInt::from_u32(SESSION_GONE)))
}

// Requirement: an intermediary relays the streams of either kind that either side opens,
// with their content, ends, resets and stops, and the datagrams, all of which it assigns to
// the session of the other connection (sections 4.2 to 4.5).
#[test]
fn a_session_reaches_the_backend() {
    let lab = Lab::new();
    block_on(async {
        let backend = RawBackend::start(&lab, CURRENT);
        let (port, _edge) = webtransport_edge(&lab, &backend.url(), "");
        let client = client(&lab, port).await;
        let (_tunnel, session) = open(&client, &backend).await;
        assert_eq!(session.field(":protocol"), Some("webtransport-h3"));
        assert_eq!(session.field(":path"), Some("/chat"));
        assert_eq!(session.field("origin"), Some("https://site.example"));

        let (client, backend) = (&client.connection, &session.connection);
        for (from, to) in [(client, backend), (backend, client)] {
            let large = vec![b'x'; 3_000_000];
            let (mut send, mut recv) = from.open_bi().await.unwrap();
            let sending = async {
                send.write_all(BIDI).await.unwrap();
                send.write_all(&large).await.unwrap();
                send.finish().unwrap();
                recv.read_to_end(100).await.unwrap()
            };
            let answering = async {
                let (mut answer, mut request) = to.accept_bi().await.unwrap();
                let request = request.read_to_end(4_000_000).await.unwrap();
                assert!(request == [BIDI, &large].concat());
                answer.write_all(b"answer").await.unwrap();
                answer.finish().unwrap();
            };
            let (answer, ()) = tokio::join!(sending, answering);
            assert_eq!(answer, b"answer");

            let mut send = from.open_uni().await.unwrap();
            send.write_all(&[UNI, b"one way"].concat()).await.unwrap();
            let mut recv = to.accept_uni().await.unwrap();
            let mut start = [0; 10];
            recv.read_exact(&mut start).await.unwrap();
            assert_eq!(start[..], [UNI, b"one way"].concat());
            send.reset(CODE_3.into()).unwrap();
            let end = recv.read_to_end(100).await;
            let reset = ReadToEndError::Read(ReadError::Reset(CODE_3.into()));
            assert_eq!(end, Err(reset));

            let mut send = from.open_uni().await.unwrap();
            send.write_all(UNI).await.unwrap();
            let mut recv = to.accept_uni().await.unwrap();
            recv.stop(CODE_4.into()).unwrap();
            assert_eq!(send.stopped().await, Ok(Some(CODE_4.into())));

            from.send_datagram(Bytes::from_static(b"\0quick")).unwrap();
            assert_eq!(to.read_datagram().await.unwrap(), "\0quick");
        }
    });
}

// Requirement: a browser with draft-ietf-webtrans-http3-02 reaches a backend with the
// current version, and the other way round. Each side only sees its own version (section 6 of
// that draft).
#[test]
fn each_side_has_its_own_version() {
    let lab = Lab::new();
    let offer = "sec-webtransport-http3-draft02";
    block_on(async {
        let backend = RawBackend::start(&lab, CURRENT);
        let (port, _edge) = webtransport_edge(&lab, &backend.url(), "");
        let browser = Client::with_settings(&lab, port, settings(DRAFT02)).await;
        let offers = [(offer, "1")];
        let (tunnel, session) =
            tokio::join!(browser.upgrade("webtransport", "/chat", &offers), async {
                let mut offered = backend.accept().await;
                offered.answer("200").await;
                offered
            });
        let tunnel = tunnel.unwrap();
        assert_eq!(tunnel.status(), "200");
        let selected = tunnel.field("sec-webtransport-http3-draft");
        assert_eq!(selected, Some("draft02"));
        assert_eq!(session.field(":protocol"), Some("webtransport-h3"));
        assert_eq!(session.field(offer), None);
        let mut stream = browser.connection.open_uni().await.unwrap();
        stream.write_all(UNI).await.unwrap();
        let mut arrived = session.connection.accept_uni().await.unwrap();
        let mut start = [0; 3];
        arrived.read_exact(&mut start).await.unwrap();
        assert_eq!(start[..], *UNI);

        let backend = RawBackend::start(&lab, DRAFT02);
        let (port, _edge) = webtransport_edge(&lab, &backend.url(), "");
        let client = client(&lab, port).await;
        let (tunnel, session) = open(&client, &backend).await;
        assert_eq!(tunnel.field("sec-webtransport-http3-draft"), None);
        assert_eq!(session.field(":protocol"), Some("webtransport"));
        assert_eq!(session.field(offer), Some("1"));
    });
}

// Requirement: the end of a session reaches the other side with its code, and resets the
// streams (section 6). Capsules of the flow control are for one connection only (section
// 5.6). The connection to the backend is not used again.
#[test]
fn either_side_closes_the_session() {
    let lab = Lab::new();
    block_on(async {
        let backend = RawBackend::start(&lab, CURRENT);
        let (port, _edge) = webtransport_edge(&lab, &backend.url(), "");
        let client = client(&lab, port).await;

        let (mut tunnel, mut session) = open(&client, &backend).await;
        let (mut send, mut stream) = client.connection.open_bi().await.unwrap();
        send.write_all(BIDI).await.unwrap();
        let _accepted = session.connection.accept_bi().await.unwrap();
        let capsules = [DRAIN, MAX_DATA, CLOSE].concat();
        tunnel.to_edge.write(capsules).await.unwrap();
        tunnel.to_edge.finish();
        let received = session.read_to_end().await;
        assert_eq!(received.unwrap(), [DRAIN, CLOSE].concat());
        assert_eq!(stream.read_to_end(100).await, Err(gone()));
        session.send.finish().unwrap();
        assert_eq!(tunnel.from_edge.read_to_end().await, Ok(Vec::new()));
        let ConnectionError::ApplicationClosed(end) = session.connection.closed().await else {
            panic!("the edge did not close the connection");
        };
        assert_eq!(end.error_code, VarInt::from_u32(0x100));

        // The client's next session is on its stream 8, and on stream 0 at the backend.
        let (mut tunnel, mut session) = open(&client, &backend).await;
        let mut stream = session.connection.open_uni().await.unwrap();
        stream.write_all(&[UNI, b"!"].concat()).await.unwrap();
        let mut arrived = client.connection.accept_uni().await.unwrap();
        let mut start = [0; 4];
        arrived.read_exact(&mut start).await.unwrap();
        assert_eq!(start, [0x40, 0x54, 8, b'!']);
        session.write(&[MAX_DATA, CLOSE].concat()).await;
        session.send.finish().unwrap();
        let received = tunnel.from_edge.read_to_end().await;
        assert_eq!(received.as_deref(), Ok(CLOSE));
        assert_eq!(arrived.read_to_end(100).await, Err(gone()));
    });
}

// Requirement: a session ends when a connection under it is lost, also without a capsule
// (section 6), or when it is silent for longer than `tunnel_timeout`, but not before.
#[test]
fn a_lost_or_silent_session_ends() {
    let lab = Lab::new();
    block_on(async {
        let backend = RawBackend::start(&lab, CURRENT);
        let (port, edge) = webtransport_edge(&lab, &backend.url(), "tunnel_timeout \"1s\"");

        let first = client(&lab, port).await;
        let (mut tunnel, session) = open(&first, &backend).await;
        session.connection.close(VarInt::from_u32(0x100), b"");
        assert!(tunnel.from_edge.read_to_end().await.is_err());

        let (_tunnel, session) = open(&first, &backend).await;
        first.connection.close(VarInt::from_u32(0x100), b"");
        session.connection.closed().await;

        let second = client(&lab, port).await;
        let (mut tunnel, session) = open(&second, &backend).await;
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let datagram = Bytes::from_static(b"\0still here");
            second.connection.send_datagram(datagram).unwrap();
            session.connection.read_datagram().await.unwrap();
        }
        assert!(tunnel.from_edge.read_to_end().await.is_err());
        session.connection.closed().await;
        drop(edge);
    });
}

// Requirement: a side that sends a malformed capsule gets `H3_MESSAGE_ERROR` (RFC 9297 section
// 3.3), and the other side learns that the session broke off. Any success opens a session
// (section 3.2).
#[test]
fn malformed_capsules_end_the_session() {
    const MESSAGE_ERROR: u32 = 0x10e;
    const REQUEST_CANCELLED: u32 = 0x10c;
    // `WT_CLOSE_SESSION` without a code.
    const MALFORMED: &[u8] = b"\x68\x43\0";
    let reset = |code| Err(ReadError::Reset(VarInt::from_u32(code)));
    let lab = Lab::new();
    block_on(async {
        let backend = RawBackend::start(&lab, CURRENT);
        let (port, _edge) = webtransport_edge(&lab, &backend.url(), "");
        let client = client(&lab, port).await;

        let (mut tunnel, mut session) = open(&client, &backend).await;
        tunnel.to_edge.write(MALFORMED.to_vec()).await.unwrap();
        let end = tunnel.from_edge.read_to_end().await;
        assert_eq!(end, Err(u64::from(MESSAGE_ERROR)));
        assert_eq!(session.read_to_end().await, reset(REQUEST_CANCELLED));

        let (tunnel, session) = tokio::join!(ask(&client), async {
            let mut offered = backend.accept().await;
            offered.answer("202").await;
            offered
        });
        let (mut tunnel, mut session) = (tunnel.unwrap(), session);
        assert_eq!(tunnel.status(), "200");
        session.write(MALFORMED).await;
        assert_eq!(session.read_to_end().await, reset(MESSAGE_ERROR));
        let end = tunnel.from_edge.read_to_end().await;
        assert_eq!(end, Err(u64::from(REQUEST_CANCELLED)));
    });
}

// Requirement: the connection of a session counts toward `limit` as long as it is there, also
// if the backend refused the session and the client does not read why.
#[test]
fn a_refused_session_counts_until_its_end() {
    let lab = Lab::new();
    block_on(async {
        let backend = RawBackend::start(&lab, CURRENT);
        let identity = lab.ca.client("edge");
        let upstream = upstream(&backend.url(), &lab.ca, &identity, "limit 1");
        let (port, _edge) = edge(&lab, "h3_webtransport", &format!("http3_only\n{upstream}"));
        let client = client(&lab, port).await;
        let (refused, mut session) = tokio::join!(ask(&client), async {
            let mut offered = backend.accept().await;
            offered.answer("403").await;
            offered
        });
        let refused = refused.unwrap();
        assert_eq!(refused.status(), "403");
        session.write(b"some of the reason").await;

        let waiting = tokio::time::timeout(Duration::from_secs(1), backend.endpoint.accept());
        let (answer, dialled) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(1), ask(&client)),
            waiting
        );
        assert!(dialled.is_err(), "a second connection to the backend");
        assert!(!answer.is_ok_and(|answer| answer.is_ok_and(|answer| answer.status() == "200")));

        session.send.finish().unwrap();
        drop(refused);
        let (_tunnel, _session) = open(&client, &backend).await;
    });
}

// Requirement: the backend decides about a session, for example by its `Origin`, and a
// resource without support for WebTransport answers 405 (section 3.2).
#[test]
fn sessions_can_be_refused() {
    let lab = Lab::new();
    let ordinary = Backend::start(&lab, Options::default());
    block_on(async {
        let backend = RawBackend::start(&lab, CURRENT);
        let (port, _edge) = webtransport_edge(&lab, &backend.url(), "");
        let first = client(&lab, port).await;
        let (answer, _offered) = tokio::join!(ask(&first), async {
            let mut offered = backend.accept().await;
            offered.answer("403").await;
            offered.send.finish().unwrap();
            offered
        });
        assert_eq!(answer.unwrap().status(), "403");

        let (without, _one) = webtransport_edge(&lab, &ordinary.url(), "");
        let (http1, _two) = edge(&lab, "h3_webtransport", "upstream \"http://127.0.0.1:1\"");
        let identity = lab.ca.client("other");
        let upstream = upstream(&backend.url(), &lab.ca, &identity, "");
        let (off, _three) = edge(&lab, "", &format!("http3_only\n{upstream}"));
        for port in [without, http1, off] {
            let client = client(&lab, port).await;
            assert_eq!(ask(&client).await.unwrap().status(), "405");
        }
    });
    assert_eq!(ordinary.seen().len(), 0);
    wait_until("the unused connection ends", || {
        ordinary.ends().iter().all(Option::is_some)
    });
}
