//! QUIC connections to backends for HTTP/3.

use std::borrow::Borrow;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::rc::Rc;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ferric_core::shutdown::{
    ClientWork, client_work_aborted, is_shutdown_requested, shutdown_requested,
};
use futures_util::StreamExt as _;
use futures_util::stream::FuturesUnordered;
use http_body::Body;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    ConnectionError, Endpoint, EndpointConfig, IdleTimeout, MtuDiscoveryConfig, TransportConfig,
    VarInt,
};
use zincio_http::{Http3Client, Http3ClientDriver, Http3ClientOptions};

/// How much of one response a backend may send ahead of its client, as over HTTP/2.
const STREAM_WINDOW: u32 = 512 * 1024;

/// The most requests on one connection, even if the backend allows more, as over
/// HTTP/2. Clients that read nothing can then not use up the window of the
/// connection.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const MAX_REQUESTS: usize = ferric_core::cast::u32_to_usize(REQUEST_COUNT);

const REQUEST_COUNT: u32 = 1024;

const CONNECTION_WINDOW: u32 = REQUEST_COUNT * STREAM_WINDOW;

/// The control stream and the two of QPACK, and as many of types that Ferric does
/// not know (RFC 9114 section 6.2.3).
const MAX_UNI_STREAMS: u32 = 8;

/// How long a backend can be silent before the connection counts as lost. Nothing
/// else tells that a backend has crashed. The first packet that it does not answer
/// starts this again (RFC 9000 section 10.1), so [`KEEP_ALIVE_INTERVAL`] adds to it.
const MAX_SILENCE: VarInt = VarInt::from_u32(10_000);

/// Makes a backend that is there answer before [`MAX_SILENCE`] is over, also while it
/// works on a request for minutes.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// How long an address has for its answer before the next one of the same backend is
/// tried as well (RFC 8305 section 5).
const NEXT_ADDRESS_DELAY: Duration = Duration::from_millis(250);

/// The table for compressed header fields of responses, and how many responses can
/// wait for an entry in it.
const QPACK_TABLE: (u64, u64) = (4096, 16);

/// How long the end of the server waits until backends have been told of it.
const CLOSE_GRACE: Duration = Duration::from_millis(100);

/// The code for a connection that ends without an error (RFC 9114 section 8.1).
const H3_NO_ERROR: VarInt = VarInt::from_u32(0x100);

/// The largest UDP payload to receive, and to try to send. Networks between containers
/// and jumbo frames allow more than Ethernet does. The buffer of a socket grows with it,
/// but only takes memory for what has come.
const MAX_UDP_PAYLOAD: u16 = 4096;

/// How long a backend can leave a request without any packet in return until new requests
/// go to another connection. It acknowledges a request at once, however long it works on
/// it.
const ANSWER_LIMIT: Duration = Duration::from_secs(1);

/// The same in round trips, for slow links. Two losses in a row take less.
const ANSWER_ROUND_TRIPS: u32 = 4;

/// How many streams of either kind a backend can open at once in a WebTransport session,
/// as many as a client.
const MAX_SESSION_STREAMS: u32 = 100;

/// How much of all streams of a session the backend may send ahead of the client.
const SESSION_WINDOW: u32 = 32 * STREAM_WINDOW;

/// How many bytes of datagrams wait in each direction. Older ones make room for new ones.
const DATAGRAM_BUFFER: usize = 256 * 1024;

/// What a connection is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Purpose {
    Requests,
    /// One WebTransport session.
    WebTransport,
}

static REQUEST_TRANSPORT: LazyLock<Arc<TransportConfig>> =
    LazyLock::new(|| Arc::new(request_transport()));

static SESSION_TRANSPORT: LazyLock<Arc<TransportConfig>> = LazyLock::new(|| {
    let mut transport = request_transport();
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(MAX_SESSION_STREAMS))
        .max_concurrent_uni_streams(VarInt::from_u32(MAX_UNI_STREAMS + MAX_SESSION_STREAMS))
        .receive_window(VarInt::from_u32(SESSION_WINDOW))
        .datagram_receive_buffer_size(Some(DATAGRAM_BUFFER))
        .datagram_send_buffer_size(DATAGRAM_BUFFER);
    Arc::new(transport)
});

fn request_transport() -> TransportConfig {
    let mut discovery = MtuDiscoveryConfig::default();
    discovery.upper_bound(MAX_UDP_PAYLOAD);
    let mut transport = TransportConfig::default();
    transport
        // A server opens none (RFC 9114 section 6.1).
        .max_concurrent_bidi_streams(VarInt::from_u32(0))
        .max_concurrent_uni_streams(VarInt::from_u32(MAX_UNI_STREAMS))
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .receive_window(VarInt::from_u32(CONNECTION_WINDOW))
        .datagram_receive_buffer_size(None)
        .mtu_discovery_config(Some(discovery))
        .max_idle_timeout(Some(IdleTimeout::from(MAX_SILENCE)))
        .keep_alive_interval(Some(KEEP_ALIVE_INTERVAL));
    transport
}

/// Why no connection was made.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum DialError {
    /// The TLS settings do not fit for QUIC.
    Tls(rustls::Error),
    Socket(io::Error),
    Connection(ConnectionError),
}

/// Whether the TLS handshake failed, or the backend refused the client certificate
/// after it.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn is_tls_failure(error: &ConnectionError) -> bool {
    match error {
        ConnectionError::TransportError(error) => tls_alert(error.code).is_some(),
        ConnectionError::ConnectionClosed(close) => tls_alert(close.error_code).is_some(),
        ConnectionError::VersionMismatch
        | ConnectionError::ApplicationClosed(_)
        | ConnectionError::Reset
        | ConnectionError::TimedOut
        | ConnectionError::LocallyClosed
        | ConnectionError::CidsExhausted => false,
    }
}

/// The TLS alert that a QUIC error stands for (RFC 9001 section 4.8).
fn tls_alert(code: quinn::TransportErrorCode) -> Option<rustls::AlertDescription> {
    let alert = u64::from(code).checked_sub(0x100)?;
    Some(u8::try_from(alert).ok()?.into())
}

/// Describes why a connection ended, with the TLS alerts as over TCP.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn describe(error: &ConnectionError) -> String {
    match error {
        ConnectionError::ConnectionClosed(close) => tls_alert(close.error_code).map_or_else(
            || error.to_string(),
            |alert| rustls::Error::AlertReceived(alert).to_string(),
        ),
        ConnectionError::TimedOut => "the backend does not answer".to_owned(),
        ConnectionError::TransportError(_)
        | ConnectionError::VersionMismatch
        | ConnectionError::ApplicationClosed(_)
        | ConnectionError::Reset
        | ConnectionError::LocallyClosed
        | ConnectionError::CidsExhausted => error.to_string(),
    }
}

/// Opens a UDP socket for connections to addresses like `remote`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn open_endpoint(
    remote: SocketAddr,
    runtime: Arc<dyn quinn::Runtime>,
) -> io::Result<Endpoint> {
    let local = match remote {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let socket = std::net::UdpSocket::bind(local)?;
    let mut config = EndpointConfig::default();
    config
        .max_udp_payload_size(MAX_UDP_PAYLOAD)
        .map_err(io::Error::other)?;
    Endpoint::new(config, None, socket, runtime)
}

/// Connects to the first of `addresses` that answers. `endpoint_for` gives the socket
/// for an address, which comes back with the connection. Keep it as long as that.
///
/// The names of `tls_config` and of the connection are those of the backend, whatever
/// address it has.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[expect(
    clippy::future_not_send,
    reason = "it is for the sockets of either runtime, and the ones of zincio stay on their thread"
)]
pub(crate) async fn dial<E, S>(
    addresses: Vec<SocketAddr>,
    server_name: &str,
    tls_config: Arc<rustls::ClientConfig>,
    purpose: Purpose,
    endpoint_for: impl Fn(SocketAddr) -> io::Result<E>,
    sleep: impl Fn(Duration) -> S,
) -> Result<(quinn::Connection, E), DialError>
where
    E: Borrow<Endpoint>,
    S: Future<Output = ()>,
{
    let crypto = QuicClientConfig::try_from(tls_config)
        .map_err(|error| DialError::Tls(rustls::Error::General(error.to_string())))?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::clone(match purpose {
        Purpose::Requests => &REQUEST_TRANSPORT,
        Purpose::WebTransport => &SESSION_TRANSPORT,
    }));

    let connect = async |address| {
        let endpoint = endpoint_for(address).map_err(DialError::Socket)?;
        let connecting = endpoint
            .borrow()
            .connect_with(config.clone(), address, server_name)
            .map_err(|error| {
                DialError::Socket(io::Error::new(io::ErrorKind::InvalidInput, error))
            })?;
        let conn = connecting.await.map_err(DialError::Connection)?;
        Ok((conn, endpoint))
    };
    let mut attempts = FuturesUnordered::new();
    let mut addresses = addresses.into_iter();
    let mut last_error = DialError::Socket(io::Error::new(
        io::ErrorKind::NotFound,
        "the host has no address",
    ));
    loop {
        match addresses.next() {
            Some(address) => attempts.push(connect(address)),
            None if attempts.is_empty() => return Err(last_error),
            None => {}
        }
        let has_more = addresses.len() > 0;
        tokio::select! {
            Some(attempt) = attempts.next() => match attempt {
                Ok(connected) => return Ok(connected),
                Err(error) => last_error = error,
            },
            () = sleep(NEXT_ADDRESS_DELAY), if has_more => {}
        }
    }
}

/// Starts HTTP/3 on a new connection. The driver closes the connection when the server
/// stops and no request is open, so that the backend need not wait for the end.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn start<B>(
    conn: &quinn::Connection,
    purpose: Purpose,
) -> (
    Http3Client<B>,
    Http3ClientDriver<zincio_http::quinn::Connection, B>,
)
where
    B: Body<Data = Bytes>,
{
    let (table, blocked_streams) = QPACK_TABLE;
    let (client, driver) = zincio_http::client(
        zincio_http::quinn::Connection::new(conn.clone()),
        zincio_http::quinn::RequestOpener::new(conn.clone()),
        Http3ClientOptions::default()
            .qpack(table, blocked_streams)
            .webtransport(purpose == Purpose::WebTransport),
    );
    (client, driver.close_when_idle_after(shutdown_requested()))
}

/// Tells whether the backend still answers on a connection. One that has crashed says
/// nothing, and [`MAX_SILENCE`] is long for the requests that come meanwhile.
#[derive(Debug, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Answers {
    waiting: parking_lot::Mutex<Option<Waiting>>,
}

/// The first request since the last packet from the backend.
#[derive(Debug)]
struct Waiting {
    since: Instant,
    /// How many packets the backend had sent by then.
    received: u64,
}

impl Answers {
    /// Call it when a request is about to be sent.
    pub(crate) fn expect_one(&self, conn: &quinn::Connection) {
        let received = conn.stats().udp_rx.datagrams;
        let mut waiting = self.waiting.lock();
        if waiting
            .as_ref()
            .is_none_or(|waiting| waiting.received != received)
        {
            *waiting = Some(Waiting {
                since: Instant::now(),
                received,
            });
        }
    }

    /// Whether the backend has not answered a request in time. It can still do so, for
    /// example after a failure of the network.
    pub(crate) fn are_overdue(&self, conn: &quinn::Connection) -> bool {
        let limit = ANSWER_LIMIT.max(conn.rtt().saturating_mul(ANSWER_ROUND_TRIPS));
        let received = conn.stats().udp_rx.datagrams;
        self.waiting
            .lock()
            .as_ref()
            .is_some_and(|waiting| waiting.received == received && waiting.since.elapsed() > limit)
    }
}

/// Keeps a connection to a backend going until its end. When the server stops, the
/// backend is told, because it would otherwise wait for the rest of its requests.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[expect(
    clippy::future_not_send,
    reason = "the socket of the connection stays on its thread"
)]
pub(crate) fn drive(
    driver: impl Future<Output = io::Result<()>>,
    conn: quinn::Connection,
    endpoint: Rc<Endpoint>,
) -> impl Future<Output = ()> {
    let work = ClientWork::begin();
    async move {
        let _work = work;
        tokio::select! {
            biased;
            () = client_work_aborted() => conn.close(H3_NO_ERROR, b"the server stops"),
            // The requests and `conn` tell why the connection ended.
            _reason = driver => {}
        }
        if is_shutdown_requested() {
            tokio::select! {
                () = endpoint.wait_idle() => {}
                () = zincio::time::sleep(CLOSE_GRACE) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::PrivateKeyDer;

    use super::*;

    /// A server on 127.0.0.1 that completes handshakes, and the settings to reach it.
    fn server() -> (Endpoint, Arc<rustls::ClientConfig>) {
        let certified = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
        let cert = certified.cert.der().clone();
        let key = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let mut client = ferric_tls::builder::client_config_builder()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h3".to_vec()];
        let mut server = ferric_tls::builder::server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        server.alpn_protocols = vec![b"h3".to_vec()];
        let server = quinn::crypto::rustls::QuicServerConfig::try_from(server).unwrap();
        let server = quinn::ServerConfig::with_crypto(Arc::new(server));
        let endpoint = Endpoint::server(server, ([127, 0, 0, 1], 0).into()).unwrap();
        let accepting = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accepting.accept().await {
                let conn = incoming.await.unwrap();
                conn.closed().await;
            }
        });
        (endpoint, Arc::new(client))
    }

    async fn dial_all(
        addresses: Vec<SocketAddr>,
        config: Arc<rustls::ClientConfig>,
    ) -> Result<SocketAddr, DialError> {
        let endpoint = |address| open_endpoint(address, Arc::new(quinn::TokioRuntime));
        let (conn, _endpoint) = dial(
            addresses,
            "localhost",
            config,
            Purpose::Requests,
            endpoint,
            tokio::time::sleep,
        )
        .await?;
        Ok(conn.remote_address())
    }

    // Requirement: an address that does not answer only delays the next one, which can be
    // of the other family (RFC 8305 section 5).
    #[tokio::test]
    async fn the_first_address_that_answers_is_used() {
        let (server, config) = server();
        let alive = server.local_addr().unwrap();
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let silent = silent.local_addr().unwrap();
        let ipv6 = SocketAddr::from((Ipv6Addr::LOCALHOST, silent.port()));
        for addresses in [vec![alive], vec![silent, alive], vec![ipv6, silent, alive]] {
            let connected = dial_all(addresses, Arc::clone(&config)).await;
            assert_eq!(connected.unwrap(), alive);
        }
        let error = dial_all(Vec::new(), config).await.unwrap_err();
        assert!(matches!(error, DialError::Socket(_)), "{error:?}");
    }

    // Requirement: errors of TLS are told apart from others (RFC 9001 section 4.8), and
    // no server gets data before the handshake ends, because it could be a replay.
    #[tokio::test]
    async fn an_unknown_certificate_is_a_tls_failure() {
        let (server, _) = server();
        let (_, wrong_roots) = self::server();
        let address = server.local_addr().unwrap();
        assert!(!wrong_roots.enable_early_data);
        let error = dial_all(vec![address], wrong_roots).await.unwrap_err();
        assert!(matches!(error, DialError::Connection(_)), "{error:?}");
        let DialError::Connection(reason) = error else {
            return;
        };
        assert!(is_tls_failure(&reason), "{reason:?}");
        assert!(describe(&reason).contains("certificate"), "{reason}");
        assert!(!is_tls_failure(&ConnectionError::TimedOut));
    }
}
