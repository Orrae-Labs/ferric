//! Large requests that share one HTTP/2 or HTTP/3 connection. None of them may
//! hold up the others.

use std::future::poll_fn;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use h2::ext::Protocol;
use h2::{RecvStream, SendStream};
use http::{Method, Request};

use super::support::{
    Ferric, Http3Client, block_on, free_port, http3_client, read_head, websocket_accept,
};
use super::{GLOBAL, Lab};

const LARGE: usize = 20_000_000;

/// A body whose bytes tell their place.
fn pattern() -> Bytes {
    (0_u8..251).cycle().take(LARGE).collect()
}

/// An HTTP/1.1 backend. It takes nothing of a `POST /stall`, answers `/raw`
/// with all that it got, sends other requests back while it reads them, and does
/// the same for a tunnel.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn start_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            std::thread::spawn(move || serve(stream.unwrap()));
        }
    });
    address
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn serve(mut stream: TcpStream) -> std::io::Result<()> {
    let head = String::from_utf8(read_head(&mut stream)?).unwrap();
    if head.starts_with("POST /stall") {
        std::thread::sleep(Duration::from_secs(120));
        return Ok(());
    }
    let field = |name: &str| {
        head.lines().find_map(|line| {
            let (field, value) = line.split_once(": ")?;
            field.eq_ignore_ascii_case(name).then_some(value)
        })
    };
    if head.starts_with("GET /raw") {
        let mut request = head.clone().into_bytes();
        while field("transfer-encoding").is_some() && !request.ends_with(b"\r\n0\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            request.extend(byte);
        }
        let length = request.len();
        let response =
            format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {length}\r\n\r\n");
        stream.write_all(&[response.into_bytes(), request].concat())?;
        return Ok(());
    }
    if let Some(key) = field("sec-websocket-key") {
        let accept = websocket_accept(key);
        write!(
            stream,
            "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n\
             Upgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        )?;
    } else {
        let length = field("content-length").unwrap_or("0");
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {length}\r\n\r\n"
        )?;
    }
    let mut reader = stream.try_clone()?;
    std::io::copy(&mut reader, &mut stream).map(drop)
}

/// Starts an edge with a port for cleartext HTTP/2 and one for HTTP/3.
fn edge(lab: &Lab) -> (u16, u16, Ferric) {
    let backend = start_backend();
    let (http2, http3) = (free_port(), free_port());
    let config = format!(
        "{GLOBAL}\n*:{http2} {{\nhttp {{\nprotocols h2c\nh2_enable_connect_protocol\n}}\n\
         proxy {{\nupstream \"http://{backend}\"\n}}\n}}\n\
         *:{http3} {{\ntls \"{}\" \"{}\"\n\
         http {{\nprotocols h1 h3\n}}\n\
         proxy {{\nupstream \"http://{backend}\"\n}}\n}}\n",
        lab.server.cert.display(),
        lab.server.key.display()
    );
    let ferric = Ferric::start(lab.path(), "edge", http2, &config);
    (http2, http3, ferric)
}

type Http2Client = h2::client::SendRequest<Bytes>;

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn http2_client(port: u16) -> Http2Client {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (client, mut connection) = h2::client::handshake(stream).await.unwrap();
    let mut pings = connection.ping_pong().unwrap();
    tokio::spawn(connection);
    // The settings of the edge come before the answer.
    pings.ping(h2::Ping::opaque()).await.unwrap();
    client.ready().await.unwrap()
}

/// Sends all of `data`, or waits forever for the room to do so.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn http2_send(mut stream: SendStream<Bytes>, mut data: Bytes) {
    while !data.is_empty() {
        stream.reserve_capacity(data.len());
        while stream.capacity() == 0 {
            poll_fn(|cx| stream.poll_capacity(cx))
                .await
                .unwrap()
                .unwrap();
        }
        let length = stream.capacity().min(data.len());
        let chunk = data.split_to(length);
        stream.send_data(chunk, data.is_empty()).unwrap();
    }
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn http2_receive(mut stream: RecvStream) -> Vec<u8> {
    let mut received = Vec::new();
    while let Some(chunk) = stream.data().await {
        let chunk = chunk.unwrap();
        stream.flow_control().release_capacity(chunk.len()).unwrap();
        received.extend(chunk);
    }
    received
}

/// Sends `data` with one request while it reads the response.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn http2_echo(mut client: Http2Client, request: Request<()>, data: Bytes) -> Vec<u8> {
    let (response, stream) = client.send_request(request, data.is_empty()).unwrap();
    let send = async {
        if !data.is_empty() {
            http2_send(stream, data).await;
        }
    };
    let receive = async {
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        http2_receive(response.into_body()).await
    };
    tokio::join!(send, receive).1
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn http3_echo(mut client: Http3Client, request: Request<()>, data: Bytes) -> Vec<u8> {
    let (mut send, mut receive) = client.send_request(request).await.unwrap().split();
    let send = async {
        for chunk in data.chunks(64 * 1024) {
            send.send_data(Bytes::copy_from_slice(chunk)).await.unwrap();
        }
        send.finish().await.unwrap();
    };
    let receive = async {
        assert_eq!(receive.recv_response().await.unwrap().status(), 200);
        let mut received = Vec::new();
        while let Some(mut chunk) = receive.recv_data().await.unwrap() {
            received.extend(chunk.copy_to_bytes(chunk.remaining()));
        }
        received
    };
    tokio::join!(send, receive).1
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn post(uri: &str) -> Request<()> {
    Request::post(uri)
        .header("content-length", LARGE)
        .body(())
        .unwrap()
}

/// `requests` at the same time, whose bodies all have to come back.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn all_echo(
    requests: impl IntoIterator<Item = impl Future<Output = Vec<u8>> + Send + 'static>,
) {
    let mut running = tokio::task::JoinSet::new();
    for request in requests {
        running.spawn(request);
    }
    let data = pattern();
    while let Some(echo) = running.join_next().await {
        assert!(echo.unwrap() == data);
    }
}

// Requirement: a backend that takes nothing of an upload holds up only that
// request, not the others of the same client connection.
#[test]
fn a_stalled_upload_does_not_hold_up_other_requests() {
    let lab = Lab::new();
    let (http2, http3, _edge) = edge(&lab);
    block_on(async {
        let client = http2_client(http2).await;
        let uri = "http://app.example";
        let stalled = http2_echo(client.clone(), post(&format!("{uri}/stall")), pattern());
        let stalled = tokio::spawn(stalled);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let get = Request::get(uri).body(()).unwrap();
        assert_eq!(http2_echo(client.clone(), get, Bytes::new()).await, b"");
        assert!(http2_echo(client, post(uri), pattern()).await == pattern());
        assert!(!stalled.is_finished());
        stalled.abort();

        let client = http3_client(lab.ca.roots(), http3).await;
        let uri = format!("https://localhost:{http3}");
        let stalled = http3_echo(client.clone(), post(&format!("{uri}/stall")), pattern());
        let stalled = tokio::spawn(stalled);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let get = Request::get(&uri).body(()).unwrap();
        assert_eq!(http3_echo(client.clone(), get, Bytes::new()).await, b"");
        assert!(http3_echo(client, post(&uri), pattern()).await == pattern());
        assert!(!stalled.is_finished());
        stalled.abort();
    });
}

// Requirement: requests whose responses come while their bodies still go out all
// complete, however many share a connection.
#[test]
fn large_echoes_on_one_connection_complete() {
    let lab = Lab::new();
    let (http2, http3, _edge) = edge(&lab);
    block_on(async {
        let client = http2_client(http2).await;
        all_echo(
            (0..3).map(|_| http2_echo(client.clone(), post("http://app.example/"), pattern())),
        )
        .await;
        let client = http3_client(lab.ca.roots(), http3).await;
        let uri = format!("https://localhost:{http3}/");
        all_echo((0..3).map(|_| http3_echo(client.clone(), post(&uri), pattern()))).await;
    });
}

// Requirement: the time until the client ends its `GET` does not count as latency
// of the backend, so clients cannot open its circuit breaker.
#[test]
fn a_late_end_of_a_get_does_not_count_as_latency() {
    let lab = Lab::new();
    let (backend, port) = (start_backend(), free_port());
    let config = format!(
        "{GLOBAL}\n*:{port} {{\nhttp {{\nprotocols h2c\n}}\nproxy {{\nupstream \"http://{backend}\"\n\
         circuit_breaker {{\nmax_fails 2\nopen_duration \"1h\"\nlatency_threshold \"0.1s\"\n}}\n}}\n}}\n"
    );
    let _edge = Ferric::start(lab.path(), "edge", port, &config);
    block_on(async {
        for _ in 0..4 {
            let mut client = http2_client(port).await;
            let request = Request::get("http://app.example/raw").body(()).unwrap();
            let (response, mut late_end) = client.send_request(request, false).unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
            // Without the wait for the end, the response is already here.
            let _is_reset = late_end.send_data(Bytes::new(), true);
            assert_eq!(response.await.unwrap().status(), 200);
        }
    });
}

/// Checks what the backend got for a `GET` without a body, and with "hello".
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn check_raw(without_body: Vec<u8>, with_body: Vec<u8>) {
    let without_body = String::from_utf8(without_body).unwrap();
    assert!(!without_body.contains("chunked"), "{without_body}");
    let with_body = String::from_utf8(with_body).unwrap();
    assert!(
        with_body.contains("transfer-encoding: chunked\r\n"),
        "{with_body}"
    );
    assert!(
        with_body.ends_with("5\r\nhello\r\n0\r\n\r\n"),
        "{with_body}"
    );
}

// Requirement: the body of a `GET` without a length reaches an HTTP/1.1 backend
// (RFC 9110, section 9.3.1, allows one). A `GET` that only ends after its header
// fields is an ordinary one, without `Transfer-Encoding`.
#[test]
fn the_body_of_a_get_reaches_an_http1_backend() {
    let lab = Lab::new();
    let (http2, http3, _edge) = edge(&lab);
    block_on(async {
        let client = http2_client(http2).await;
        let uri = "http://app.example/raw";
        let (response, mut late_end) = client
            .clone()
            .send_request(Request::get(uri).body(()).unwrap(), false)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        late_end.send_data(Bytes::new(), true).unwrap();
        let without_body = http2_receive(response.await.unwrap().into_body()).await;
        let request = Request::get(uri).body(()).unwrap();
        let with_body = http2_echo(client, request, Bytes::from_static(b"hello")).await;
        check_raw(without_body, with_body);

        let client = http3_client(lab.ca.roots(), http3).await;
        let request = || {
            let uri = format!("https://localhost:{http3}/raw");
            Request::get(uri).body(()).unwrap()
        };
        let without_body = http3_echo(client.clone(), request(), Bytes::new()).await;
        let with_body = http3_echo(client, request(), Bytes::from_static(b"hello")).await;
        check_raw(without_body, with_body);
    });
}

// Requirement: tunnels whose echoes come while their bytes still go out all
// complete on one shared connection.
#[test]
fn large_tunnel_echoes_on_one_connection_complete() {
    let lab = Lab::new();
    let (http2, _, _edge) = edge(&lab);
    block_on(async {
        let client = http2_client(http2).await;
        let connect = || {
            Request::builder()
                .method(Method::CONNECT)
                .uri("http://app.example/")
                .header("sec-websocket-version", "13")
                .extension(Protocol::from_static("websocket"))
                .body(())
                .unwrap()
        };
        all_echo((0..2).map(|_| http2_echo(client.clone(), connect(), pattern()))).await;
    });
}
