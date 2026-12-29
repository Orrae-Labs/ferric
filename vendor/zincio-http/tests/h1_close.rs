#![cfg(feature = "h1")]
//! Responses that come before the end of their request, and how a connection ends.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a failed step must fail the test"
)]

use std::cell::Cell;
use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response};
use http_body::Frame;
use http_body_util::{BodyExt as _, Full, StreamBody};
use tokio::io::{
    AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf,
};
use tokio::task::{JoinHandle, LocalSet};
use zincio_http::{Http1, Http1Options, HttpProtocol as _, Incoming, prepare_upgrade};

const TIMEOUT: Duration = Duration::from_secs(10);

const fn options() -> Http1Options {
    Http1Options::new()
        .without_timeouts()
        .send_date_header(false)
}

type Served = JoinHandle<io::Result<()>>;

/// Serves a connection whose handler answers `ok` and ignores the body.
fn serve_without_reading() -> (DuplexStream, Served) {
    let (client, server) = tokio::io::duplex(1 << 16);
    let connection = Http1::new(server, options()).handle(|_request| async {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
    });
    (client, tokio::task::spawn_local(connection))
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(TIMEOUT, future)
        .await
        .expect("the connection should not hang")
}

async fn read_all(client: &mut DuplexStream) -> String {
    let mut text = String::new();
    within(client.read_to_string(&mut text)).await.unwrap();
    text
}

async fn read_until(client: &mut DuplexStream, end: &str) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(end.as_bytes()) {
        assert_ne!(within(client.read_buf(&mut bytes)).await.unwrap(), 0);
    }
    String::from_utf8(bytes).unwrap()
}

// Requirement: a client that waits for the answer before it sends the body gets it, and is told
// that the connection ends (RFC 9112 section 9.6).
#[tokio::test]
async fn an_answer_does_not_wait_for_an_unwanted_body() {
    for rest in [
        "Content-Length: 3\r\n\r\n",
        "Content-Length: 3\r\n\r\nab",
        "Content-Length: 3\r\nExpect: 100-continue\r\n\r\n",
        "Transfer-Encoding: chunked\r\n\r\n",
        "Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n",
        "Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n",
    ] {
        LocalSet::new()
            .run_until(async {
                let (mut client, served) = serve_without_reading();
                let request = format!("POST / HTTP/1.1\r\nHost: a\r\n{rest}");
                client.write_all(request.as_bytes()).await.unwrap();
                assert_eq!(
                    read_all(&mut client).await,
                    "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    "{rest:?}"
                );
                within(served).await.unwrap().unwrap();
            })
            .await;
    }
}

#[tokio::test]
async fn an_unwanted_body_that_has_arrived_does_not_end_the_connection() {
    LocalSet::new()
        .run_until(async {
            let (mut client, _served) = serve_without_reading();
            for body in [
                "Content-Length: 3\r\n\r\nabc",
                "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
                "\r\n",
            ] {
                let request = format!("POST / HTTP/1.1\r\nHost: a\r\n{body}");
                client.write_all(request.as_bytes()).await.unwrap();
                assert_eq!(
                    read_until(&mut client, "\r\n\r\nok").await,
                    "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"
                );
            }
        })
        .await;
}

// Requirement: a response may start before the end of its request and still depend on it.
#[tokio::test]
async fn a_response_can_use_a_body_that_is_still_arriving() {
    LocalSet::new()
        .run_until(async {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let connection = Http1::new(server, options()).handle(|request| async {
                Ok::<_, Infallible>(Response::new(request.into_body()))
            });
            let connection_task = tokio::task::spawn_local(connection);
            client
                .write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\n\r\nabc")
                .await
                .unwrap();
            let start = read_until(&mut client, "\r\n\r\n3\r\nabc\r\n").await;
            assert!(start.contains("connection: close\r\n"), "{start}");
            client.write_all(b"def").await.unwrap();
            assert_eq!(read_all(&mut client).await, "3\r\ndef\r\n0\r\n\r\n");
            within(connection_task).await.unwrap().unwrap();
        })
        .await;
}

/// Answers `ok` to each request while another task reads the body, and returns what that task got.
#[expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
async fn read_in_another_task(parts: &[&str]) -> (String, io::Result<Bytes>) {
    LocalSet::new()
        .run_until(async {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let (body_tx, mut body_rx) = tokio::sync::mpsc::unbounded_channel();
            let connection = Http1::new(server, options()).handle(move |request| {
                let body_tx = body_tx.clone();
                async move {
                    tokio::task::spawn_local(async move {
                        let body = request.into_body().collect().await;
                        body_tx
                            .send(body.map(http_body_util::Collected::to_bytes))
                            .unwrap();
                    });
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                }
            });
            let _served = tokio::task::spawn_local(connection);
            for part in parts {
                client.write_all(part.as_bytes()).await.unwrap();
                for _ in 0..20 {
                    tokio::task::yield_now().await;
                }
            }
            client.shutdown().await.unwrap();
            let response = read_all(&mut client).await;
            (response, within(body_rx.recv()).await.unwrap())
        })
        .await
}

#[tokio::test]
async fn a_body_arrives_after_the_answer_if_a_task_reads_it() {
    for parts in [
        ["Content-Length: 6\r\n\r\n", "abc", "def"],
        [
            "Transfer-Encoding: chunked\r\n\r\n",
            "6\r\nabc",
            "def\r\n0\r\n\r\n",
        ],
    ] {
        let [fields, rest @ ..] = parts;
        let head = format!("POST / HTTP/1.1\r\nHost: a\r\n{fields}");
        let (response, body) = read_in_another_task(&[&head, rest[0], rest[1]]).await;
        assert!(response.ends_with("\r\n\r\nok"), "{response}");
        assert_eq!(body.unwrap(), "abcdef");
    }
}

// Requirement: RFC 9112 section 8. A request that breaks off is incomplete, and whoever reads its
// body must be able to tell.
#[tokio::test]
async fn a_body_that_breaks_off_is_an_error() {
    for rest in [
        "Content-Length: 6\r\n\r\n",
        "Content-Length: 6\r\n\r\nabc",
        "Transfer-Encoding: chunked\r\n\r\n",
        "Transfer-Encoding: chunked\r\n\r\n6\r\nabc",
        "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
        "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n",
    ] {
        let request = format!("POST / HTTP/1.1\r\nHost: a\r\n{rest}");
        let (_response, body) = read_in_another_task(&[&request]).await;
        let kind = body.map_err(|error| error.kind());
        assert_eq!(kind, Err(io::ErrorKind::UnexpectedEof), "{rest:?}");
    }
}

/// Counts how often the stream is shut down.
struct Counted {
    stream: DuplexStream,
    shutdowns: Rc<Cell<usize>>,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutdowns.set(self.shutdowns.get() + 1);
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

// Requirement: RFC 9112 section 9.8. With TLS, a shutdown tells the client that the response is
// complete, so there must be none after a response that broke off.
#[tokio::test]
async fn only_an_orderly_end_shuts_the_stream_down() {
    for (request, expected) in [
        (
            "GET /whole HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
            1,
        ),
        ("GET /whole HTTP/1.0\r\n\r\n", 1),
        ("GET /whole HTTP/1.1\r\n\r\n", 1),
        (
            "POST /whole HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\n",
            1,
        ),
        (
            "GET /broken HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
            0,
        ),
    ] {
        LocalSet::new()
            .run_until(async {
                let (mut client, stream) = tokio::io::duplex(1 << 16);
                let shutdowns = Rc::new(Cell::new(0));
                let server = Counted {
                    stream,
                    shutdowns: Rc::clone(&shutdowns),
                };
                let connection =
                    Http1::new(server, options()).handle(|request: Request<Incoming>| async move {
                        let mut frames = vec![Ok(Frame::data(Bytes::from_static(b"part")))];
                        if request.uri().path() == "/broken" {
                            frames.push(Err(io::Error::other("broken")));
                        }
                        let body = StreamBody::new(futures_util::stream::iter(frames));
                        Ok::<_, Infallible>(Response::new(body.boxed_unsync()))
                    });
                let connection_task = tokio::task::spawn_local(connection);
                client.write_all(request.as_bytes()).await.unwrap();
                let _response = read_all(&mut client).await;
                let result = within(connection_task).await.unwrap();
                assert_eq!(shutdowns.get(), expected, "{request:?}: {result:?}");
            })
            .await;
    }
}

// Requirement: RFC 9112 section 8. The handler may answer a request that broke off, since the client
// can wait for that after it has stopped sending.
#[tokio::test]
async fn a_handler_can_answer_a_request_that_broke_off() {
    for rest in [
        "Content-Length: 6\r\n\r\nabc",
        "Transfer-Encoding: chunked\r\n\r\n6\r\nabc",
    ] {
        LocalSet::new()
            .run_until(async {
                let (mut client, server) = tokio::io::duplex(1 << 16);
                let connection = Http1::new(server, options()).handle(|request| async {
                    let error = request.into_body().collect().await.unwrap_err();
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(error.to_string()))))
                });
                let connection_task = tokio::task::spawn_local(connection);
                let request = format!("POST / HTTP/1.1\r\nHost: a\r\n{rest}");
                client.write_all(request.as_bytes()).await.unwrap();
                client.shutdown().await.unwrap();
                let response = read_all(&mut client).await;
                assert!(response.contains("\r\nconnection: close\r\n"), "{response}");
                assert!(
                    response.ends_with("\r\n\r\nunexpected end of file"),
                    "{response}"
                );
                let error = within(connection_task).await.unwrap().unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            })
            .await;
    }
}

/// How a handler answers a `CONNECT`.
struct ConnectAnswer {
    status: u16,
    prepares_tunnel: bool,
    connection: Option<&'static str>,
}

/// Sends a `CONNECT` with a request behind it to a handler that gives `answer` to everything.
/// Returns what the client got, and how many requests the handler did.
#[expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
async fn connect(version: &str, answer: ConnectAnswer) -> (String, usize) {
    LocalSet::new()
        .run_until(async {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let requests = Rc::new(Cell::new(0));
            let requests_here = Rc::clone(&requests);
            let connection = Http1::new(server, options()).handle(move |mut request| {
                requests.set(requests.get() + 1);
                if answer.prepares_tunnel {
                    let tunnel = prepare_upgrade(&mut request).unwrap();
                    tokio::task::spawn_local(async move {
                        if let Some(mut tunnel) = tunnel.await {
                            tunnel.write_all(b"tunnel").await.unwrap();
                            tunnel.shutdown().await.unwrap();
                        }
                    });
                }
                let mut response = Response::builder().status(answer.status);
                if let Some(connection) = answer.connection {
                    response = response.header("connection", connection);
                }
                let response = response.body(Full::new(Bytes::from_static(b"no")));
                async move { Ok::<_, Infallible>(response.unwrap()) }
            });
            let connection_task = tokio::task::spawn_local(connection);
            let requests = format!(
                "CONNECT a:443 {version}\r\nHost: a:443\r\nConnection: keep-alive\r\n\r\n\
                 POST /smuggled HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n"
            );
            client.write_all(requests.as_bytes()).await.unwrap();
            let response = read_all(&mut client).await;
            within(connection_task).await.unwrap().unwrap();
            (response, requests_here.get())
        })
        .await
}

// Requirement: RFC 9931 section 8. A CONNECT that is refused ends the connection, whether or not
// the client asked for that, and nothing after it is processed.
#[tokio::test]
async fn nothing_after_a_refused_connect_is_a_request() {
    for version in ["HTTP/1.1", "HTTP/1.0"] {
        for status in [101, 302, 400, 401, 403, 407, 501, 503] {
            for prepares_tunnel in [false, true] {
                for connection in [None, Some("keep-alive")] {
                    let answer = ConnectAnswer {
                        status,
                        prepares_tunnel,
                        connection,
                    };
                    let (response, requests) = connect(version, answer).await;
                    let case = format!("{version} {status} {prepares_tunnel}: {response}");
                    assert_eq!(requests, 1, "{case}");
                    assert!(
                        response.starts_with(&format!("{version} {status} ")),
                        "{case}"
                    );
                    assert_eq!(response.matches("connection: ").count(), 1, "{case}");
                    assert!(response.contains("\r\nconnection: close\r\n"), "{case}");
                    assert!(!response.contains("tunnel"), "{case}");
                }
            }
        }
    }
}

// Requirement: RFC 9110 section 9.3.6. A client takes every 2xx for the start of the tunnel.
#[tokio::test]
async fn nothing_after_an_accepted_connect_is_a_request() {
    for (prepares_tunnel, end) in [(true, "\r\n\r\ntunnel"), (false, "\r\n\r\nno")] {
        let answer = ConnectAnswer {
            status: 200,
            prepares_tunnel,
            connection: None,
        };
        let (response, requests) = connect("HTTP/1.1", answer).await;
        assert_eq!(requests, 1, "{response}");
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert!(response.ends_with(end), "{response}");
    }
}

/// Sends a request for an upgrade with another request behind it. The handler prepares the upgrade
/// and answers with `status`. Returns what the client got.
#[expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
async fn upgrade(status: u16) -> String {
    LocalSet::new()
        .run_until(async {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let connection = Http1::new(server, options()).handle(move |mut request| {
                let mut response = Response::builder().status(200);
                if request.uri().path() == "/upgrade" {
                    let tunnel = prepare_upgrade(&mut request).unwrap();
                    tokio::task::spawn_local(async move {
                        if let Some(mut tunnel) = tunnel.await {
                            tunnel.write_all(b"tunnel").await.unwrap();
                            tunnel.shutdown().await.unwrap();
                        }
                    });
                    response = response.status(status).header("upgrade", "echo");
                }
                let response = response.body(Full::new(Bytes::from_static(b"page")));
                async move { Ok::<_, Infallible>(response.unwrap()) }
            });
            let connection_task = tokio::task::spawn_local(connection);
            client
                .write_all(
                    b"GET /upgrade HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n\
                      GET /next HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let response = read_all(&mut client).await;
            within(connection_task).await.unwrap().unwrap();
            response
        })
        .await
}

// Requirement: RFC 9110 section 7.8. Only a 101 switches the protocol, also when the handler has
// prepared the switch before another part of the server replaced its response.
#[tokio::test]
async fn an_upgrade_starts_only_with_a_101() {
    for status in [200, 204, 403, 426, 502] {
        let responses = upgrade(status).await;
        assert!(
            responses.starts_with(&format!("HTTP/1.1 {status} ")),
            "{responses}"
        );
        assert!(!responses.contains("tunnel"), "{responses}");
        assert_eq!(responses.matches("HTTP/1.1 ").count(), 2, "{responses}");
        assert!(responses.ends_with("\r\n\r\npage"), "{responses}");
    }
    let response = upgrade(101).await;
    assert!(response.starts_with("HTTP/1.1 101 "), "{response}");
    assert!(response.ends_with("\r\n\r\ntunnel"), "{response}");
}

// Requirement: RFC 9110 section 7.8. A sender of `Upgrade` also sends the `upgrade` option, whatever
// else becomes of the connection.
#[tokio::test]
async fn an_upgrade_field_is_named_in_connection() {
    for (version, connection, expected) in [
        ("1.1", "keep-alive", "upgrade"),
        ("1.1", "close", "close, upgrade"),
        ("1.0", "keep-alive", "keep-alive, upgrade"),
        ("1.0", "close", "close, upgrade"),
    ] {
        LocalSet::new()
            .run_until(async {
                let (mut client, server) = tokio::io::duplex(1 << 16);
                let connection_task =
                    tokio::task::spawn_local(Http1::new(server, options()).handle(|_| async {
                        Response::builder()
                            .status(426)
                            .header("upgrade", "echo")
                            .body(Full::new(Bytes::from_static(b"page")))
                    }));
                let request =
                    format!("GET / HTTP/{version}\r\nHost: a\r\nConnection: {connection}\r\n\r\n");
                client.write_all(request.as_bytes()).await.unwrap();
                let response = read_until(&mut client, "page").await;
                assert!(
                    response.contains(&format!("\r\nconnection: {expected}\r\n")),
                    "{version} {connection}: {response}"
                );
                drop(client);
                within(connection_task).await.unwrap().unwrap();
            })
            .await;
    }
}
