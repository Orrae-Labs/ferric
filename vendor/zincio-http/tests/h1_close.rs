#![cfg(feature = "h1")]
//! Responses that come before the end of their request, and how a connection ends.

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
use zincio_http::{Http1, Http1Options, HttpProtocol as _, Incoming};

const TIMEOUT: Duration = Duration::from_secs(10);

fn options() -> Http1Options {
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
                    "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 2\r\n\r\nok",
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
            let served = tokio::task::spawn_local(connection);
            client
                .write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\n\r\nabc")
                .await
                .unwrap();
            let start = read_until(&mut client, "\r\n\r\n3\r\nabc\r\n").await;
            assert!(start.contains("connection: close\r\n"), "{start}");
            client.write_all(b"def").await.unwrap();
            assert_eq!(read_all(&mut client).await, "3\r\ndef\r\n0\r\n\r\n");
            within(served).await.unwrap().unwrap();
        })
        .await;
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
                let served = tokio::task::spawn_local(connection);
                client.write_all(request.as_bytes()).await.unwrap();
                let _response = read_all(&mut client).await;
                let result = within(served).await.unwrap();
                assert_eq!(shutdowns.get(), expected, "{request:?}: {result:?}");
            })
            .await;
    }
}
