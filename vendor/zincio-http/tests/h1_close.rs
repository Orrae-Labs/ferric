#![cfg(feature = "h1")]
//! Responses that come before the end of their request, and how a connection ends.

use std::convert::Infallible;
use std::io;
use std::time::Duration;

use bytes::Bytes;
use http::Response;
use http_body_util::Full;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::task::{JoinHandle, LocalSet};
use zincio_http::{Http1, Http1Options, HttpProtocol as _};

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
