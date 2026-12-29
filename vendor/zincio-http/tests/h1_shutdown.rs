#![cfg(feature = "h1")]
//! What a client gets when the server stops while its connection is open.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a failed step must fail the test"
)]

use std::convert::Infallible;
use std::time::Duration;

use bytes::Bytes;
use http::Response;
use http_body_util::Full;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::task::{JoinHandle, LocalSet};
use tokio_util::sync::CancellationToken;
use zincio_http::{Http1, Http1Options, HttpProtocol as _};

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";

type Served = JoinHandle<Result<(), std::io::Error>>;

/// Serves one connection; `during_request` runs while a request is handled.
fn serve(
    stop: &CancellationToken,
    during_request: impl Fn() + Clone + 'static,
) -> (DuplexStream, Served) {
    let (client, server) = tokio::io::duplex(4096);
    let options = Http1Options::new().without_timeouts();
    let connection = Http1::new(server, options).graceful_shutdown_token(stop.clone());
    let connection_task = tokio::task::spawn_local(connection.handle(move |_request| {
        let during_request = during_request.clone();
        async move {
            during_request();
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"served"))))
        }
    }));
    (client, connection_task)
}

async fn within<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .expect("the connection should not hang")
}

/// Reads until the server closes the connection.
async fn read_all(client: &mut DuplexStream) -> String {
    let mut text = String::new();
    within(client.read_to_string(&mut text)).await.unwrap();
    text
}

async fn read_one_response(client: &mut DuplexStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"served") {
        assert_ne!(within(client.read_buf(&mut bytes)).await.unwrap(), 0);
    }
    String::from_utf8(bytes).unwrap()
}

fn assert_served_and_closed(response: &str) {
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("connection: close\r\n"), "{response}");
    assert!(response.ends_with("served"), "{response}");
}

#[tokio::test]
async fn the_response_in_progress_announces_the_close() {
    LocalSet::new()
        .run_until(async {
            let stop = CancellationToken::new();
            let in_handler = stop.clone();
            let (mut client, served) = serve(&stop, move || in_handler.cancel());
            client.write_all(REQUEST).await.unwrap();
            assert_served_and_closed(&read_all(&mut client).await);
            within(served).await.unwrap().unwrap();
        })
        .await;
}

#[tokio::test]
async fn a_request_that_has_arrived_is_answered() {
    LocalSet::new()
        .run_until(async {
            let stop = CancellationToken::new();
            let (mut client, served) = serve(&stop, || ());
            client.write_all(REQUEST).await.unwrap();
            let first = read_one_response(&mut client).await;
            assert!(!first.contains("connection: close"), "{first}");
            // The server task does not run between these two lines.
            client.write_all(REQUEST).await.unwrap();
            stop.cancel();
            assert_served_and_closed(&read_all(&mut client).await);
            within(served).await.unwrap().unwrap();
        })
        .await;
}

#[tokio::test]
async fn a_request_that_has_begun_to_arrive_is_answered() {
    LocalSet::new()
        .run_until(async {
            let stop = CancellationToken::new();
            let (mut client, served) = serve(&stop, || ());
            let (begin, rest) = REQUEST.split_at(20);
            client.write_all(begin).await.unwrap();
            stop.cancel();
            // The server sees the shutdown before the rest arrives.
            tokio::time::sleep(Duration::from_millis(50)).await;
            client.write_all(rest).await.unwrap();
            assert_served_and_closed(&read_all(&mut client).await);
            within(served).await.unwrap().unwrap();
        })
        .await;
}

#[tokio::test]
async fn an_idle_connection_ends_without_a_header_timeout() {
    LocalSet::new()
        .run_until(async {
            let stop = CancellationToken::new();
            let (mut client, served) = serve(&stop, || ());
            client.write_all(REQUEST).await.unwrap();
            read_one_response(&mut client).await;
            stop.cancel();
            assert_eq!(read_all(&mut client).await, "");
            within(served).await.unwrap().unwrap();
        })
        .await;
}

// Requirement: RFC 9112 section 9.6. The end of a connection is announced with the last response,
// whoever decides on it.
#[tokio::test]
async fn every_decided_close_is_announced() {
    for version in ["1.0", "1.1"] {
        for handler_closes in [false, true] {
            LocalSet::new()
                .run_until(async {
                    let stop = CancellationToken::new();
                    let in_handler = stop.clone();
                    let (mut client, server) = tokio::io::duplex(4096);
                    let options = Http1Options::new().without_timeouts();
                    let connection =
                        Http1::new(server, options).graceful_shutdown_token(stop.clone());
                    let connection_task =
                        tokio::task::spawn_local(connection.handle(move |_request| {
                            let mut response =
                                Response::new(Full::new(Bytes::from_static(b"served")));
                            if handler_closes {
                                let headers = response.headers_mut();
                                headers.insert("connection", "x-hop, Close".parse().unwrap());
                            } else {
                                in_handler.cancel();
                            }
                            async { Ok::<_, Infallible>(response) }
                        }));
                    let request = format!(
                        "GET / HTTP/{version}\r\nHost: a\r\nConnection: keep-alive\r\n\r\n"
                    );
                    client
                        .write_all(request.repeat(2).as_bytes())
                        .await
                        .unwrap();
                    let responses = read_all(&mut client).await;
                    assert_eq!(responses.matches("served").count(), 1, "{responses}");
                    let connection = responses
                        .lines()
                        .find(|line| line.starts_with("connection"));
                    assert_eq!(connection, Some("connection: close"), "{responses}");
                    within(connection_task).await.unwrap().unwrap();
                })
                .await;
        }
    }
}

// Requirement: a client can still use its idle connection when only the next response is to be the
// last one.
#[tokio::test]
async fn an_idle_connection_can_have_one_last_request() {
    LocalSet::new()
        .run_until(async {
            let last = CancellationToken::new();
            let (mut client, server) = tokio::io::duplex(4096);
            let options = Http1Options::new().without_timeouts();
            let connection = Http1::new(server, options).last_response_token(last.clone());
            let connection_task = tokio::task::spawn_local(connection.handle(|_request| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"served"))))
            }));
            client.write_all(REQUEST).await.unwrap();
            let first = read_one_response(&mut client).await;
            assert!(!first.contains("connection: close"), "{first}");
            last.cancel();
            tokio::time::sleep(Duration::from_millis(50)).await;
            client.write_all(&REQUEST.repeat(2)).await.unwrap();
            assert_served_and_closed(&read_all(&mut client).await);
            within(connection_task).await.unwrap().unwrap();
        })
        .await;
}
