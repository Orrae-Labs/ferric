#![cfg(feature = "h1")]
//! Clients that stop in the middle of a request or a response, or are slow.

use std::convert::Infallible;
use std::io;
use std::time::Duration;

use bytes::Bytes;
use http::Response;
use http_body_util::{BodyExt as _, Full};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use zincio_http::{Http1, Http1Options, HttpProtocol as _};

const LIMIT: Duration = Duration::from_millis(300);
const TIMEOUT: Duration = Duration::from_secs(10);

fn run(future: impl Future<Output = ()> + 'static) {
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async {
            zincio::time::timeout(TIMEOUT, future)
                .await
                .expect("the connection should not hang")
        })
}

fn echo(
    server: tokio::io::DuplexStream,
    options: Http1Options,
) -> impl Future<Output = io::Result<()>> {
    Http1::new(server, options).handle(|request| async {
        let body = request.into_body().collect().await?.to_bytes();
        Ok::<_, io::Error>(Response::new(Full::new(body)))
    })
}

#[test]
fn a_body_that_stops_arriving_is_refused() {
    for rest in [
        "Content-Length: 3\r\n\r\nab",
        "Transfer-Encoding: chunked\r\n\r\n3\r\nab",
        "Transfer-Encoding: chunked\r\n\r\n",
        "Content-Length: 3\r\nExpect: 100-continue\r\n\r\n",
    ] {
        run(async move {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let options = Http1Options::new().body_read_timeout(Some(LIMIT));
            let served = zincio::spawn(echo(server, options));
            let request = format!("POST / HTTP/1.1\r\nHost: a\r\n{rest}");
            client.write_all(request.as_bytes()).await.unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            let response = response.trim_start_matches("HTTP/1.1 100 Continue\r\n\r\n");
            assert!(response.starts_with("HTTP/1.1 408 "), "{response}");
            assert!(response.contains("connection: close\r\n"), "{response}");
            drop(client);
            let error = served.await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        });
    }
}

#[test]
fn a_slow_body_that_keeps_arriving_is_read() {
    run(async move {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let options = Http1Options::new().body_read_timeout(Some(LIMIT));
        zincio::spawn(echo(server, options));
        client
            .write_all(
                b"POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 6\r\n\r\n",
            )
            .await
            .unwrap();
        for byte in b"slowly" {
            zincio::time::sleep(LIMIT / 3).await;
            client.write_all(&[*byte]).await.unwrap();
        }
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.ends_with("\r\n\r\nslowly"), "{response}");
    });
}

// Requirement: long polling. No limit runs while the client waits for the handler.
#[test]
fn a_slow_handler_does_not_time_out() {
    for rest in [
        "Content-Length: 3\r\n\r\nabc",
        "Content-Length: 3\r\nExpect: 100-continue\r\n\r\n",
        "\r\n",
    ] {
        run(async move {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let options = Http1Options::new()
                .header_read_timeout(Some(LIMIT))
                .body_read_timeout(Some(LIMIT))
                .write_timeout(Some(LIMIT));
            let connection = Http1::new(server, options).handle(|_request| async {
                zincio::time::sleep(LIMIT * 3).await;
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"late"))))
            });
            zincio::spawn(connection);
            let request = format!("POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n{rest}");
            client.write_all(request.as_bytes()).await.unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            assert!(response.ends_with("\r\n\r\nlate"), "{response}");
        });
    }
}

#[test]
fn a_response_that_nobody_reads_ends_the_connection() {
    for vectored in [true, false] {
        run(async move {
            let (mut client, server) = tokio::io::duplex(1 << 10);
            let options = Http1Options::new()
                .write_timeout(Some(LIMIT))
                .enable_vectored_write(vectored);
            let connection = Http1::new(server, options).handle(|_request| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(vec![b'x'; 10_000]))))
            });
            let served = zincio::spawn(connection);
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                .await
                .unwrap();
            let error = served.await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        });
    }
}

#[test]
fn a_response_that_is_read_slowly_arrives() {
    run(async move {
        let (mut client, server) = tokio::io::duplex(1 << 10);
        let options = Http1Options::new().write_timeout(Some(LIMIT));
        let connection = Http1::new(server, options).handle(|_request| async {
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(vec![b'x'; 8 << 10]))))
        });
        zincio::spawn(connection);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        while client.read_buf(&mut response).await.unwrap() > 0 {
            zincio::time::sleep(LIMIT / 3).await;
        }
        assert!(response.ends_with(&[b'x'; 8 << 10]));
    });
}
