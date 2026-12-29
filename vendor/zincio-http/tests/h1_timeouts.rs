#![cfg(feature = "h1")]
//! Clients that stop in the middle of a request or a response, or are slow.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a failed step must fail the test"
)]

use std::cell::Cell;
use std::convert::Infallible;
use std::io::{self, Read as _, Write as _};
use std::rc::Rc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use zincio_http::{Http1, Http1Options, HttpProtocol as _, send_early_hints};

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
                .expect("the connection should not hang");
        });
}

#[expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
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
            let connection_task = zincio::spawn(echo(server, options));
            let request = format!("POST / HTTP/1.1\r\nHost: a\r\n{rest}");
            client.write_all(request.as_bytes()).await.unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            let response = response.trim_start_matches("HTTP/1.1 100 Continue\r\n\r\n");
            assert!(response.starts_with("HTTP/1.1 408 "), "{response}");
            assert!(response.contains("connection: close\r\n"), "{response}");
            drop(client);
            let error = connection_task.await.unwrap_err();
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
            let connection_task = zincio::spawn(connection);
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                .await
                .unwrap();
            let error = connection_task.await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        });
    }
}

// Requirement: the write timeout holds for `100 Continue` and early hints too, which a client can
// ask for without ever reading. A response must not follow one that broke off.
#[test]
fn an_interim_response_that_nobody_reads_ends_the_connection() {
    for (has_early_hints, is_body_read) in [(false, true), (false, false), (true, false)] {
        run(async move {
            let (mut client, server) = tokio::io::duplex(8);
            let options = Http1Options::new()
                .write_timeout(Some(LIMIT))
                .enable_early_hints(true);
            let connection = Http1::new(server, options).handle(move |mut request| async move {
                if has_early_hints {
                    let mut hints = http::HeaderMap::new();
                    hints.insert("link", http::HeaderValue::from_static("</style.css>"));
                    let error = send_early_hints(&mut request, hints).await.unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                }
                if is_body_read {
                    request.into_body().collect().await?;
                }
                Ok::<_, io::Error>(Response::new(Full::new(Bytes::from_static(b"late"))))
            });
            let connection_task = zincio::spawn(connection);
            client
                .write_all(
                    b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\
                      Expect: 100-continue\r\n\r\n",
                )
                .await
                .unwrap();
            let start = Instant::now();
            let error = connection_task.await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(start.elapsed() < 2 * LIMIT, "{:?}", start.elapsed());
            let mut sent = Vec::new();
            client.read_to_end(&mut sent).await.unwrap();
            assert_eq!(sent, b"HTTP/1.1");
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

// Requirement: RFC 9112 section 9.6. The client gets the answer although it is still sending, and
// a client that never stops cannot keep the connection.
#[test]
fn a_client_that_is_still_sending_gets_the_answer() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let client = std::thread::spawn(move || {
        let mut stream = std::net::TcpStream::connect(address).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream
            .write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 900000\r\n\r\n")
            .unwrap();
        for _ in 0..8 {
            std::thread::sleep(Duration::from_millis(20));
            stream.write_all(&vec![b'x'; 100_000]).unwrap();
        }
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        let start = Instant::now();
        let mut endless = stream;
        while endless.write_all(b"x").is_ok() {
            assert!(start.elapsed() < TIMEOUT);
            std::thread::sleep(Duration::from_millis(10));
        }
        response
    });
    let (stream, _) = listener.accept().unwrap();
    run(async move {
        let stream = zincio::net::TcpStream::from_std(stream).unwrap();
        let options = Http1Options::new().close_timeout(Some(Duration::from_secs(2)));
        Http1::new(stream.into_poll().unwrap(), options)
            .handle(|_request| async {
                let mut response = Response::new(Full::new(Bytes::from_static(b"too large")));
                *response.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                Ok::<_, Infallible>(response)
            })
            .await
            .unwrap();
    });
    let response = client.join().unwrap();
    assert!(response.starts_with("HTTP/1.1 413 "), "{response}");
    assert!(response.ends_with("\r\n\r\ntoo large"), "{response}");
}

// Requirement: a task that keeps the body of a request does not keep the connection long after the
// response, however slowly the rest arrives.
#[test]
fn a_body_that_a_task_keeps_ends_with_the_connection() {
    for is_read in [false, true] {
        run(async move {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let options = Http1Options::new().close_timeout(Some(LIMIT));
            let (body_tx, body_rx) = tokio::sync::oneshot::channel();
            let body_tx = Rc::new(Cell::new(Some(body_tx)));
            let connection_task =
                zincio::spawn(Http1::new(server, options).handle(move |request| {
                    let sent = body_tx.take().unwrap().send(request.into_body());
                    async move {
                        assert!(sent.is_ok());
                        Ok::<_, io::Error>(Response::new(Full::new(Bytes::from("early"))))
                    }
                }));
            let head = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\n";
            client.write_all(head.as_bytes()).await.unwrap();
            let body = body_rx.await.unwrap();
            let start = Instant::now();
            let reader = zincio::spawn(async move {
                if !is_read {
                    zincio::time::sleep(6 * LIMIT).await;
                }
                body.collect().await.map(|_body| ())
            });
            while client.write_all(b"x").await.is_ok() {
                zincio::time::sleep(LIMIT / 10).await;
            }
            // The wait for the body, and the one for the client to stop
            assert!(start.elapsed() < 3 * LIMIT, "{:?}", start.elapsed());
            connection_task.await.unwrap();
            let error = reader.await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        });
    }
}

// Requirement: RFC 9112 section 9.2. Without a request, there is nothing to respond to.
#[test]
fn a_request_head_that_stops_is_refused_but_silence_is_not() {
    for (sent, expected) in [("", ""), ("GET / HT", "HTTP/1.1 408 ")] {
        run(async move {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let options = Http1Options::new().header_read_timeout(Some(LIMIT));
            zincio::spawn(echo(server, options));
            client.write_all(sent.as_bytes()).await.unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            assert!(response.starts_with(expected), "{sent:?}: {response}");
            assert_eq!(response.is_empty(), expected.is_empty(), "{response}");
        });
    }
}
