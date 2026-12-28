#![cfg(feature = "h1")]
//! Where a request ends, and what counts as the next one.

use std::cell::RefCell;
use std::convert::Infallible;
use std::rc::Rc;

use bytes::Bytes;
use http::{HeaderMap, Response};
use http_body_util::{BodyExt as _, Full};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::task::LocalSet;
use zincio_http::{Http1, Http1Options, HttpProtocol as _};

const NEXT: &str = "GET /next HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";

/// What the request handler got: the target, the body and the trailers.
type Handled = (String, Result<(Bytes, Option<HeaderMap>), std::io::Error>);

/// The result of one connection.
struct Served {
    handled: Vec<Handled>,
    responses: String,
    result: Result<(), std::io::Error>,
}

impl Served {
    fn statuses(&self) -> Vec<&str> {
        self.responses
            .split("HTTP/1.")
            .skip(1)
            .map(|response| &response[2..5])
            .collect()
    }

    fn targets(&self) -> Vec<&str> {
        self.handled
            .iter()
            .map(|(target, _)| target.as_str())
            .collect()
    }
}

/// Sends `parts`, each once the server has read the one before, and reads the responses until
/// the server closes the connection.
async fn serve(parts: &[&str]) -> Served {
    LocalSet::new()
        .run_until(async {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let handled = Rc::new(RefCell::new(Vec::new()));
            let handled_here = Rc::clone(&handled);
            let options = Http1Options::new().header_read_timeout(None);
            let connection = Http1::new(server, options).handle(move |request| {
                let handled = Rc::clone(&handled_here);
                async move {
                    let target = request.uri().to_string();
                    let body = request.into_body().collect().await.map(|body| {
                        let trailers = body.trailers().cloned();
                        (body.to_bytes(), trailers)
                    });
                    handled.borrow_mut().push((target, body));
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                }
            });
            let served = tokio::task::spawn_local(connection);
            for part in parts {
                // The server may have closed the connection already.
                let _refused = client.write_all(part.as_bytes()).await;
                for _ in 0..20 {
                    tokio::task::yield_now().await;
                }
            }
            let mut responses = String::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                client.read_to_string(&mut responses),
            )
            .await
            .expect("the server should close the connection")
            .unwrap();
            let result = served.await.unwrap();
            Served {
                handled: handled.take(),
                responses,
                result,
            }
        })
        .await
}

fn assert_refused(served: &Served, status: &str, request: &str) {
    assert_eq!(served.statuses(), [status], "{request:?}");
    assert!(
        served.responses.contains("\r\nconnection: close\r\n"),
        "{}",
        served.responses
    );
    assert_eq!(served.targets(), [""; 0], "{request:?}");
    assert!(served.result.is_err());
}

// Requirement: RFC 9112 sections 6.1 and 6.3. Nothing after a request without a clear end counts
// as a request.
#[tokio::test]
async fn a_request_without_a_clear_end_is_refused() {
    for (version, fields, status) in [
        ("1.1", "Content-Length: 38, 38", "400"),
        ("1.1", "Content-Length: 0\r\nContent-Length: 38", "400"),
        ("1.1", "Content-Length: 0\r\nContent-Length: 0", "400"),
        ("1.1", "Content-Length: 99999999999999999999", "400"),
        ("1.1", "Content-Length: +3", "400"),
        ("1.1", "Content-Length: -3", "400"),
        ("1.1", "Content-Length: 3x", "400"),
        ("1.1", "Content-Length: 0x3", "400"),
        ("1.1", "Content-Length:", "400"),
        ("1.0", "Content-Length: 3, 3", "400"),
        (
            "1.1",
            "Content-Length: 3\r\nTransfer-Encoding: chunked",
            "400",
        ),
        ("1.0", "Transfer-Encoding: chunked", "400"),
        ("1.1", "Transfer-Encoding: xchunked", "501"),
        ("1.1", "Transfer-Encoding: identity", "501"),
        ("1.1", "Transfer-Encoding: gzip, chunked", "501"),
        ("1.1", "Transfer-Encoding: chunked, gzip", "501"),
        ("1.1", "Transfer-Encoding: chunked, chunked", "501"),
        (
            "1.1",
            "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked",
            "501",
        ),
        ("1.1", "Transfer-Encoding:", "501"),
    ] {
        let request = format!(
            "POST / HTTP/{version}\r\nHost: a\r\nConnection: keep-alive\r\n{fields}\r\n\r\n{NEXT}"
        );
        assert_refused(&serve(&[&request]).await, status, &request);
    }
}

#[tokio::test]
async fn a_body_ends_where_its_header_fields_say() {
    for request in [
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 003\r\n\r\nabc",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: Chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
    ] {
        let served = serve(&[request, NEXT]).await;
        assert_eq!(served.statuses(), ["200", "200"], "{request:?}");
        assert_eq!(served.targets(), ["/", "/next"]);
        assert_eq!(served.handled[0].1.as_ref().unwrap().0, "abc");
    }
}

// Requirement: RFC 9112 section 3.2.
#[tokio::test]
async fn an_unclear_host_is_refused() {
    for (version, fields) in [
        ("1.1", "Accept: */*\r\n"),
        ("1.1", "Host: a\r\nHost: a\r\n"),
        ("1.1", "Host: a\r\nHost: b\r\n"),
        ("1.0", "Host: a\r\nHost: b\r\n"),
        ("1.1", "Host: a, b\r\n"),
        ("1.1", "Host: user@a\r\n"),
        ("1.0", "Host: a/b\r\n"),
        ("1.1", "Host: a:b\r\n"),
    ] {
        let request =
            format!("GET / HTTP/{version}\r\nConnection: keep-alive\r\n{fields}\r\n{NEXT}");
        assert_refused(&serve(&[&request]).await, "400", &request);
    }
    for request in [
        "GET / HTTP/1.0\r\n\r\n",
        "GET / HTTP/1.1\r\nHost:\r\nConnection: close\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: [::1]:80\r\nConnection: close\r\n\r\n",
    ] {
        assert_eq!(serve(&[request]).await.statuses(), ["200"], "{request:?}");
    }
}
