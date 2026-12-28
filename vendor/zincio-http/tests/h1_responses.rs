#![cfg(feature = "h1")]
//! How a response shows where it ends.

use std::convert::Infallible;
use std::time::Duration;

use bytes::Bytes;
use http::Response;
use http_body_util::Full;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use zincio_http::{Http1, Http1Options, HttpProtocol as _};

const TIMEOUT: Duration = Duration::from_secs(10);

/// Sends `requests`, answers each with a clone of `response`, and returns everything the client
/// got.
async fn exchange(requests: &str, response: Response<Full<Bytes>>) -> String {
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let options = Http1Options::new()
        .without_timeouts()
        .send_date_header(false);
    let connection = Http1::new(server, options).handle(move |_request| {
        let response = response.clone();
        async { Ok::<_, Infallible>(response) }
    });
    let client = async {
        client.write_all(requests.as_bytes()).await.unwrap();
        let mut text = String::new();
        client.read_to_string(&mut text).await.unwrap();
        text
    };
    let (text, served) = tokio::time::timeout(TIMEOUT, async { tokio::join!(client, connection) })
        .await
        .expect("the connection should not hang");
    served.unwrap();
    text
}

// Requirement: RFC 9110 sections 8.6, 15.2, 15.3.5 and 15.4.5, RFC 9112 sections 6.1 and 6.3.
// These responses end with their head. Only a 304 may say how long the body would be, and only the
// handler knows that.
#[tokio::test]
async fn a_status_without_a_body_ends_with_its_head() {
    const REQUESTS: &str = "GET / HTTP/1.1\r\nHost: a\r\n\r\n\
                            GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    for (status, line) in [
        (103, "103 Early Hints"),
        (204, "204 No Content"),
        (304, "304 Not Modified"),
    ] {
        for (field, body, kept) in [
            (None, "", ""),
            (None, "body", ""),
            (
                Some(("content-length", "4")),
                "body",
                "content-length: 4\r\n",
            ),
            (Some(("transfer-encoding", "chunked")), "body", ""),
        ] {
            let mut response = Response::builder().status(status);
            if let Some((name, value)) = field {
                response = response.header(name, value);
            }
            let response = response.body(Full::new(Bytes::from(body))).unwrap();
            let kept = if status == 304 { kept } else { "" };
            assert_eq!(
                exchange(REQUESTS, response).await,
                format!(
                    "HTTP/1.1 {line}\r\n{kept}\r\nHTTP/1.1 {line}\r\n{kept}connection: close\r\n\r\n"
                ),
                "{status} {field:?} {body:?}"
            );
        }
    }
}
