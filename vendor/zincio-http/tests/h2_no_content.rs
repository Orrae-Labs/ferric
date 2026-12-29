//! Responses that never have content, whatever body the handler gives them.

#![cfg(feature = "h2")]

use std::{io, time::Duration};

use bytes::Bytes;
use http::{Request, Response, StatusCode, header::CONTENT_LENGTH};
use http_body_util::Full;
use zincio_http::{Http2, Http2Options, HttpProtocol, Incoming};

// Requirement: the response to HEAD, a 204 and a 304 have no content (RFC 9110
// Section 6.4.1), so their header section ends the stream (RFC 9113 Section
// 8.1). A 204 has no `Content-Length` either, and the one of a 304 is that of
// the content that the client has (RFC 9110 Section 8.6).
#[test]
fn responses_without_content_end_with_their_header_section() {
    let scenario = async {
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let _server = zincio::spawn(Http2::new(server_io, Http2Options::default()).handle(
            |request: Request<Incoming>| async move {
                let headers = request.headers();
                let mut response = Response::new(Full::new(Bytes::from_static(b"hello")));
                *response.status_mut() =
                    StatusCode::from_bytes(headers["x-status"].as_bytes()).unwrap();
                if let Some(length) = headers.get("x-length") {
                    response
                        .headers_mut()
                        .insert(CONTENT_LENGTH, length.clone());
                }
                Ok::<_, io::Error>(response)
            },
        ));
        let (client, connection) = h2::client::handshake(client_io).await.unwrap();
        zincio::spawn_detached(async move {
            let _ended = connection.await;
        });
        let mut client = client.ready().await.unwrap();
        for (method, status, length, expected_length, has_content) in [
            ("GET", "200", None, Some("5"), true),
            ("HEAD", "200", None, Some("5"), false),
            ("HEAD", "200", Some("7"), Some("7"), false),
            ("GET", "204", None, None, false),
            ("GET", "204", Some("5"), None, false),
            ("GET", "304", None, None, false),
            ("GET", "304", Some("7"), Some("7"), false),
        ] {
            let case = format!("{method} {status} {length:?}");
            let mut request = Request::builder()
                .method(method)
                .uri("https://example.com/")
                .header("x-status", status);
            if let Some(length) = length {
                request = request.header("x-length", length);
            }
            let (response, _) = client
                .send_request(request.body(()).unwrap(), true)
                .unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status().as_str(), status, "{case}");
            let declared = response
                .headers()
                .get(CONTENT_LENGTH)
                .map(|length| length.to_str().unwrap());
            assert_eq!(declared, expected_length, "{case}");
            let mut body = response.into_body();
            assert_eq!(!body.is_end_stream(), has_content, "{case}");
            if has_content {
                assert_eq!(body.data().await.unwrap().unwrap(), "hello", "{case}");
            }
        }
    };
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async {
            zincio::time::timeout(Duration::from_secs(10), scenario)
                .await
                .unwrap();
        });
}
