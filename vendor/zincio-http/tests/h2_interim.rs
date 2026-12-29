//! Interim responses that come from somewhere else, such as a backend.

#![cfg(feature = "h2")]

use std::{future::poll_fn, io, time::Duration};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body_util::Empty;
use zincio_http::{Http2, Http2Options, HttpProtocol, Incoming, interim_responses};

// Requirement: interim responses come before the final one (RFC 9113 section 8.1), also if the
// handler answers at once, and without the fields that HTTP/2 does not have (section 8.2.2).
#[test]
fn interim_responses_come_before_the_final_one() {
    let scenario = async {
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let _server = zincio::spawn(Http2::new(server_io, Http2Options::default()).handle(
            |request: Request<Incoming>| async move {
                let client = interim_responses(&request).unwrap();
                for status in [102, 100, 104] {
                    let mut headers = HeaderMap::new();
                    headers.insert("connection", HeaderValue::from_static("a"));
                    headers.insert("b", HeaderValue::from_static("c"));
                    client.send(StatusCode::from_u16(status).unwrap(), headers);
                }
                Ok::<_, io::Error>(Response::new(Empty::<Bytes>::new()))
            },
        ));
        let (client, connection) = h2::client::handshake(client_io).await.unwrap();
        zincio::spawn_detached(async move {
            let _ended = connection.await;
        });
        let mut client = client.ready().await.unwrap();
        let request = Request::get("https://example.com/").body(()).unwrap();
        let (mut response, _) = client.send_request(request, true).unwrap();
        for status in [102, 104] {
            let interim = poll_fn(|cx| response.poll_informational(cx)).await;
            let interim = interim.unwrap().unwrap();
            assert_eq!(interim.status(), status);
            assert_eq!(interim.headers().len(), 1);
            assert!(interim.headers().contains_key("b"));
        }
        assert_eq!(response.await.unwrap().status(), 200);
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
