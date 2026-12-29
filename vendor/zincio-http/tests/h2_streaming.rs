//! Requests and responses that stream in both directions at the same time.

#![cfg(feature = "h2")]
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a failed step must fail the test"
)]

use std::{io, time::Duration};

use bytes::Bytes;
use http::{HeaderMap, Request, Response};
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};
use zincio_http::{Http2, Http2Options, HttpProtocol, Incoming};

fn run(test: impl Future<Output = ()> + 'static) {
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(test);
}

#[expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    zincio::time::timeout(Duration::from_secs(5), future)
        .await
        .unwrap_or_else(|_| panic!("timed out: {what}"))
}

/// Like a bidirectional gRPC call: the response head comes before the first
/// message in either direction, each message is echoed, trailers end it.
#[test]
fn a_bidirectional_stream_starts_with_the_response_head() {
    run(async {
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let _server = zincio::spawn(Http2::new(server_io, Http2Options::default()).handle(
            |request: Request<Incoming>| async move {
                let frames =
                    futures_util::stream::unfold(Some(request.into_body()), |body| async move {
                        let mut body = body?;
                        let frame = match body.frame().await {
                            Some(Ok(frame)) => frame,
                            Some(Err(error)) => return Some((Err(error), None)),
                            None => {
                                let trailers = HeaderMap::from_iter([(
                                    http::HeaderName::from_static("grpc-status"),
                                    http::HeaderValue::from_static("0"),
                                )]);
                                return Some((Ok(Frame::trailers(trailers)), None));
                            }
                        };
                        Some((Ok(frame), Some(body)))
                    });
                Ok::<_, io::Error>(Response::new(StreamBody::new(Box::pin(frames))))
            },
        ));
        let (client, connection) = h2::client::handshake(client_io).await.unwrap();
        zincio::spawn_detached(async move {
            let _ended = connection.await;
        });
        let mut client = client.ready().await.unwrap();
        let request = Request::post("https://example.com/service/Method")
            .body(())
            .unwrap();
        let (response, mut outgoing) = client.send_request(request, false).unwrap();
        let response = within("the head", response).await.unwrap();
        assert_eq!(response.status(), 200);
        let mut incoming = response.into_body();
        for message in ["one", "two", "three"] {
            outgoing
                .send_data(Bytes::from_static(message.as_bytes()), false)
                .unwrap();
            let echoed = within(message, incoming.data()).await.unwrap().unwrap();
            assert_eq!(echoed, message);
        }
        outgoing.send_data(Bytes::new(), true).unwrap();
        assert!(within("the end", incoming.data()).await.is_none());
        let trailers = within("the trailers", incoming.trailers()).await.unwrap();
        assert_eq!(trailers.unwrap().get("grpc-status").unwrap(), "0");
    });
}
