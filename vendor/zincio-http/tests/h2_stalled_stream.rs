//! A response that waits for the flow-control window of the client does so for a limited
//! time, as it keeps what the handler has open (RFC 9113 Section 10.5).

#![cfg(feature = "h2")]
#![expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
#![expect(clippy::unwrap_used, reason = "a failed step must fail the test")]

use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use tokio::io::AsyncWriteExt as _;
use zincio_http::{Http2, Http2Options, HttpProtocol, Incoming};

const TIMEOUT: Duration = Duration::from_millis(400);
/// More than the windows of a stream.
const LARGE: usize = 200_000;

type Body = http_body_util::combinators::UnsyncBoxBody<Bytes, std::io::Error>;

fn large() -> Body {
    Full::new(Bytes::from(vec![0; LARGE]))
        .map_err(|never| match never {})
        .boxed_unsync()
}

async fn handle(mut request: Request<Incoming>) -> std::io::Result<Response<Body>> {
    if request.method() == Method::CONNECT {
        let status = if request.uri().path() == "/refused" {
            StatusCode::FORBIDDEN
        } else {
            let upgrade = zincio_http::prepare_upgrade(&mut request);
            zincio::spawn(async move {
                let mut upgraded = upgrade.unwrap().await.unwrap();
                upgraded.write_all(&vec![0; LARGE]).await.unwrap();
                upgraded.shutdown().await.unwrap();
            });
            let empty = Empty::new().map_err(|never| match never {}).boxed_unsync();
            return Ok(Response::builder().status(101).body(empty).unwrap());
        };
        return Ok(Response::builder().status(status).body(large()).unwrap());
    }
    if request.uri().path() == "/late" {
        zincio::time::sleep(TIMEOUT * 3).await;
    }
    Ok(Response::new(large()))
}

/// Takes the whole body, with a pause after each frame.
async fn read(response: Response<h2::RecvStream>, pause: Duration) -> Result<usize, h2::Error> {
    let mut body = response.into_body();
    let mut total = 0;
    while let Some(data) = body.data().await {
        let length = data?.len();
        total += length;
        zincio::time::sleep(pause).await;
        body.flow_control().release_capacity(length)?;
    }
    Ok(total)
}

// Requirement: a client that opens no window for the timeout loses that stream only, with
// CANCEL. A slow client, a handler that has nothing to send, and a tunnel don't end.
#[test]
fn a_response_that_the_client_does_not_take_is_cancelled() {
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async {
            let (client_io, server_io) = tokio::io::duplex(1 << 16);
            let options = Http2Options::default()
                .enable_connect_protocol(true)
                .stream_write_timeout(Some(TIMEOUT));
            let _server = zincio::spawn(Http2::new(server_io, options).handle(handle));
            let (client, connection) = h2::client::Builder::new()
                .initial_connection_window_size(1 << 24)
                .handshake::<_, Bytes>(client_io)
                .await
                .unwrap();
            zincio::spawn(async move {
                let _ended = connection.await;
            });
            let mut client = client.ready().await.unwrap();
            while !client.is_extended_connect_protocol_enabled() {
                zincio::time::sleep(Duration::from_millis(5)).await;
            }
            let mut send = |method: Method, path: &str| {
                let connect = method == Method::CONNECT;
                let mut request = Request::builder()
                    .method(method)
                    .uri(format!("https://example.com{path}"))
                    .body(())
                    .unwrap();
                if connect {
                    let protocol = h2::ext::Protocol::from_static("websocket");
                    request.extensions_mut().insert(protocol);
                }
                client.send_request(request, !connect).unwrap()
            };
            let (stalled, _) = send(Method::GET, "/");
            let (late, _) = send(Method::GET, "/late");
            let (refused, _refused_up) = send(Method::CONNECT, "/refused");
            let (tunnel, _tunnel_up) = send(Method::CONNECT, "/tunnel");
            let (slow, _) = send(Method::GET, "/slow");

            let stalled = stalled.await.unwrap();
            let refused = refused.await.unwrap();
            let tunnel = tunnel.await.unwrap();
            // Longer than the timeout in total.
            let slow = read(slow.await.unwrap(), TIMEOUT / 5).await;
            assert_eq!(slow.unwrap(), LARGE);
            let late = read(late.await.unwrap(), Duration::ZERO).await;
            assert_eq!(late.unwrap(), LARGE);

            for response in [stalled, refused] {
                let error = read(response, Duration::ZERO).await.unwrap_err();
                assert_eq!(error.reason(), Some(h2::Reason::CANCEL));
            }
            assert_eq!(read(tunnel, Duration::ZERO).await.unwrap(), LARGE);
        });
}
