use std::time::Duration;

use h2::server::SendResponse;
use http_body_util::{BodyExt as _, StreamBody};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;

use super::*;
use crate::send_request::empty_body;

type Exchange = (Request<RecvStream>, SendResponse<Bytes>);

/// Runs `test` with a client and the requests that its backend gets. They end with the
/// connection.
fn with_backend<F>(test: impl FnOnce(Http2Client, mpsc::UnboundedReceiver<Exchange>) -> F + 'static)
where
    F: Future<Output = ()> + 'static,
{
    let (client, server) = tokio::io::duplex(1 << 16);
    let (accepted, exchanges) = mpsc::unbounded_channel();
    let backend = async move {
        let mut builder = h2::server::Builder::new();
        builder.enable_connect_protocol();
        let mut connection = builder.handshake(server).await.unwrap();
        while let Some(Ok(exchange)) = connection.accept().await {
            accepted.send(exchange).unwrap();
        }
    };
    let runtime = zincio::RuntimeBuilder::new().enable_timer(true).build();
    runtime.unwrap().block_on(async move {
        zincio::spawn_detached(backend);
        let (client, connection) = start(client).await.unwrap();
        zincio::spawn_detached(async move {
            let _ended = connection.await;
        });
        zincio::time::timeout(Duration::from_secs(10), test(client, exchanges))
            .await
            .unwrap();
    });
}

fn get() -> Request<ProxyBody> {
    let body = ProxyBody::with_length(empty_body(), None);
    Request::get("http://backend/").body(body).unwrap()
}

/// A POST with these frames, and then no end.
fn endless_post(frames: Vec<Frame<Bytes>>) -> Request<ProxyBody> {
    use futures_util::StreamExt as _;
    let frames = futures_util::stream::iter(frames.into_iter().map(Ok));
    let frames = frames.chain(futures_util::stream::pending());
    let body = ProxyBody::with_length(StreamBody::new(frames).boxed_unsync(), None);
    Request::post("http://backend/").body(body).unwrap()
}

fn answer(respond: &mut SendResponse<Bytes>, status: u16, is_whole: bool) -> SendStream<Bytes> {
    let response = Response::builder().status(status).body(()).unwrap();
    respond.send_response(response, is_whole).unwrap()
}

// Requirement: a connection ends with its client, but not before the last response.
#[test]
fn the_connection_ends_after_the_last_response() {
    with_backend(|mut client, mut exchanges| async move {
        let (response, mut stream) = tokio::join!(client.send_request(get()), async {
            let (_, mut respond) = exchanges.recv().await.unwrap();
            answer(&mut respond, 200, false)
        });
        drop(client);
        zincio::time::sleep(Duration::from_millis(20)).await;
        stream.send_data("late".into(), true).unwrap();
        let body = response.unwrap().into_body().collect().await.unwrap();
        assert_eq!(body.to_bytes(), "late");
        assert!(exchanges.recv().await.is_none());
    });
}

// Requirement: a request without a client any more is canceled, even while its body is sent
// (RFC 9113 section 8.7).
#[test]
fn a_request_that_is_given_up_is_canceled() {
    for has_body in [false, true] {
        with_backend(move |mut client, mut exchanges| async move {
            let request = if has_body {
                endless_post(vec![Frame::data("start".into())])
            } else {
                get()
            };
            let mut respond = tokio::select! {
                _response = client.send_request(request) => panic!("there is no response"),
                exchange = exchanges.recv() => exchange.unwrap().1,
            };
            let reset = std::future::poll_fn(|cx| respond.poll_reset(cx)).await;
            assert_eq!(reset.unwrap(), Reason::CANCEL, "{has_body}");
        });
    }
}

// Requirement: a body larger than every window arrives whole, with its trailers.
#[test]
fn a_body_and_its_trailers_arrive() {
    const PIECES: usize = 40;
    let trailers = || HeaderMap::from_iter([(header::ETAG, HeaderValue::from_static("x"))]);
    let piece = Bytes::from(vec![b'a'; 50_000]);
    let mut frames: Vec<_> = (0..PIECES).map(|_| Frame::data(piece.clone())).collect();
    frames.push(Frame::data(Bytes::new()));
    frames.push(Frame::trailers(trailers()));
    with_backend(move |mut client, mut exchanges| async move {
        let backend = async {
            let (request, mut respond) = exchanges.recv().await.unwrap();
            let mut body = request.into_body();
            let mut length = 0;
            while let Some(data) = body.data().await {
                let data = data.unwrap();
                length += data.len();
                body.flow_control().release_capacity(data.len()).unwrap();
            }
            assert_eq!(length, PIECES * 50_000);
            assert_eq!(body.trailers().await.unwrap(), Some(trailers()));
            answer(&mut respond, 204, true);
        };
        let (response, ()) = tokio::join!(client.send_request(endless_post(frames)), backend);
        let response = response.unwrap();
        assert_eq!(response.status(), 204);
        assert!(response.body().is_end_stream());
    });
}

// Requirement: a client can go on with its body after the response, until the backend wants no
// more of it (RFC 9113 section 8.1).
#[test]
fn a_backend_can_answer_before_the_end_of_the_body() {
    with_backend(|mut client, mut exchanges| async move {
        let request = endless_post(vec![Frame::data("start".into())]);
        let (response, (request, mut respond)) =
            tokio::join!(client.send_request(request), async {
                let (request, mut respond) = exchanges.recv().await.unwrap();
                answer(&mut respond, 200, true);
                (request, respond)
            });
        let body = response.unwrap().into_body();
        assert!(body.collect().await.unwrap().to_bytes().is_empty());
        respond.send_reset(Reason::NO_ERROR);
        drop((request, respond));
        // The connection is not held up by the body.
        drop(client);
        assert!(exchanges.recv().await.is_none());
    });
}

fn connect() -> Request<ProxyBody> {
    let mut request = get();
    *request.method_mut() = Method::CONNECT;
    let protocol = hyper::ext::Protocol::from_static("test");
    request.extensions_mut().insert(protocol);
    request
}

// Requirement: a tunnel carries bytes both ways and ends each way on its own. If it is given up,
// the backend gets an error instead of an end (RFC 8441 section 5).
#[test]
fn a_tunnel_ends_or_breaks_off() {
    for is_ended in [true, false] {
        with_backend(move |mut client, mut exchanges| async move {
            let (response, (request, mut up)) =
                tokio::join!(client.send_request(connect()), async {
                    let (request, mut respond) = exchanges.recv().await.unwrap();
                    (request, answer(&mut respond, 200, false))
                });
            let protocol = request.extensions().get::<h2::ext::Protocol>();
            assert_eq!(protocol.map(h2::ext::Protocol::as_str), Some("test"));
            let mut tunnel = response.unwrap().into_body().into_tunnel().unwrap();
            tunnel.write_all(b"ping").await.unwrap();
            let mut down = request.into_body();
            assert_eq!(down.data().await.unwrap().unwrap(), "ping");
            up.send_data("pong".into(), is_ended).unwrap();
            let mut received = [0; 4];
            tunnel.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"pong");
            if is_ended {
                assert_eq!(tunnel.read(&mut received).await.unwrap(), 0);
                tunnel.shutdown().await.unwrap();
                drop(tunnel);
                assert!(down.data().await.is_none_or(|end| end.unwrap().is_empty()));
            } else {
                drop(tunnel);
                let error = down.data().await.unwrap().unwrap_err();
                assert_eq!(error.reason(), Some(Reason::CANCEL));
            }
        });
    }
}

// Requirement: a tunnel that the backend resets does not look complete.
#[test]
fn a_reset_tunnel_is_an_error() {
    with_backend(|mut client, mut exchanges| async move {
        let (response, (_request, mut up)) = tokio::join!(client.send_request(connect()), async {
            let (request, mut respond) = exchanges.recv().await.unwrap();
            (request, answer(&mut respond, 200, false))
        });
        let mut tunnel = response.unwrap().into_body().into_tunnel().unwrap();
        up.send_reset(Reason::CANCEL);
        let error = tunnel.read(&mut [0]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    });
}

// Requirement: a refused CONNECT is a normal response.
#[test]
fn a_refused_tunnel_has_a_body() {
    with_backend(|mut client, mut exchanges| async move {
        let (response, request) = tokio::join!(client.send_request(connect()), async {
            let (request, mut respond) = exchanges.recv().await.unwrap();
            let mut stream = answer(&mut respond, 403, false);
            stream.send_data("no".into(), true).unwrap();
            request
        });
        let body = response.unwrap().into_body();
        assert_eq!(body.collect().await.unwrap().to_bytes(), "no");
        let mut request = request.into_body();
        assert!(
            request
                .data()
                .await
                .is_none_or(|end| end.unwrap().is_empty())
        );
    });
}
