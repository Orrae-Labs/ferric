//! Request bodies and flow control: a handler that does not read holds back
//! its own stream only, and only as much of it as the window allows (RFC 9113
//! Sections 5.2 and 6.9).

#![cfg(feature = "h2")]
#![expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a failed step must fail the test"
)]

use std::{cell::RefCell, io, rc::Rc, time::Duration};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use tokio_util::sync::CancellationToken;
use zincio_http::{Http2, Http2Options, HttpProtocol, Incoming};

const STREAM_WINDOW: usize = 256 * 1024;
const CONNECTION_WINDOW: usize = 16 * STREAM_WINDOW;

fn run(test: impl Future<Output = ()> + 'static) {
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(test);
}

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    zincio::time::timeout(Duration::from_secs(20), future)
        .await
        .unwrap_or_else(|_| panic!("timed out: {what}"))
}

/// The handler: `/stall` waits for `release` before it reads its body, `/early`
/// answers without reading it, anything else reads it at once. The response is
/// the body, or the error that the body ended with.
async fn echo(
    request: Request<Incoming>,
    release: CancellationToken,
) -> Result<Response<Full<Bytes>>, io::Error> {
    match request.uri().path() {
        "/stall" => release.cancelled().await,
        "/early" => return Ok(Response::new(Full::new(Bytes::from_static(b"early")))),
        _ => {}
    }
    let body = request.into_body().collect().await?.to_bytes();
    Ok(Response::new(Full::new(body)))
}

async fn connect(options: Http2Options) -> (h2::client::SendRequest<Bytes>, CancellationToken) {
    let (client_io, server_io) = tokio::io::duplex(1 << 16);
    let release = CancellationToken::new();
    let _server = zincio::spawn(Http2::new(server_io, options).handle({
        let release = release.clone();
        move |request| echo(request, release.clone())
    }));
    let (client, connection) = h2::client::Builder::new()
        .initial_window_size(1 << 24)
        .initial_connection_window_size(1 << 24)
        .handshake(client_io)
        .await
        .unwrap();
    zincio::spawn_detached(async move {
        let _ended = connection.await;
    });
    let client = client.ready().await.unwrap();
    (client, release)
}

fn post(
    client: &mut h2::client::SendRequest<Bytes>,
    path: &str,
) -> (h2::client::ResponseFuture, h2::SendStream<Bytes>) {
    let request = Request::post(format!("https://example.com{path}"))
        .body(())
        .unwrap();
    client.send_request(request, false).unwrap()
}

/// Sends as much of `data` as the windows allow. Returns once all is sent, or
/// when no credit comes for a while.
async fn send_what_fits(stream: &mut h2::SendStream<Bytes>, mut data: Bytes) -> usize {
    let mut sent = 0;
    while !data.is_empty() {
        stream.reserve_capacity(data.len());
        let capacity = zincio::time::timeout(
            Duration::from_millis(300),
            std::future::poll_fn(|cx| stream.poll_capacity(cx)),
        )
        .await;
        let Ok(Some(Ok(capacity))) = capacity else {
            break;
        };
        let chunk = data.split_to(capacity.min(data.len()));
        sent += chunk.len();
        stream.send_data(chunk, data.is_empty()).unwrap();
    }
    sent
}

async fn body_of(response: h2::client::ResponseFuture) -> Vec<u8> {
    let mut body = response.await.unwrap().into_body();
    let mut received = Vec::new();
    while let Some(data) = body.data().await {
        let data = data.unwrap();
        body.flow_control().release_capacity(data.len()).unwrap();
        received.extend_from_slice(&data);
    }
    received
}

fn pattern(length: usize) -> Bytes {
    (0..length)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect::<Vec<_>>()
        .into()
}

#[test]
fn a_stalled_handler_holds_one_window_and_no_other_stream() {
    run(async {
        let (mut client, release) = connect(Http2Options::default()).await;
        let data = pattern(3 * STREAM_WINDOW);
        let (stalled, mut stalled_body) = post(&mut client, "/stall");
        let sent = send_what_fits(&mut stalled_body, data.clone()).await;
        assert_eq!(
            sent, STREAM_WINDOW,
            "what a handler that does not read gets"
        );

        // Others go on, with uploads larger than either window.
        let upload = pattern(3 * CONNECTION_WINDOW);
        let (response, mut body) = post(&mut client, "/");
        let sent = within("another upload", send_what_fits(&mut body, upload.clone())).await;
        assert_eq!(sent, upload.len());
        let echoed = within("another response", body_of(response)).await;
        assert!(echoed == upload, "the body arrived whole and in order");

        // The stalled one resumes once its handler reads.
        release.cancel();
        let rest = data.slice(STREAM_WINDOW..);
        assert_eq!(
            within("the rest", send_what_fits(&mut stalled_body, rest)).await,
            2 * STREAM_WINDOW
        );
        assert!(within("the stalled response", body_of(stalled)).await == data);
    });
}

#[test]
fn all_streams_together_hold_one_connection_window() {
    run(async {
        let (mut client, release) = connect(Http2Options::default()).await;
        let mut streams = Vec::new();
        let mut held = 0;
        let data = pattern(2 * STREAM_WINDOW);
        for _ in 0..15 {
            let (response, mut body) = post(&mut client, "/stall");
            held += send_what_fits(&mut body, data.clone()).await;
            streams.push((response, body));
        }
        assert_eq!(held, 15 * STREAM_WINDOW);
        // They leave room for one more upload.
        let (response, mut body) = post(&mut client, "/");
        let sent = within("a 16th upload", send_what_fits(&mut body, data.clone())).await;
        assert_eq!(sent, data.len());
        assert!(within("its response", body_of(response)).await == data);

        // However many there are, they hold no more than that.
        for _ in 0..30 {
            let (response, mut body) = post(&mut client, "/stall");
            body.reserve_capacity(data.len());
            streams.push((response, body));
        }
        // Credit that is still owed comes once the window is used up.
        for _ in 0..3 {
            zincio::time::sleep(Duration::from_millis(200)).await;
            for (_, body) in &mut streams[15..] {
                let capacity = body.capacity();
                if capacity > 0 {
                    body.send_data(data.slice(..capacity), false).unwrap();
                    held += capacity;
                }
            }
        }
        assert_eq!(held, CONNECTION_WINDOW);
        // A stream without a body needs no window.
        let get = Request::get("https://example.com/").body(()).unwrap();
        let (response, _) = client.send_request(get, true).unwrap();
        assert_eq!(within("a GET", body_of(response)).await, []);

        // Streams that end give back what nobody read.
        drop(streams);
        release.cancel();
        let upload = pattern(2 * CONNECTION_WINDOW);
        let (response, mut body) = post(&mut client, "/");
        assert_eq!(
            within(
                "an upload after them",
                send_what_fits(&mut body, upload.clone())
            )
            .await,
            upload.len()
        );
        assert!(within("its response", body_of(response)).await == upload);
    });
}

#[test]
fn the_window_options_are_the_limits() {
    run(async {
        let options = Http2Options::default()
            .initial_stream_window_size(1000)
            .initial_connection_window_size(70_000);
        let (mut client, release) = connect(options).await;
        // The client learns our SETTINGS before it sends its first body.
        let get = Request::get("https://example.com/").body(()).unwrap();
        let (response, _) = client.send_request(get, true).unwrap();
        within("a GET", body_of(response)).await;

        let data = pattern(100_000);
        let (response, mut body) = post(&mut client, "/stall");
        let sent = send_what_fits(&mut body, data.clone()).await;
        assert_eq!(sent, 1000);
        release.cancel();
        let rest = data.slice(1000..);
        assert_eq!(
            within("the rest", send_what_fits(&mut body, rest)).await,
            99_000
        );
        assert!(within("the response", body_of(response)).await == data);
    });
}

#[test]
fn a_body_that_the_client_cuts_off_is_an_error() {
    // A handler that passed the body to another task must not take what
    // arrived for the whole body.
    run(async {
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let ended = Rc::new(RefCell::new(None));
        let done = CancellationToken::new();
        let _server = zincio::spawn(Http2::new(server_io, Http2Options::default()).handle({
            let (ended, done) = (ended.clone(), done.clone());
            move |request: Request<Incoming>| {
                let (ended, done) = (ended.clone(), done.clone());
                zincio::spawn_detached(async move {
                    let result = request.into_body().collect().await;
                    *ended.borrow_mut() = Some(result.map(http_body_util::Collected::to_bytes));
                    done.cancel();
                });
                std::future::pending::<Result<Response<Full<Bytes>>, io::Error>>()
            }
        }));
        let (client, connection) = h2::client::handshake(client_io).await.unwrap();
        zincio::spawn_detached(async move {
            let _ended = connection.await;
        });
        let mut client = client.ready().await.unwrap();
        let (_response, mut body) = post(&mut client, "/");
        body.send_data(Bytes::from_static(b"half"), false).unwrap();
        zincio::time::sleep(Duration::from_millis(50)).await;
        body.send_reset(h2::Reason::CANCEL);
        within("the end of the body", done.cancelled()).await;
        let ended = ended.borrow_mut().take().unwrap();
        assert_eq!(
            ended.expect_err("cut off").kind(),
            io::ErrorKind::ConnectionReset
        );
    });
}

/// Sends `data` until the server asks to stop, and returns its reason.
async fn send_until_reset(stream: &mut h2::SendStream<Bytes>, data: Bytes) -> Option<h2::Reason> {
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(reason) = stream.poll_reset(cx) {
            return std::task::Poll::Ready(reason.ok());
        }
        stream.reserve_capacity(data.len());
        if let std::task::Poll::Ready(Some(Ok(capacity))) = stream.poll_capacity(cx) {
            let chunk = data.slice(..capacity.min(data.len()));
            if stream.send_data(chunk, false).is_ok() {
                cx.waker().wake_by_ref();
            }
        }
        std::task::Poll::Pending
    })
    .await
}

#[test]
fn an_early_response_arrives_and_ends_the_upload() {
    // RFC 9113 Section 8.1: a server that responds before the request is
    // complete may ask the client to stop with NO_ERROR.
    run(async {
        let (mut client, _release) = connect(Http2Options::default()).await;
        for round in 0..20 {
            let (response, mut body) = post(&mut client, "/early");
            let reason = within("the reset", send_until_reset(&mut body, pattern(50_000))).await;
            assert_eq!(reason, Some(h2::Reason::NO_ERROR), "{round}");
            assert_eq!(within("the response", body_of(response)).await, b"early");
        }
        // The connection still has all of its window.
        let upload = pattern(2 * CONNECTION_WINDOW);
        let (response, mut body) = post(&mut client, "/");
        let sent = within("an upload", send_what_fits(&mut body, upload.clone())).await;
        assert_eq!(sent, upload.len());
        assert!(within("its response", body_of(response)).await == upload);
    });
}
