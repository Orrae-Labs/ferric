//! Responses that a client asks for and does not read: how much of them the
//! server takes from its handlers, and that they do not stop the others (RFC
//! 9113 Sections 5.2 and 10.5).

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

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use futures_util::StreamExt;
use http::{Method, Request, Response};
use http_body::Frame;
use http_body_util::{BodyExt, Empty, StreamBody, combinators::UnsyncBoxBody};
use tokio::io::AsyncWriteExt;
use zincio_http::{Http2, Http2Options, HttpProtocol, Incoming};

const CHUNK: usize = 64 * 1024;
/// What a handler sends.
const LENGTH: usize = 128 * CHUNK;
/// The window of the client for each of its streams.
const CLIENT_WINDOW: usize = 65_535;
const STREAM_LIMIT: usize = 256 * 1024;
const CONNECTION_LIMIT: usize = 4 * 1024 * 1024;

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

/// Answers with `LENGTH` octets, as a body or through a tunnel, and counts in
/// `taken` what the connection has taken of them.
#[expect(
    clippy::unused_async,
    reason = "the server takes a handler that returns a future"
)]
async fn handle(
    mut request: Request<Incoming>,
    taken: Arc<AtomicUsize>,
) -> io::Result<Response<UnsyncBoxBody<Bytes, io::Error>>> {
    if request.method() == Method::CONNECT {
        let upgrade = zincio_http::prepare_upgrade(&mut request).unwrap();
        zincio::spawn_detached(async move {
            let mut tunnel = upgrade.await.unwrap();
            for _ in 0..LENGTH / CHUNK {
                tunnel.write_all(&vec![0; CHUNK]).await.unwrap();
                taken.fetch_add(CHUNK, Ordering::Relaxed);
            }
            tunnel.shutdown().await.unwrap();
        });
        let empty = Empty::new().map_err(|never| match never {});
        return Ok(Response::new(empty.boxed_unsync()));
    }
    let chunks = futures_util::stream::iter(0..LENGTH / CHUNK).map(move |_| {
        taken.fetch_add(CHUNK, Ordering::Relaxed);
        Ok(Frame::data(Bytes::from(vec![0; CHUNK])))
    });
    Ok(Response::new(StreamBody::new(chunks).boxed_unsync()))
}

type Client = h2::client::SendRequest<Bytes>;

async fn connect() -> (Client, Arc<AtomicUsize>) {
    let (client_io, server_io) = tokio::io::duplex(1 << 16);
    let taken = Arc::new(AtomicUsize::new(0));
    let _server = zincio::spawn(Http2::new(server_io, Http2Options::default()).handle({
        let taken = Arc::clone(&taken);
        move |request| handle(request, Arc::clone(&taken))
    }));
    let (client, connection) = h2::client::Builder::new()
        .initial_window_size(u32::try_from(CLIENT_WINDOW).unwrap())
        .initial_connection_window_size(1 << 30)
        .handshake(client_io)
        .await
        .unwrap();
    zincio::spawn_detached(async move {
        let _ended = connection.await;
    });
    (client.ready().await.unwrap(), taken)
}

/// The response, and the sending side, whose drop would reset a tunnel.
async fn send(
    client: &mut Client,
    method: Method,
) -> (Response<h2::RecvStream>, h2::SendStream<Bytes>) {
    let uri = if method == Method::CONNECT {
        "example.com:80"
    } else {
        "https://example.com/"
    };
    let end = method != Method::CONNECT;
    let request = Request::builder().method(method).uri(uri).body(()).unwrap();
    let (response, stream) = client.send_request(request, end).unwrap();
    (within("the head", response).await.unwrap(), stream)
}

async fn length_of(response: Response<h2::RecvStream>) -> usize {
    let mut body = response.into_body();
    let mut length = 0;
    while let Some(data) = body.data().await {
        let data = data.unwrap();
        body.flow_control().release_capacity(data.len()).unwrap();
        length += data.len();
    }
    length
}

// Requirement: the server takes a limited part of a response that the client
// does not read, and the rest once it does. The same holds for a tunnel.
#[test]
fn an_unread_response_is_limited() {
    run(async {
        for method in [Method::GET, Method::CONNECT] {
            let (mut client, taken) = connect().await;
            let (response, _stream) = send(&mut client, method.clone()).await;
            zincio::time::sleep(Duration::from_millis(300)).await;
            let taken = taken.load(Ordering::Relaxed);
            // One chunk may be on its way through a tunnel.
            let limit = CLIENT_WINDOW + STREAM_LIMIT + 2 * CHUNK;
            assert!(taken > CLIENT_WINDOW && taken <= limit, "{method}: {taken}");
            assert_eq!(within("the body", length_of(response)).await, LENGTH);
        }
    });
}

// Requirement: many of them together are limited as well, and a client can
// still read any of them.
#[test]
fn unread_responses_share_a_limit_and_block_nobody() {
    const STREAMS: usize = 100;
    run(async {
        let (mut client, taken) = connect().await;
        let mut unread = Vec::new();
        for _ in 0..STREAMS {
            unread.push(send(&mut client, Method::GET).await);
        }
        zincio::time::sleep(Duration::from_millis(300)).await;
        let taken = taken.load(Ordering::Relaxed);
        let limit = CONNECTION_LIMIT + STREAMS * (CLIENT_WINDOW + CHUNK);
        assert!(taken <= limit, "{taken} of at most {limit}");

        for method in [Method::GET, Method::CONNECT] {
            let (response, _stream) = send(&mut client, method).await;
            assert_eq!(within("a new one", length_of(response)).await, LENGTH);
        }
        let (response, _stream) = unread.swap_remove(STREAMS / 2);
        assert_eq!(within("an old one", length_of(response)).await, LENGTH);
        // Cancelled responses leave their room to the others.
        drop(unread);
        let (response, _stream) = send(&mut client, Method::GET).await;
        assert_eq!(within("the last one", length_of(response)).await, LENGTH);
    });
}
