//! Nobody waits for the response of a stream that the client reset, or whose
//! connection ended: the handler and its response body are dropped.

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
    cell::Cell,
    io,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody, combinators::UnsyncBoxBody};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio_util::sync::{CancellationToken, DropGuard};
use zincio_http::{Http2, Http2Options, HttpProtocol, Incoming};

fn run(test: impl Future<Output = ()> + 'static) {
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(test);
}

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    zincio::time::timeout(Duration::from_secs(5), future)
        .await
        .unwrap_or_else(|_| panic!("timed out: {what}"))
}

/// A transport whose writes fail once `broken` is set.
struct Io {
    inner: DuplexStream,
    broken: Rc<Cell<bool>>,
}

impl AsyncRead for Io {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Io {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.broken.get() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Tells when the handler ran, and when what it holds was dropped.
struct Observed {
    started: CancellationToken,
    dropped: CancellationToken,
    guard: Cell<Option<DropGuard>>,
}

impl Observed {
    fn new() -> Rc<Self> {
        let dropped = CancellationToken::new();
        Rc::new(Self {
            started: CancellationToken::new(),
            guard: Cell::new(Some(dropped.clone().drop_guard())),
            dropped,
        })
    }
}

/// `/body` responds with a body that never ends; anything else never responds.
async fn never_done(
    request: Request<Incoming>,
    observed: Rc<Observed>,
) -> Result<Response<UnsyncBoxBody<Bytes, io::Error>>, io::Error> {
    let guard = observed.guard.take();
    observed.started.cancel();
    if request.uri().path() == "/body" {
        let mut first = Some(Ok(Frame::data(Bytes::from_static(b"first"))));
        let body = futures_util::stream::poll_fn(move |_| {
            let _held = &guard;
            first
                .take()
                .map_or(Poll::Pending, |frame| Poll::Ready(Some(frame)))
        });
        return Ok(Response::new(StreamBody::new(body).boxed_unsync()));
    }
    std::future::pending::<()>().await;
    drop(guard);
    Err(io::Error::other("unreachable"))
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    Reset,
    Disconnect,
    WriteFailure,
}

#[test]
fn a_handler_is_dropped_with_its_stream() {
    for end in [End::Reset, End::Disconnect, End::WriteFailure] {
        for (path, end_stream) in [("/", true), ("/", false), ("/body", true)] {
            run(async move {
                let case = format!("{end:?} {path} {end_stream}");
                let (client_io, server_io) = tokio::io::duplex(1 << 16);
                let broken = Rc::new(Cell::new(false));
                let io = Io {
                    inner: server_io,
                    broken: broken.clone(),
                };
                let observed = Observed::new();
                let server = zincio::spawn({
                    let observed = observed.clone();
                    Http2::new(io, Http2Options::default())
                        .handle(move |request| never_done(request, observed.clone()))
                });
                let (client, mut connection) = h2::client::handshake(client_io).await.unwrap();
                let mut ping = connection.ping_pong().unwrap();
                let disconnect = CancellationToken::new();
                zincio::spawn_detached({
                    let disconnect = disconnect.clone();
                    async move {
                        let _ended = disconnect.run_until_cancelled(connection).await;
                    }
                });
                let mut client = client.ready().await.unwrap();
                let request = Request::get(format!("https://example.com{path}"))
                    .body(())
                    .unwrap();
                let (response, mut stream) = client.send_request(request, end_stream).unwrap();
                within(&case, observed.started.cancelled()).await;
                let body = if path == "/body" {
                    let mut received = within(&case, response).await.unwrap().into_body();
                    within(&case, received.data()).await.unwrap().unwrap();
                    Some(received)
                } else {
                    None
                };
                assert!(!observed.dropped.is_cancelled(), "{case}");

                match end {
                    End::Reset => stream.send_reset(h2::Reason::CANCEL),
                    End::Disconnect => disconnect.cancel(),
                    End::WriteFailure => {
                        broken.set(true);
                        // The server has to answer it.
                        ping.send_ping(h2::Ping::opaque()).unwrap();
                    }
                }
                within(&case, observed.dropped.cancelled()).await;
                drop(body);
                if end != End::Reset {
                    let _result = within(&case, server).await;
                }
            });
        }
    }
}

#[test]
fn a_response_that_coincides_with_the_shutdown_signal_is_sent() {
    // The connection hears of both at once, and must act on both.
    for _ in 0..50 {
        run(async move {
            let (client_io, server_io) = tokio::io::duplex(1 << 16);
            let _server = zincio::spawn({
                let shutdown = CancellationToken::new();
                Http2::new(server_io, Http2Options::default())
                    .graceful_shutdown_token(shutdown.clone())
                    .handle(move |_: Request<Incoming>| {
                        shutdown.cancel();
                        std::future::ready(Ok::<_, io::Error>(Response::new(Full::new(
                            Bytes::from_static(b"ok"),
                        ))))
                    })
            });
            let (client, connection) = h2::client::handshake(client_io).await.unwrap();
            zincio::spawn_detached(async move {
                let _ended = connection.await;
            });
            let mut client = client.ready().await.unwrap();
            let request = Request::get("https://example.com/").body(()).unwrap();
            let (response, _) = client.send_request(request, true).unwrap();
            let response = within("the response", response).await.unwrap();
            assert_eq!(response.status(), 200);
        });
    }
}
