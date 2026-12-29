#![cfg(feature = "h1")]
//! Clients that leave, or stop sending, while they wait for a response.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a failed step must fail the test"
)]

use std::cell::Cell;
use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response};
use http_body::Frame;
use http_body_util::{Full, StreamBody};
use tokio::io::{
    AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf,
};
use zincio_http::{Http1, Http1Options, HttpProtocol as _, Incoming};

const LIMIT: Duration = Duration::from_millis(300);
const TIMEOUT: Duration = Duration::from_secs(10);
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";

fn run(future: impl Future<Output = ()> + 'static) {
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async {
            zincio::time::timeout(TIMEOUT, future)
                .await
                .expect("the connection should not hang");
        });
}

const fn options() -> Http1Options {
    Http1Options::new()
        .send_date_header(false)
        .client_end_timeout(Some(LIMIT))
}

/// A stream whose client can reset the connection.
struct Resettable {
    stream: DuplexStream,
    is_reset: Rc<Cell<bool>>,
}

impl AsyncRead for Resettable {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let read = Pin::new(&mut self.stream).poll_read(cx, buf);
        if self.is_reset.get() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        read
    }
}

impl AsyncWrite for Resettable {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Never answers.
#[expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
async fn wait(_request: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    // zincio drops a task that nothing can wake, so this has an end.
    zincio::time::sleep(2 * TIMEOUT).await;
    Ok(Response::new(Full::default()))
}

#[test]
fn a_reset_ends_the_request_at_once() {
    run(async {
        let (mut client, stream) = tokio::io::duplex(1 << 16);
        let is_reset = Rc::new(Cell::new(false));
        let server = Resettable {
            stream,
            is_reset: Rc::clone(&is_reset),
        };
        let options = options().client_end_timeout(None);
        let connection_task = zincio::spawn(Http1::new(server, options).handle(wait));
        client.write_all(GET).await.unwrap();
        zincio::time::sleep(LIMIT / 3).await;
        is_reset.set(true);
        drop(client);
        let error = connection_task.await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    });
}

#[test]
fn a_request_ends_some_time_after_its_client_has_stopped_sending() {
    for request in [
        GET,
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbody",
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbo",
    ] {
        run(async move {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let connection_task = zincio::spawn(Http1::new(server, options()).handle(wait));
            client.write_all(request).await.unwrap();
            let start = Instant::now();
            drop(client);
            let error = connection_task.await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            assert!(start.elapsed() >= LIMIT);
        });
    }
}

// Requirement: a client that only closes its sending side, such as `nc`, gets its response.
#[test]
fn a_client_that_has_stopped_sending_gets_its_response() {
    run(async {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        zincio::spawn(Http1::new(server, options()).handle(|_request| async {
            zincio::time::sleep(LIMIT / 2).await;
            // A response that has begun can take longer.
            let frames = futures_util::stream::unfold(0, |count| async move {
                zincio::time::sleep(LIMIT).await;
                let frame = Frame::data(Bytes::from_static(b"part"));
                (count < 3).then_some((Ok::<_, Infallible>(frame), count + 1))
            });
            Ok::<_, Infallible>(Response::new(StreamBody::new(Box::pin(frames))))
        }));
        client.write_all(GET).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert_eq!(response.matches("part").count(), 3, "{response}");
        assert!(response.ends_with("0\r\n\r\n"), "{response}");
    });
}

#[test]
fn a_request_that_arrives_during_another_is_kept() {
    run(async {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        zincio::spawn(Http1::new(server, options()).handle(|request| async move {
            zincio::time::sleep(LIMIT / 2).await;
            let path = request.uri().path().to_owned();
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(path))))
        }));
        for part in [
            "GET /first HTTP/1.1\r\nHost: a\r\n\r\n",
            "GET /second HTT",
            "P/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        ] {
            client.write_all(part.as_bytes()).await.unwrap();
            zincio::time::sleep(LIMIT / 5).await;
        }
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(
            response.contains("\r\n\r\n/firstHTTP/1.1 200 "),
            "{response}"
        );
        assert!(response.ends_with("\r\n\r\n/second"), "{response}");
    });
}

#[test]
fn what_arrives_during_a_request_is_limited() {
    const STREAM: usize = 1 << 10;
    const HEAD: usize = 1 << 12;
    run(async {
        let (mut client, server) = tokio::io::duplex(STREAM);
        let options = options().max_header_size(HEAD);
        zincio::spawn(Http1::new(server, options).handle(wait));
        client.write_all(GET).await.unwrap();
        let mut taken = 0;
        while let Ok(written) = zincio::time::timeout(LIMIT, client.write(&[b'x'; 512])).await {
            taken += written.unwrap();
            assert!(taken <= STREAM + 2 * HEAD, "the server holds {taken} bytes");
        }
    });
}
