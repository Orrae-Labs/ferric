#![cfg(feature = "h1")]
//! Interim responses on a stream that takes one byte at a time.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "a failed step must fail the test"
)]

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{FutureExt as _, StreamExt as _};
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt as _, BodyStream, Full, StreamBody, combinators::UnsyncBoxBody};
use tokio::io::{
    AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf,
};
use zincio_http::{
    Http1, Http1Options, HttpProtocol as _, Incoming, interim_responses, send_early_hints,
};

const TIMEOUT: Duration = Duration::from_secs(10);
const HINTS: &str = "HTTP/1.1 103 Early Hints\r\nlink: </style.css>\r\n\r\n";
const CONTINUE: &str = "HTTP/1.1 100 Continue\r\n\r\n";
const DONE: &str = "HTTP/1.1 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\nbody";

/// Takes one byte with every second write.
struct Slow {
    stream: DuplexStream,
    is_ready: bool,
}

impl AsyncRead for Slow {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Slow {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.is_ready = !self.is_ready;
        if self.is_ready {
            Pin::new(&mut self.stream).poll_write(cx, &buf[..buf.len().min(1)])
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

type Answer = Result<Response<UnsyncBoxBody<Bytes, io::Error>>, io::Error>;

/// Sends the header section of an upload that waits for `100 Continue`, then `body` once `wait_for`
/// has arrived. Returns everything the client got.
#[expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
async fn exchange<F: Future<Output = Answer> + 'static>(
    wait_for: &str,
    handler: impl Fn(Request<Incoming>) -> F + 'static,
) -> String {
    exchange_with("100-continue", wait_for, handler).await
}

/// Does the same as [`exchange`] with another value of the `Expect` header.
#[expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
async fn exchange_with<F: Future<Output = Answer> + 'static>(
    expect: &str,
    wait_for: &str,
    handler: impl Fn(Request<Incoming>) -> F + 'static,
) -> String {
    let (mut client, stream) = tokio::io::duplex(1 << 16);
    let server = Slow {
        stream,
        is_ready: false,
    };
    let options = Http1Options::new()
        .without_timeouts()
        .send_date_header(false)
        .enable_early_hints(true);
    let connection = Http1::new(server, options).handle(handler);
    let client = async {
        client
            .write_all(
                format!(
                    "POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 4\r\n\
                     Expect: {expect}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut got = Vec::new();
        while !String::from_utf8_lossy(&got).contains(wait_for) {
            assert_ne!(client.read_buf(&mut got).await.unwrap(), 0);
        }
        client.write_all(b"body").await.unwrap();
        client.read_to_end(&mut got).await.unwrap();
        String::from_utf8(got).unwrap()
    };
    let (text, outcome) = tokio::time::timeout(TIMEOUT, async { tokio::join!(client, connection) })
        .await
        .expect("the connection should not hang");
    outcome.unwrap();
    text
}

fn hints() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("link", HeaderValue::from_static("</style.css>"));
    headers
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "it has the type of a handler result"
)]
fn done(body: Bytes) -> Answer {
    Ok(Response::new(
        Full::new(body).map_err(io::Error::other).boxed_unsync(),
    ))
}

#[tokio::test]
async fn early_hints_and_continue_do_not_mix() {
    let text = exchange("100 Continue\r\n\r\n", |request| async {
        let (parts, body) = request.into_parts();
        let mut hinted = Request::from_parts(parts, http_body_util::Empty::<Bytes>::new());
        let (sent, body) = tokio::join!(send_early_hints(&mut hinted, hints()), body.collect());
        sent?;
        done(body?.to_bytes())
    })
    .await;
    assert!(
        text == format!("{HINTS}{CONTINUE}{DONE}") || text == format!("{CONTINUE}{HINTS}{DONE}"),
        "{text}"
    );
}

#[tokio::test]
async fn a_response_waits_for_early_hints_that_have_begun() {
    let text = exchange("200 OK\r\n", |mut request| async move {
        {
            let mut sending = std::pin::pin!(send_early_hints(&mut request, hints()));
            for _ in 0..10 {
                assert!(sending.as_mut().now_or_never().is_none());
                tokio::task::yield_now().await;
            }
        }
        done(Bytes::from_static(b"body"))
    })
    .await;
    assert_eq!(text, format!("{HINTS}{DONE}"));
}

// Requirement: RFC 9110 section 15.2. An interim response comes before the final one.
#[tokio::test]
async fn a_response_that_needs_the_body_comes_after_continue() {
    let text = exchange("100 Continue\r\n\r\n", |request| async {
        let start = async { Ok(Frame::data(Bytes::from_static(b"start"))) };
        let frames = futures_util::stream::once(start).chain(BodyStream::new(request.into_body()));
        Ok(Response::new(StreamBody::new(frames).boxed_unsync()))
    })
    .await;
    assert_eq!(
        text,
        format!(
            "{CONTINUE}HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n\
             5\r\nstart\r\n4\r\nbody\r\n0\r\n\r\n"
        )
    );
}

// Requirement: RFC 9110 section 10.1.1. `Expect` is a list, and `100-continue` can be any member.
#[tokio::test]
async fn the_expectation_can_be_one_of_several() {
    for expect in [
        "100-continue",
        "100-Continue, x-other",
        "x-other=1 ,\t100-continue",
    ] {
        let text = exchange_with(expect, "HTTP/1.1 ", |request| async {
            done(request.into_body().collect().await?.to_bytes())
        })
        .await;
        assert!(
            text.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"),
            "{expect:?}: {text}"
        );
        assert!(text.ends_with("\r\n\r\nbody"), "{expect:?}: {text}");
    }
    for expect in ["x-other", "100-continued", "x-100-continue"] {
        let text = exchange_with(expect, "", |request| async {
            done(request.into_body().collect().await?.to_bytes())
        })
        .await;
        assert!(
            text.starts_with("HTTP/1.1 200 OK\r\n"),
            "{expect:?}: {text}"
        );
    }
}

/// A status and header fields of an interim response.
fn interim(status: u16, name: &'static str) -> (StatusCode, HeaderMap) {
    let mut headers = HeaderMap::new();
    headers.insert(name, HeaderValue::from_static("x"));
    (StatusCode::from_u16(status).unwrap(), headers)
}

/// Sends a request to a handler that sends `responses` and answers at once.
#[expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
async fn relayed(version: &str, responses: Vec<(StatusCode, HeaderMap)>) -> String {
    let (mut client, stream) = tokio::io::duplex(1 << 16);
    let server = Slow {
        stream,
        is_ready: false,
    };
    // The handler can do this without the option for early hints.
    let options = Http1Options::new()
        .without_timeouts()
        .send_date_header(false);
    let connection = Http1::new(server, options).handle(move |request: Request<Incoming>| {
        let client = interim_responses(&request).unwrap();
        for (status, headers) in responses.clone() {
            client.send(status, headers);
        }
        async { Ok::<_, io::Error>(Response::new(Full::new(Bytes::from_static(b"body")))) }
    });
    let client = async {
        let head = format!("GET / HTTP/{version}\r\nHost: a\r\nConnection: close\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        let mut got = String::new();
        client.read_to_string(&mut got).await.unwrap();
        got
    };
    let (text, outcome) = tokio::time::timeout(TIMEOUT, async { tokio::join!(client, connection) })
        .await
        .expect("the connection should not hang");
    outcome.unwrap();
    text
}

// Requirement: RFC 9110 section 15.2. Interim responses, also unknown ones, come before the final
// one, and never go to an HTTP/1.0 client. They have no content, so no framing fields either
// (sections 8.6 and 15.2), and RFC 9112 section 4 wants the space before an empty reason.
#[tokio::test]
async fn interim_responses_come_before_the_final_one() {
    let responses = vec![
        interim(102, "a"),
        interim(103, "link"),
        interim(104, "content-length"),
        interim(199, "connection"),
        // The connection sends 100 itself. The others are final responses.
        interim(100, "b"),
        interim(101, "c"),
        interim(200, "d"),
    ];
    assert_eq!(
        relayed("1.1", responses.clone()).await,
        format!(
            "HTTP/1.1 102 Processing\r\na: x\r\n\r\nHTTP/1.1 103 Early Hints\r\nlink: x\r\n\r\n\
             HTTP/1.1 104 \r\n\r\nHTTP/1.1 199 \r\n\r\n{DONE}"
        )
    );
    let old = relayed("1.0", responses).await;
    assert!(old.starts_with("HTTP/1.0 200 OK\r\n"), "{old}");
}

// Requirement: the interim responses for one request have a limit, so that a backend cannot fill the
// memory with them. RFC 9110 section 15.2 sets none.
#[tokio::test]
async fn interim_responses_are_limited() {
    let text = relayed("1.1", vec![interim(102, "a"); 40]).await;
    assert_eq!(text.matches("HTTP/1.1 102 ").count(), 32);
    assert!(text.ends_with(DONE), "{text}");
}
