#![cfg(feature = "h1")]
//! Where a request ends, and what counts as the next one.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a failed step must fail the test"
)]

use std::cell::RefCell;
use std::convert::Infallible;
use std::rc::Rc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Response};
use http_body_util::{BodyExt as _, Full};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::task::LocalSet;
use zincio_http::{Http1, Http1Options, HttpProtocol as _};

const NEXT: &str = "GET /next HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";

const TIMEOUT: Duration = Duration::from_secs(10);

/// What the request handler got: the target, the body and the trailers.
type Handled = (String, Result<(Bytes, Option<HeaderMap>), std::io::Error>);

/// The result of one connection.
struct Served {
    handled: Vec<Handled>,
    responses: String,
    result: Result<(), std::io::Error>,
}

impl Served {
    fn statuses(&self) -> Vec<&str> {
        self.responses
            .split("HTTP/1.")
            .skip(1)
            .map(|response| &response[2..5])
            .collect()
    }

    fn targets(&self) -> Vec<&str> {
        self.handled
            .iter()
            .map(|(target, _)| target.as_str())
            .collect()
    }
}

/// Sends `parts`, each once the server has read the one before, and reads the responses until
/// the server closes the connection.
#[expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
async fn serve(parts: &[&str]) -> Served {
    serve_with(Http1Options::new(), parts).await
}

#[expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
async fn serve_with(options: Http1Options, parts: &[&str]) -> Served {
    LocalSet::new()
        .run_until(async {
            let (mut client, server) = tokio::io::duplex(1 << 18);
            let handled = Rc::new(RefCell::new(Vec::new()));
            let handled_here = Rc::clone(&handled);
            let connection =
                Http1::new(server, options.without_timeouts()).handle(move |request| {
                    let handled = Rc::clone(&handled_here);
                    async move {
                        let target = request.uri().to_string();
                        let body = request.into_body().collect().await.map(|body| {
                            let trailers = body.trailers().cloned();
                            (body.to_bytes(), trailers)
                        });
                        handled.borrow_mut().push((target, body));
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }
                });
            let connection_task = tokio::task::spawn_local(connection);
            for part in parts {
                // The server may have closed the connection already.
                let _refused = client.write_all(part.as_bytes()).await;
                for _ in 0..20 {
                    tokio::task::yield_now().await;
                }
            }
            let mut responses = String::new();
            tokio::time::timeout(TIMEOUT, client.read_to_string(&mut responses))
                .await
                .expect("the server should close the connection")
                .unwrap();
            let result = connection_task.await.unwrap();
            Served {
                handled: handled.take(),
                responses,
                result,
            }
        })
        .await
}

fn assert_refused(served: &Served, status: &str, request: &str) {
    assert_eq!(served.statuses(), [status], "{request:?}");
    assert!(
        served.responses.contains("\r\nconnection: close\r\n"),
        "{}",
        served.responses
    );
    assert_eq!(served.targets(), [""; 0], "{request:?}");
    assert!(served.result.is_err());
}

// Requirement: RFC 9112 sections 6.1 and 6.3. Nothing after a request without a clear end counts
// as a request.
#[tokio::test]
async fn a_request_without_a_clear_end_is_refused() {
    for (version, fields, status) in [
        ("1.1", "Content-Length: 38, 38", "400"),
        ("1.1", "Content-Length: 0\r\nContent-Length: 38", "400"),
        ("1.1", "Content-Length: 0\r\nContent-Length: 0", "400"),
        ("1.1", "Content-Length: 99999999999999999999", "400"),
        ("1.1", "Content-Length: +3", "400"),
        ("1.1", "Content-Length: -3", "400"),
        ("1.1", "Content-Length: 3x", "400"),
        ("1.1", "Content-Length: 0x3", "400"),
        ("1.1", "Content-Length:", "400"),
        ("1.0", "Content-Length: 3, 3", "400"),
        (
            "1.1",
            "Content-Length: 3\r\nTransfer-Encoding: chunked",
            "400",
        ),
        ("1.0", "Transfer-Encoding: chunked", "400"),
        ("1.1", "Transfer-Encoding: xchunked", "501"),
        ("1.1", "Transfer-Encoding: identity", "501"),
        ("1.1", "Transfer-Encoding: gzip, chunked", "501"),
        ("1.1", "Transfer-Encoding: chunked, gzip", "501"),
        ("1.1", "Transfer-Encoding: chunked, chunked", "501"),
        (
            "1.1",
            "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked",
            "501",
        ),
        ("1.1", "Transfer-Encoding:", "501"),
    ] {
        let request = format!(
            "POST / HTTP/{version}\r\nHost: a\r\nConnection: keep-alive\r\n{fields}\r\n\r\n{NEXT}"
        );
        assert_refused(&serve(&[&request]).await, status, &request);
    }
}

#[tokio::test]
async fn a_body_ends_where_its_header_fields_say() {
    for request in [
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 003\r\n\r\nabc",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: Chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
    ] {
        let served = serve(&[request, NEXT]).await;
        assert_eq!(served.statuses(), ["200", "200"], "{request:?}");
        assert_eq!(served.targets(), ["/", "/next"]);
        assert_eq!(served.handled[0].1.as_ref().unwrap().0, "abc");
    }
}

// Requirement: RFC 9112 section 3.2.
#[tokio::test]
async fn an_unclear_host_is_refused() {
    for (version, fields) in [
        ("1.1", "Accept: */*\r\n"),
        ("1.1", "Host: a\r\nHost: a\r\n"),
        ("1.1", "Host: a\r\nHost: b\r\n"),
        ("1.0", "Host: a\r\nHost: b\r\n"),
        ("1.1", "Host: a, b\r\n"),
        ("1.1", "Host: user@a\r\n"),
        ("1.0", "Host: a/b\r\n"),
        ("1.1", "Host: a:b\r\n"),
    ] {
        let request =
            format!("GET / HTTP/{version}\r\nConnection: keep-alive\r\n{fields}\r\n{NEXT}");
        assert_refused(&serve(&[&request]).await, "400", &request);
    }
    for request in [
        "GET / HTTP/1.0\r\n\r\n",
        "GET / HTTP/1.1\r\nHost:\r\nConnection: close\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: [::1]:80\r\nConnection: close\r\n\r\n",
    ] {
        assert_eq!(serve(&[request]).await.statuses(), ["200"], "{request:?}");
    }
}

// Requirement: RFC 9112 section 7.1.2. The trailer section belongs to the request before it,
// also if the client did not announce it.
#[tokio::test]
async fn trailers_belong_to_the_request_before_them() {
    for announcement in ["", "Trailer: x\r\n"] {
        let head = format!(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n{announcement}\r\n"
        );
        let body = "3\r\nabc\r\n0\r\nx:GET /trailer HTTP/1.1\r\nHost: b\r\n\r\n";
        let whole = format!("{head}{body}{NEXT}");
        let halves: [&str; 2] = whole.split_at(whole.len() - NEXT.len() - 20).into();
        for parts in [&[whole.as_str()][..], &halves] {
            let served = serve(parts).await;
            assert_eq!(served.targets(), ["/", "/next"], "{parts:?}");
            assert_eq!(served.statuses(), ["200", "200"]);
            let (data, trailers) = served.handled[0].1.as_ref().unwrap();
            assert_eq!(data, "abc");
            let trailers = trailers.as_ref().unwrap();
            assert_eq!(trailers.len(), 1);
            assert_eq!(trailers["x"], "GET /trailer HTTP/1.1");
        }
    }
}

// Requirement: RFC 9112 section 9.3. A chunked body ends clearly, so the connection goes on.
#[tokio::test]
async fn chunked_requests_share_a_connection() {
    let request = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n\
                   3\r\nabc\r\n0\r\n\r\n";
    for parts in [
        &[request, request, NEXT][..],
        &[&[request, request, NEXT].concat()],
    ] {
        let served = serve(parts).await;
        assert_eq!(served.targets(), ["/", "/", "/next"]);
        assert_eq!(served.statuses(), ["200", "200", "200"]);
        assert_eq!(served.responses.matches("connection: close").count(), 1);
        assert_eq!(
            served.handled[1].1.as_ref().unwrap(),
            &(Bytes::from("abc"), None)
        );
    }
}

// Requirement: RFC 9110 section 6.5.1.
#[tokio::test]
async fn trailers_cannot_replace_header_fields() {
    let served = serve(&[
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\
         Content-Length: 5\r\nTransfer-Encoding: gzip\r\nHost: b\r\nAuthorization: Basic eA==\r\n\
         Cookie: a=b\r\nX-Forwarded-For: 192.0.2.1\r\n\r\n",
        NEXT,
    ])
    .await;
    assert_eq!(served.targets(), ["/", "/next"]);
    assert_eq!(served.handled[0].1.as_ref().unwrap(), &(Bytes::new(), None));
}

#[tokio::test]
async fn the_trailer_section_has_the_size_limit_of_a_head() {
    let head = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n";
    let trailer = format!("x: {}\r\n\r\n", "x".repeat(20_000));
    let served = serve(&[head, &trailer, NEXT]).await;
    assert_refused(&served, "400", "trailers");
}

// Requirement: all recipients must see the same lines (RFC 9112 section 2.2), so a line that
// ends with a bare LF is refused, and nothing after it is lost silently.
#[tokio::test]
async fn a_line_without_crlf_is_refused() {
    for request in [
        "GET / HTTP/1.1\r\nHost: a\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\n\n",
        "GET / HTTP/1.1\nHost: a\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\nAccept: b\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\rAccept: b\r\n\r\n",
    ] {
        let whole = format!("{request}{NEXT}");
        assert_refused(&serve(&[&whole]).await, "400", &whole);
        assert_refused(&serve(&[request, NEXT]).await, "400", request);
    }
    let served = serve(&[
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nx: a\n\r\n",
        NEXT,
    ])
    .await;
    assert_refused(&served, "400", "trailers");
}

// Requirement: RFC 9112 section 2.2.
#[tokio::test]
async fn empty_lines_before_a_request_are_ignored() {
    for parts in [
        &["\r\n", NEXT][..],
        &["\r", "\n", NEXT],
        &["\r\n\r\n\r", "\n\r\nG", &NEXT[1..]],
        &[
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\na\r\n",
            NEXT,
        ],
    ] {
        let served = serve(parts).await;
        assert_eq!(served.targets().last(), Some(&"/next"), "{parts:?}");
        assert!(!served.statuses().contains(&"400"), "{parts:?}");
    }
    assert_refused(&serve(&["\n", NEXT]).await, "400", "bare LF");
}

// Requirement: a refused request gets its answer at once. The client may wait with the body
// until the server asks for it (RFC 9110 section 10.1.1), or never send it.
#[tokio::test]
async fn a_refused_request_does_not_wait_for_its_body() {
    for fields in [
        "Host: a\r\nContent-Length: 3, 3",
        "Host: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked",
        "Content-Length: 3",
    ] {
        for expect in ["", "Expect: 100-continue\r\n"] {
            let request = format!("POST / HTTP/1.1\r\n{expect}{fields}\r\n\r\n");
            assert_refused(&serve(&[&request]).await, "400", &request);
        }
    }
}

// Requirement: RFC 9112 section 7.1. Everyone must agree where a chunk ends.
#[tokio::test]
async fn a_malformed_chunk_is_refused() {
    let head = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
    for body in [
        "+3\r\nabc\r\n0\r\n\r\n",
        "0x3\r\nabc\r\n0\r\n\r\n",
        " 3\r\nabc\r\n0\r\n\r\n",
        "3 \r\nabc\r\n0\r\n\r\n",
        "3\nabc\r\n0\r\n\r\n",
        "\r\n",
        "3\r\nabcXX0\r\n\r\n",
        "3\r\nabcd\r\n0\r\n\r\n",
        "3\r\nabc\n0\r\n\r\n",
        "10000000000000003\r\nabc\r\n0\r\n\r\n",
    ] {
        let whole = format!("{head}{body}{NEXT}");
        assert_refused(&serve(&[&whole]).await, "400", &whole);
        assert_refused(&serve(&[head, body, NEXT]).await, "400", &whole);
    }
}

// Requirement: RFC 9112 section 7.1.1. A server ignores the chunk extensions it does not know, and
// limits how much of them it reads.
#[tokio::test]
async fn chunk_extensions_are_ignored_up_to_a_limit() {
    let head = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
    let whole = format!("{head}3;a=1\r\nabc\r\n2 ; b=\"2;\"\r\nde\r\n0;c\r\n\r\n{NEXT}");
    let bytes: Vec<_> = whole
        .char_indices()
        .map(|(at, c)| &whole[at..at + c.len_utf8()])
        .collect();
    for parts in [&[whole.as_str()][..], &bytes] {
        let served = serve(parts).await;
        assert_eq!(served.targets(), ["/", "/next"]);
        assert_eq!(served.handled[0].1.as_ref().unwrap().0, "abcde");
        assert_eq!(served.statuses(), ["200", "200"]);
    }

    let chunk = |length: usize| format!("1;{}\r\nx\r\n", "a".repeat(length));
    let body = |chunk: &str, count: usize| format!("{head}{}0\r\n\r\n{NEXT}", chunk.repeat(count));
    let accepted = serve(&[&body(&chunk(999), 16)]).await;
    assert_eq!(accepted.statuses(), ["200", "200"]);
    for refused in [body(&chunk(999), 17), body(&chunk(1024), 1)] {
        assert_refused(&serve(&[&refused]).await, "400", &refused);
    }
}

// Requirement: a chunk reaches the handler as it arrives, however large it says it is.
#[tokio::test]
async fn a_chunk_is_passed_on_in_parts() {
    LocalSet::new()
        .run_until(async {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let options = Http1Options::new().without_timeouts();
            let connection = Http1::new(server, options).handle(|request| async {
                let part = request.into_body().frame().await.unwrap().unwrap();
                Ok::<_, Infallible>(Response::new(Full::new(part.into_data().unwrap())))
            });
            tokio::task::spawn_local(connection);
            client
                .write_all(
                    b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n\
                      7\r\npar",
                )
                .await
                .unwrap();
            let mut response = Vec::new();
            while !response.ends_with(b"\r\n\r\npar") {
                let read = tokio::time::timeout(TIMEOUT, client.read_buf(&mut response)).await;
                assert!(read.expect("the server should answer").unwrap() > 0);
            }
        })
        .await;
}

// Requirement: the size of a chunk does not decide how much of a body is held in memory while the
// handler does not read it.
#[expect(clippy::large_futures, reason = "one test runs it once")]
#[tokio::test]
async fn a_large_chunk_waits_for_the_handler() {
    const CHUNK: usize = 64 << 20;
    const LIMIT: usize = 1 << 20;
    LocalSet::new()
        .run_until(async {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let options = Http1Options::new().without_timeouts();
            let connection = Http1::new(server, options).handle(|request| async move {
                let _unread = request;
                std::future::pending::<Result<Response<Full<Bytes>>, Infallible>>().await
            });
            tokio::task::spawn_local(connection);
            let head = format!(
                "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n{CHUNK:x}\r\n"
            );
            client.write_all(head.as_bytes()).await.unwrap();
            let part = [b'x'; 1 << 14];
            let mut taken = 0;
            // The stream takes nothing more as soon as the server stops reading.
            while let Ok(written) =
                tokio::time::timeout(Duration::from_millis(500), client.write(&part)).await
            {
                taken += written.unwrap();
                assert!(taken < LIMIT, "the server holds {taken} bytes");
            }
        })
        .await;
}

// Requirement: RFC 9112 section 3. A target that is longer than what the server reads gets a 414,
// and other parts of a head that are too large do not.
#[tokio::test]
async fn a_target_that_is_too_long_has_its_own_status() {
    const HEAD_LIMIT: usize = 1 << 14;
    const URI_LIMIT: usize = 65534;
    let long = "a".repeat(HEAD_LIMIT);
    for (max_header_size, request, status) in [
        (
            HEAD_LIMIT,
            format!("GET /{long} HTTP/1.1\r\nHost: a\r\n\r\n"),
            "414",
        ),
        (HEAD_LIMIT, format!("GET /{long}"), "414"),
        (HEAD_LIMIT, long.clone(), "400"),
        (
            HEAD_LIMIT,
            format!("GET / HTTP/1.1\r\nHost: a\r\nx-long: {long}\r\n\r\n"),
            "400",
        ),
        (
            1 << 17,
            format!("GET /{} HTTP/1.1\r\nHost: a\r\n\r\n", "a".repeat(URI_LIMIT)),
            "414",
        ),
    ] {
        let options = Http1Options::new().max_header_size(max_header_size);
        let served = serve_with(options, &[&request]).await;
        assert_refused(&served, status, &request[..20]);
    }
    let request = format!(
        "GET /{} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        "a".repeat(URI_LIMIT - 1)
    );
    let options = Http1Options::new().max_header_size(1 << 17);
    let served = serve_with(options, &[&request]).await;
    assert_eq!(served.statuses(), ["200"]);
}

// Requirement: RFC 9112 section 3.2. A server refuses a target that cannot be one, and does not
// repair it. The asterisk is only for `OPTIONS` (section 3.2.4), and no form has a fragment.
#[tokio::test]
async fn an_invalid_target_is_refused() {
    for line in [
        "GET /a#b",
        "GET /a?b#",
        "GET http://a/#b",
        "OPTIONS *#b",
        "GET *",
        "POST *",
        "options *",
    ] {
        let request = format!("{line} HTTP/1.1\r\nHost: a\r\n\r\n{NEXT}");
        assert_refused(&serve(&[&request]).await, "400", line);
    }
    let request = format!(
        "OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\nGET /a%23b* HTTP/1.1\r\nHost: a\r\n\r\n{NEXT}"
    );
    let served = serve(&[&request]).await;
    assert_eq!(served.targets(), ["*", "/a%23b*", "/next"]);
}
