#![cfg(feature = "h1")]
//! How a response shows where it ends.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a failed step must fail the test"
)]

use std::convert::Infallible;
use std::io;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Response};
use http_body::Frame;
use http_body_util::{BodyExt as _, Full, StreamBody, combinators::UnsyncBoxBody};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use zincio_http::{Http1, Http1Options, HttpProtocol as _, send_early_hints};

const TIMEOUT: Duration = Duration::from_secs(10);

type ResponseBody = UnsyncBoxBody<Bytes, io::Error>;

/// A body whose length is not known before its end.
fn stream(frames: Vec<Frame<Bytes>>) -> ResponseBody {
    StreamBody::new(futures_util::stream::iter(frames.into_iter().map(Ok))).boxed_unsync()
}

fn full(text: &'static str) -> ResponseBody {
    Full::from(text).map_err(io::Error::other).boxed_unsync()
}

fn data(text: &'static str) -> Frame<Bytes> {
    Frame::data(Bytes::from_static(text.as_bytes()))
}

/// Sends `requests`, answers each with what `respond` returns, and returns everything the client
/// got, and how the connection ended.
#[expect(
    clippy::future_not_send,
    reason = "no test sends these futures to another thread"
)]
async fn exchange(
    requests: &str,
    respond: impl Fn() -> Response<ResponseBody> + 'static,
) -> (String, io::Result<()>) {
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let options = Http1Options::new()
        .without_timeouts()
        .send_date_header(false);
    let connection = Http1::new(server, options).handle(move |_request| {
        let response = respond();
        async { Ok::<_, Infallible>(response) }
    });
    let client = async {
        client.write_all(requests.as_bytes()).await.unwrap();
        let mut text = String::new();
        client.read_to_string(&mut text).await.unwrap();
        text
    };
    tokio::time::timeout(TIMEOUT, async { tokio::join!(client, connection) })
        .await
        .expect("the connection should not hang")
}

fn response(status: u16, fields: &[(&str, &str)], body: ResponseBody) -> Response<ResponseBody> {
    let mut response = Response::builder().status(status);
    for (name, value) in fields {
        response = response.header(*name, *value);
    }
    response.body(body).unwrap()
}

// Requirement: RFC 9110 sections 8.6, 15.2, 15.3.5 and 15.4.5, RFC 9112 sections 6.1 and 6.3.
// These responses end with their head. Only a 304 may say how long the body would be, and only the
// handler knows that.
#[tokio::test]
async fn a_status_without_a_body_ends_with_its_head() {
    const REQUESTS: &str = "GET / HTTP/1.1\r\nHost: a\r\n\r\n\
                            GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    for (status, line) in [
        (103, "103 Early Hints"),
        (204, "204 No Content"),
        (304, "304 Not Modified"),
    ] {
        for (field, body, kept) in [
            (None, "", ""),
            (None, "body", ""),
            (
                Some(("content-length", "4")),
                "body",
                "content-length: 4\r\n",
            ),
            (Some(("transfer-encoding", "chunked")), "body", ""),
        ] {
            let kept = if status == 304 { kept } else { "" };
            let (text, served) = exchange(REQUESTS, move || {
                response(status, field.as_slice(), full(body))
            })
            .await;
            served.unwrap();
            assert_eq!(
                text,
                format!(
                    "HTTP/1.1 {line}\r\n{kept}\r\nHTTP/1.1 {line}\r\n{kept}connection: close\r\n\r\n"
                ),
                "{status} {field:?} {body:?}"
            );
        }
    }
}

const REQUEST: &str = "GET / HTTP/1.1\r\nHost: a\r\nTE: trailers\r\nConnection: close\r\n\r\n";

// Requirement: RFC 9112 section 6. Exactly one field tells the client where the body ends, whatever
// the handler has set.
#[tokio::test]
async fn the_framing_of_a_response_fits_its_body() {
    const CHUNKED: &str = "transfer-encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n";
    const FIXED: &str = "content-length: 4\r\n\r\nbody";
    const CODING: (&str, &str) = ("transfer-encoding", "chunked");
    const LENGTH: (&str, &str) = ("content-length", "4");
    type Fields = &'static [(&'static str, &'static str)];
    let cases: [(Fields, bool, &str); 15] = [
        (&[], false, CHUNKED),
        (&[], true, FIXED),
        (&[CODING], false, CHUNKED),
        (&[CODING], true, FIXED),
        (&[CODING, CODING], false, CHUNKED),
        (&[("transfer-encoding", "gzip"), CODING], false, CHUNKED),
        (&[("transfer-encoding", "gzip, chunked")], false, CHUNKED),
        (&[("transfer-encoding", "identity")], true, FIXED),
        (&[LENGTH], false, FIXED),
        // RFC 9112 section 6.3: the length does not count then.
        (&[LENGTH, CODING], false, CHUNKED),
        (&[("content-length", "2"), CODING], false, CHUNKED),
        (&[("content-length", "2"), CODING], true, FIXED),
        // RFC 9110 section 8.6: the same length again means nothing else.
        (&[LENGTH, LENGTH], false, FIXED),
        (&[("content-length", "4, 4")], false, FIXED),
        (&[("content-length", "+4"), CODING], false, CHUNKED),
    ];
    for (fields, is_length_known, expected) in cases {
        let (text, served) = exchange(REQUEST, move || {
            let body = if is_length_known {
                full("body")
            } else {
                stream(vec![data("bo"), data("dy")])
            };
            response(200, fields, body)
        })
        .await;
        served.unwrap();
        // The order of the header fields means nothing.
        let text = text
            .replace("connection: close\r\n", "")
            .replace("2\r\nbo\r\n2\r\ndy\r\n", "4\r\nbody\r\n");
        assert_eq!(
            text,
            format!("HTTP/1.1 200 OK\r\n{expected}"),
            "{fields:?} {is_length_known}"
        );
    }
}

// Requirement: RFC 9110 section 8.6. A server must not send a length that it knows to be wrong. If
// the handler contradicts itself, nobody knows which body it means.
#[tokio::test]
async fn an_unclear_length_becomes_an_error() {
    const REQUESTS: &str = "GET / HTTP/1.1\r\nHost: a\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n";
    for lengths in [
        &["4", "9"][..],
        &["4, 9"],
        &["4", "+4"],
        &["+4"],
        &["-4"],
        &["four"],
        &[""],
        &["4,"],
        &["18446744073709551616"],
    ] {
        for method in ["GET", "HEAD"] {
            for status in [200, 304] {
                let requests = REQUESTS.replace("GET", method);
                let (text, served) = exchange(&requests, move || {
                    let fields: Vec<_> = lengths.iter().map(|l| ("content-length", *l)).collect();
                    response(status, &fields, full("body"))
                })
                .await;
                assert_eq!(
                    text,
                    "HTTP/1.1 500 Internal Server Error\r\nconnection: close\r\n\
                     content-length: 0\r\n\r\n",
                    "{method} {status} {lengths:?}"
                );
                assert_eq!(served.unwrap_err().kind(), io::ErrorKind::InvalidData);
            }
        }
    }
}

// Requirement: RFC 9110 section 8.6. The length of a response without a body is still one number.
#[tokio::test]
async fn a_repeated_length_without_a_body_is_sent_once() {
    for (method, status) in [("HEAD", 200), ("GET", 304)] {
        let request = REQUEST.replace("GET", method);
        let (text, served) = exchange(&request, move || {
            let lengths = [("content-length", "9"), ("content-length", "9")];
            response(status, &lengths, full(""))
        })
        .await;
        served.unwrap();
        assert_eq!(text.matches("content-length: 9\r\n").count(), 1, "{text}");
    }
}

// Requirement: RFC 9112 sections 6.2 and 8. The client can rely on the `Content-Length`.
#[tokio::test]
async fn a_body_that_does_not_fit_its_length_ends_the_connection() {
    for (frames, sent, kind) in [
        (["bo", "dy and more"], "body", io::ErrorKind::InvalidData),
        (["body", "more"], "body", io::ErrorKind::InvalidData),
        (["bo", "d"], "", io::ErrorKind::UnexpectedEof),
    ] {
        let keep_alive = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        let (text, served) = exchange(keep_alive, move || {
            let frames = frames.map(data).into_iter().collect();
            response(200, &[("content-length", "4")], stream(frames))
        })
        .await;
        assert_eq!(served.unwrap_err().kind(), kind, "{frames:?}");
        if kind == io::ErrorKind::InvalidData {
            assert_eq!(
                text,
                format!("HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\n{sent}")
            );
        } else {
            assert!(!text.ends_with("body"), "{text}");
        }
    }
}

#[tokio::test]
async fn trailers_need_the_chunked_coding() {
    for (fields, end) in [
        (&[][..], "4\r\nbody\r\n0\r\nx-end: yes\r\n\r\n"),
        (&[("content-length", "4")][..], "\r\n\r\nbody"),
    ] {
        let (text, served) = exchange(REQUEST, move || {
            let mut trailers = HeaderMap::new();
            trailers.insert("x-end", HeaderValue::from_static("yes"));
            response(
                200,
                fields,
                stream(vec![data("body"), Frame::trailers(trailers)]),
            )
        })
        .await;
        served.unwrap();
        assert!(text.ends_with(end), "{text}");
    }
}

// Requirement: RFC 9110 section 8.6. A response to HEAD has the length of the response to GET, or
// none if that is not known.
#[tokio::test]
async fn a_response_to_head_does_not_invent_a_length() {
    let request = REQUEST.replace("GET", "HEAD");
    for (fields, body, expected) in [
        (&[][..], "", ""),
        (&[][..], "body", "content-length: 4\r\n"),
        (&[("content-length", "9")][..], "", "content-length: 9\r\n"),
        (&[("content-length", "0")][..], "", "content-length: 0\r\n"),
    ] {
        let (text, served) = exchange(&request, move || response(200, fields, full(body))).await;
        served.unwrap();
        let text = text.replace("connection: close\r\n", "");
        assert_eq!(
            text,
            format!("HTTP/1.1 200 OK\r\n{expected}\r\n"),
            "{fields:?} {body:?}"
        );
    }
}

// Requirement: RFC 9112 section 6.1 and RFC 9110 sections 10.1.1 and 15.2. An HTTP/1.0 client knows
// neither the chunked coding nor interim responses.
#[tokio::test]
async fn an_http_1_0_client_gets_a_body_that_ends_with_the_connection() {
    for fields in ["", "Connection: keep-alive\r\n", "Expect: 100-continue\r\n"] {
        let request = format!("POST / HTTP/1.0\r\n{fields}Content-Length: 1\r\n\r\nx");
        let (text, served) = exchange(&request, || {
            response(200, &[], stream(vec![data("bo"), data("dy")]))
        })
        .await;
        served.unwrap();
        assert_eq!(
            text, "HTTP/1.0 200 OK\r\nconnection: close\r\n\r\nbody",
            "{fields:?}"
        );
    }
}

#[tokio::test]
async fn an_http_1_0_client_gets_no_early_hints() {
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let options = Http1Options::new()
        .without_timeouts()
        .send_date_header(false)
        .enable_early_hints(true);
    let connection = Http1::new(server, options).handle(|mut request| async move {
        send_early_hints(&mut request, HeaderMap::new()).await?;
        Ok::<_, io::Error>(Response::new(full("body")))
    });
    client.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
    connection.await.unwrap();
    let mut text = String::new();
    client.read_to_string(&mut text).await.unwrap();
    assert_eq!(
        text,
        "HTTP/1.0 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\nbody"
    );
}

// Requirement: RFC 9112 section 4. The space after the status code is there even when there is no
// reason phrase.
#[tokio::test]
async fn a_status_without_a_reason_phrase_keeps_its_space() {
    for (status, line) in [(200, "200 OK"), (299, "299 "), (599, "599 ")] {
        let (text, served) = exchange(REQUEST, move || response(status, &[], full(""))).await;
        served.unwrap();
        assert!(
            text.starts_with(&format!("HTTP/1.1 {line}\r\n")),
            "{text:?}"
        );
    }
}

// Requirement: RFC 9110 section 6.6.1. `Date` tells when the message was originated, so the server
// adds one only where there is none.
#[tokio::test]
async fn a_response_keeps_its_date() {
    const DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";
    for (fields, is_kept) in [(&[("date", DATE)][..], true), (&[], false)] {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let options = Http1Options::new().without_timeouts();
        let connection = Http1::new(server, options).handle(move |_request| {
            let response = response(200, fields, full(""));
            async { Ok::<_, Infallible>(response) }
        });
        client.write_all(REQUEST.as_bytes()).await.unwrap();
        connection.await.unwrap();
        let mut text = String::new();
        client.read_to_string(&mut text).await.unwrap();
        assert_eq!(text.matches("\r\ndate: ").count(), 1, "{text}");
        assert_eq!(text.contains(DATE), is_kept, "{text}");
    }
}
