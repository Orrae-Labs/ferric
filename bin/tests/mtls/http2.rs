//! Requests to HTTP/2 backends, and what follows a refused stream.

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use h2::server::SendResponse;
use h2::{Reason, RecvStream};
use parking_lot::Mutex;

use super::Lab;
use super::support::{Response, connect, exchange};

/// Which streams a backend refuses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Refuses {
    Nothing,
    /// All but the first one of each connection.
    LaterStreams,
    Everything,
}

/// What a backend saw of one request that it did not refuse.
#[derive(Debug, PartialEq, Eq)]
struct Received {
    method: String,
    /// Whether the header block ended the stream.
    ends_with_head: bool,
    content_length: Option<String>,
    body: Vec<u8>,
    trailer: Option<String>,
}

/// A cleartext HTTP/2 backend.
struct Http2Backend {
    address: SocketAddr,
    received: Arc<Mutex<Vec<Received>>>,
}

impl Http2Backend {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn start(refuses: Refuses) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&received);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(serve(stream, refuses, Arc::clone(&log)));
                }
            });
        });
        Self { address, received }
    }

    fn take_received(&self) -> Vec<Received> {
        std::mem::take(&mut *self.received.lock())
    }
}

async fn serve(
    stream: tokio::net::TcpStream,
    refuses: Refuses,
    log: Arc<Mutex<Vec<Received>>>,
) -> Result<(), h2::Error> {
    let mut connection = h2::server::handshake(stream).await?;
    let mut is_first = true;
    while let Some(request) = connection.accept().await {
        let (request, mut respond) = request?;
        let is_refused = match refuses {
            Refuses::Nothing => false,
            Refuses::LaterStreams => !is_first,
            Refuses::Everything => true,
        };
        is_first = false;
        if is_refused {
            respond.send_reset(Reason::REFUSED_STREAM);
        } else {
            tokio::spawn(answer(request, respond, Arc::clone(&log)));
        }
    }
    Ok(())
}

async fn answer(
    request: http::Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    log: Arc<Mutex<Vec<Received>>>,
) -> Result<(), h2::Error> {
    let text = |value: &http::HeaderValue| String::from_utf8_lossy(value.as_bytes()).into_owned();
    let (head, mut body) = request.into_parts();
    let ends_with_head = body.is_end_stream();
    let mut bytes = BytesMut::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk?;
        body.flow_control().release_capacity(chunk.len())?;
        bytes.extend_from_slice(&chunk);
    }
    let trailers = body.trailers().await?;
    log.lock().push(Received {
        method: head.method.to_string(),
        ends_with_head,
        content_length: head.headers.get("content-length").map(text),
        body: bytes.to_vec(),
        trailer: trailers.and_then(|trailers| trailers.get("x-sum").map(text)),
    });
    respond
        .send_response(http::Response::new(()), false)?
        .send_data(Bytes::from_static(b"answered"), true)
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn send(port: u16, method: &str, rest: &str) -> Response {
    let request =
        format!("{method} / HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n{rest}");
    exchange(connect(port).unwrap(), &request).unwrap()
}

// Requirement: the backend learns at once that a request has no body, and
// gets every other body as the client sent it.
#[test]
fn an_http2_backend_gets_each_body_as_it_is() {
    let lab = Lab::new();
    let backend = Http2Backend::start(Refuses::Nothing);
    let (port, _edge) = lab.edge(&format!(
        "http2_only true\nupstream \"http://{}\"",
        backend.address
    ));
    for (method, rest, ends_with_head, body, trailer) in [
        ("GET", "\r\n", true, "", None),
        ("DELETE", "\r\n", true, "", None),
        ("POST", "\r\n", true, "", None),
        ("POST", "Content-Length: 0\r\n\r\n", true, "", None),
        ("POST", "Content-Length: 3\r\n\r\nabc", false, "abc", None),
        (
            "POST",
            "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
            false,
            "abcde",
            None,
        ),
        (
            "POST",
            "Transfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n3\r\nabc\r\n0\r\nX-Sum: 1\r\n\r\n",
            false,
            "abc",
            Some("1"),
        ),
        (
            "PUT",
            "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            false,
            "",
            None,
        ),
    ] {
        let response = send(port, method, rest);
        assert_eq!(response.status, 200, "{method} {rest:?}: {response:?}");
        let received = backend.take_received();
        let [received] = received.as_slice() else {
            panic!("{method} {rest:?}: {received:?}");
        };
        assert_eq!(
            (
                received.method.as_str(),
                received.ends_with_head,
                received.body.as_slice(),
                received.trailer.as_deref()
            ),
            (method, ends_with_head, body.as_bytes(), trailer),
            "{rest:?}"
        );
    }
}

// Requirement: a backend that refuses a stream did nothing with the request,
// so the client gets the answer of another connection.
#[test]
fn a_request_without_a_body_is_sent_again_after_a_refused_stream() {
    let lab = Lab::new();
    let backend = Http2Backend::start(Refuses::LaterStreams);
    let (port, _edge) = lab.edge(&format!(
        "http2_only true\nupstream \"http://{}\"",
        backend.address
    ));
    for (method, rest) in [
        ("GET", "\r\n"),
        ("DELETE", "\r\n"),
        ("POST", "Content-Length: 0\r\n\r\n"),
        ("POST", "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
    ] {
        for _ in 0..3 {
            let response = send(port, method, rest);
            assert_eq!(response.status, 200, "{method} {rest:?}: {response:?}");
        }
        assert_eq!(backend.take_received().len(), 3, "{method} {rest:?}");
    }
}

#[test]
fn a_backend_that_refuses_every_stream_is_replaced_by_another() {
    let lab = Lab::new();
    let refusing = Http2Backend::start(Refuses::Everything);
    let healthy = Http2Backend::start(Refuses::Nothing);
    let (port, _edge) = lab.edge(&format!(
        "http2_only true\ncircuit_breaker false\nalgorithm round_robin\n\
         retry_connection true\nupstream \"http://{}\"\nupstream \"http://{}\"",
        refusing.address, healthy.address
    ));
    for _ in 0..8 {
        let response = send(port, "GET", "\r\n");
        assert_eq!(response.status, 200, "{response:?}");
    }
    assert_eq!(healthy.take_received().len(), 8);
}
