//! What a client sees of a running HTTP/3 server when it does not behave
//! like an ordinary one: long frames, malformed messages, streams that are
//! cancelled, half closed or never read. The client is a plain `quinn`
//! connection that writes the frames itself.

#![cfg(feature = "h3-quinn")]

use std::{
    convert::Infallible,
    future::Future,
    pin::Pin,
    sync::{Arc, mpsc},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use http::{Request, Response};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use quinn::Endpoint;
use tokio_util::sync::CancellationToken;
use zincio_http::{
    Frame, FrameDecoder, Http3, Http3Options, HttpProtocol, Incoming, Settings,
    qpack::{Decoder, Encoder},
};

const GET: [(&str, &str); 4] = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "localhost"),
    (":path", "/"),
];
const POST: [(&str, &str); 4] = [(":method", "POST"), GET[1], GET[2], GET[3]];

type HandlerResult = Result<Response<BoxBody<Bytes, Infallible>>, Infallible>;
type HandlerFuture = Pin<Box<dyn Future<Output = HandlerResult>>>;

fn respond(body: impl Into<Bytes>) -> HandlerResult {
    Ok(Response::new(Full::new(body.into()).boxed()))
}

/// Reads a whole request body: its length, or the error that ended it.
async fn body_len(mut body: Incoming) -> Result<u64, String> {
    let mut len = 0;
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.map_err(|error| error.to_string())?.into_data() {
            len += data.len() as u64;
        }
    }
    Ok(len)
}

/// A server on its own `zincio` runtime, and a client connection to it.
struct Pair {
    client: quinn::Connection,
    shutdown: CancellationToken,
    served: mpsc::Receiver<std::io::Result<()>>,
    /// Closing an endpoint would close the connection.
    _endpoints: (Endpoint, Endpoint),
}

impl Pair {
    async fn new<F>(options: Http3Options, handler: F) -> Self
    where
        F: Fn(Request<Incoming>) -> HandlerFuture + Send + 'static,
    {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der: quinn::rustls::pki_types::CertificateDer<'static> = cert.cert.into();
        let server_config = quinn::ServerConfig::with_single_cert(
            vec![cert_der.clone()],
            quinn::rustls::pki_types::PrivateKeyDer::from(cert.signing_key),
        )
        .unwrap();
        let server = Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let mut roots = quinn::rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(
            quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
        );
        let connecting = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let (client_conn, server_conn) =
            tokio::join!(connecting, async { server.accept().await.unwrap().await });
        let server_conn = server_conn.unwrap();

        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let (served_tx, served) = mpsc::channel();
        std::thread::spawn(move || {
            let runtime = zincio::RuntimeBuilder::new()
                .enable_timer(true)
                .build()
                .unwrap();
            let connection = zincio_http::quinn::Connection::new(server_conn);
            let result = runtime.block_on(
                Http3::new(connection, options)
                    .graceful_shutdown_token(token)
                    .handle(handler),
            );
            let _ = served_tx.send(result);
        });
        Self {
            client: client_conn.unwrap(),
            shutdown,
            served,
            _endpoints: (server, client),
        }
    }

    /// Opens the control stream, which stays open while the result lives.
    async fn settings(&self) -> quinn::SendStream {
        let mut wire = BytesMut::from(&[0x00][..]);
        Frame::Settings(Settings::new()).encode(&mut wire);
        let mut control = self.client.open_uni().await.unwrap();
        control.write_all(&wire).await.unwrap();
        control
    }

    /// Opens a request stream and sends a header section on it.
    async fn open(&self, fields: &[(&str, &str)]) -> (quinn::SendStream, Reply) {
        let (mut send, recv) = self.client.open_bi().await.unwrap();
        send.write_all(&headers(fields)).await.unwrap();
        (send, Reply::new(recv))
    }

    /// Sends a request without content and returns its status and content.
    async fn get(&self) -> (String, Vec<u8>) {
        let (mut send, reply) = self.open(&GET).await;
        send.finish().unwrap();
        reply.read().await.unwrap()
    }

    /// Accepts the control stream of the server.
    async fn control(&self) -> Reply {
        loop {
            let mut stream = self.client.accept_uni().await.unwrap();
            let mut ty = [0xff];
            stream.read_exact(&mut ty).await.unwrap();
            if ty == [0x00] {
                return Reply::new(stream);
            }
        }
    }

    /// The code that the server closes the connection with.
    async fn close_code(&self) -> u64 {
        match self.client.closed().await {
            quinn::ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
            other => panic!("not closed by the application: {other}"),
        }
    }

    /// Shuts the server down and expects a clean end.
    async fn stop(self) {
        self.shutdown.cancel();
        assert_eq!(self.close_code().await, 0x0100);
        self.served
            .recv_timeout(Duration::from_secs(5))
            .expect("the server ends")
            .expect("without an error");
    }
}

fn headers(fields: &[(&str, &str)]) -> Bytes {
    let fields: Vec<_> = fields
        .iter()
        .map(|(name, value)| {
            (
                Bytes::copy_from_slice(name.as_bytes()),
                Bytes::copy_from_slice(value.as_bytes()),
            )
        })
        .collect();
    let mut wire = BytesMut::new();
    Frame::Headers(Encoder::new(0, false).encode_section(0, &fields).block).encode(&mut wire);
    wire.freeze()
}

fn data(payload: &'static [u8]) -> Bytes {
    let mut wire = BytesMut::new();
    Frame::Data(Bytes::from_static(payload)).encode(&mut wire);
    wire.freeze()
}

/// The response side of a request stream.
struct Reply {
    recv: quinn::RecvStream,
    decoder: FrameDecoder,
}

impl Reply {
    fn new(recv: quinn::RecvStream) -> Self {
        Self {
            recv,
            decoder: FrameDecoder::new(),
        }
    }

    /// The next frame, `None` at the end, or the code of a reset.
    async fn frame(&mut self) -> Result<Option<Frame>, u64> {
        loop {
            if let Some(frame) = self.decoder.next_frame().unwrap() {
                return Ok(Some(frame));
            }
            match self.recv.read_chunk(usize::MAX, true).await {
                Ok(Some(chunk)) => self.decoder.extend(chunk.bytes),
                Ok(None) => {
                    assert!(!self.decoder.is_mid_frame(), "a frame is cut short");
                    return Ok(None);
                }
                Err(quinn::ReadError::Reset(code)) => return Err(code.into_inner()),
                Err(error) => panic!("{error}"),
            }
        }
    }

    /// Reads a control stream up to its GOAWAY.
    async fn goaway(&mut self) -> u64 {
        loop {
            if let Some(Frame::Goaway(id)) = self.frame().await.unwrap() {
                return id;
            }
        }
    }

    /// The status of the next response head.
    async fn status(&mut self) -> Result<String, u64> {
        let Some(Frame::Headers(block)) = self.frame().await? else {
            panic!("expected a response head");
        };
        let fields = Decoder::new(0, 0)
            .decode_block(&block, 0, 0)
            .unwrap()
            .unwrap();
        assert_eq!(fields[0].0, ":status");
        Ok(String::from_utf8(fields[0].1.to_vec()).unwrap())
    }

    /// Reads a response to its end.
    async fn read(mut self) -> Result<(String, Vec<u8>), u64> {
        let status = self.status().await?;
        let mut content = Vec::new();
        while let Some(frame) = self.frame().await? {
            let Frame::Data(data) = frame else {
                panic!("unexpected {frame:?}");
            };
            content.extend_from_slice(&data);
        }
        Ok((status, content))
    }
}

/// A test that waits for something that never happens fails.
async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), future)
        .await
        .expect("the test takes too long")
}

// Requirement: a handler that does not read the body holds the client back,
// and one that reads it gets all of it, also when it is one long frame.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_data_frame_is_streamed_with_backpressure() {
    const LEN: usize = 64 * 1024 * 1024;
    within(async {
        let (read, may_read) = kanal::bounded_async::<()>(1);
        let pair = Pair::new(Http3Options::new(), move |request| {
            let may_read = may_read.clone();
            Box::pin(async move {
                may_read.recv().await.unwrap();
                let len = body_len(request.into_body()).await;
                respond(format!("{len:?}"))
            })
        })
        .await;
        let _control = pair.settings().await;
        let (mut send, reply) = pair.open(&POST).await;
        // The type and a 4 byte length.
        let mut frame = BytesMut::from(&[0x00][..]);
        frame.extend_from_slice(&(LEN as u32 | 0b10 << 30).to_be_bytes());
        send.write_all(&frame).await.unwrap();

        let chunk = vec![0; 64 * 1024];
        let mut sent = 0;
        while let Ok(written) =
            tokio::time::timeout(Duration::from_millis(300), send.write(&chunk)).await
        {
            sent += written.unwrap();
        }
        assert!(sent < 8 * 1024 * 1024, "{sent} bytes without a reader");

        read.send(()).await.unwrap();
        while sent < LEN {
            let len = chunk.len().min(LEN - sent);
            send.write_all(&chunk[..len]).await.unwrap();
            sent += len;
        }
        send.finish().unwrap();
        let expected = format!("Ok({LEN})").into_bytes();
        assert_eq!(reply.read().await.unwrap(), ("200".into(), expected));
        pair.stop().await;
    })
    .await;
}

// Requirement: a large response arrives whole.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_response_arrives_whole() {
    const LEN: usize = 32 * 1024 * 1024;
    within(async {
        let pair = Pair::new(Http3Options::new(), |_| {
            Box::pin(async { respond(vec![7; LEN]) })
        })
        .await;
        let _control = pair.settings().await;
        let (_, content) = pair.get().await;
        assert!(content.len() == LEN && content.iter().all(|byte| *byte == 7));
        pair.stop().await;
    })
    .await;
}

// Requirement: content that is longer or shorter than `content-length` makes
// the request malformed (RFC 9114 Section 4.1.2). The application gets an
// error, never the end of a body, and no byte beyond the declared length.
#[tokio::test(flavor = "multi_thread")]
async fn content_must_match_content_length() {
    within(async {
        let (seen_tx, seen) = kanal::unbounded_async();
        let pair = Pair::new(Http3Options::new(), move |request| {
            let seen_tx = seen_tx.clone();
            Box::pin(async move {
                let mut body = request.into_body();
                let mut content = Vec::new();
                let mut failed = false;
                while let Some(frame) = body.frame().await {
                    match frame.map(http_body::Frame::into_data) {
                        Ok(Ok(data)) => content.extend_from_slice(&data),
                        Ok(Err(_trailers)) => {}
                        Err(_) => failed = true,
                    }
                }
                seen_tx.send((content, failed)).await.unwrap();
                respond("done")
            })
        })
        .await;
        let _control = pair.settings().await;
        let trailers = headers(&[("x-end", "1")]);
        for (length, body, content, malformed) in [
            ("5", vec![data(b"hel"), data(b"lo")], &b"hello"[..], false),
            ("5", vec![data(b"hello"), trailers.clone()], b"hello", false),
            ("0", vec![], b"", false),
            ("5", vec![data(b"hel")], b"hel", true),
            ("5", vec![], b"", true),
            ("5", vec![data(b"hel"), trailers], b"hel", true),
            ("5", vec![data(b"hello"), data(b"x")], b"hello", true),
        ] {
            let mut fields = POST.to_vec();
            fields.push(("content-length", length));
            let (mut send, reply) = pair.open(&fields).await;
            for frame in body {
                send.write_all(&frame).await.unwrap();
            }
            // Refused when the server has already stopped the stream.
            let _ = send.finish();
            let expected = if malformed {
                Err(0x010e)
            } else {
                Ok(("200".into(), b"done".to_vec()))
            };
            assert_eq!(reply.read().await, expected, "{length} {content:?}");
            assert_eq!(seen.recv().await.unwrap(), (content.to_vec(), malformed));
        }
        // The connection goes on.
        assert_eq!(pair.get().await.0, "200");
        pair.stop().await;
    })
    .await;
}

// Requirement: a connection error in a request body closes the connection
// with its code, also when the application ignores the body error.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_error_in_a_body_closes_the_connection() {
    for (bytes, code) in [
        // A SETTINGS frame, and a DATA frame that the end cuts short.
        (&[0x04, 0x00][..], 0x0105),
        (&[0x00, 0x05, b'x'], 0x0106),
    ] {
        within(async {
            let pair = Pair::new(Http3Options::new(), |request| {
                Box::pin(async move {
                    let _ = body_len(request.into_body()).await;
                    std::future::pending().await
                })
            })
            .await;
            let _control = pair.settings().await;
            let (mut send, _reply) = pair.open(&POST).await;
            send.write_all(bytes).await.unwrap();
            send.finish().unwrap();
            assert_eq!(pair.close_code().await, code);
        })
        .await;
    }
}

// Requirement: a response does not wait for the SETTINGS of the client
// (RFC 9114 Section 7.2.4.2).
#[tokio::test(flavor = "multi_thread")]
async fn a_response_does_not_wait_for_settings() {
    within(async {
        let pair = Pair::new(Http3Options::new(), |_| Box::pin(async { respond("ok") })).await;
        assert_eq!(pair.get().await, ("200".into(), b"ok".to_vec()));
        pair.stop().await;
    })
    .await;
}

// Requirement: a response that waits for the client to read does not keep the
// request body from being read, as the client may wait for that first.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_is_read_while_the_response_waits() {
    const LEN: usize = 16 * 1024 * 1024;
    static CHUNK: [u8; 64 * 1024] = [0; 64 * 1024];
    within(async {
        let (read_tx, read) = kanal::bounded_async(1);
        let pair = Pair::new(Http3Options::new(), move |request| {
            let read_tx = read_tx.clone();
            Box::pin(async move {
                zincio::spawn(async move {
                    // Lets the response fill the window of the client first.
                    zincio::time::sleep(Duration::from_millis(300)).await;
                    let len = body_len(request.into_body()).await;
                    read_tx.send(len).await.unwrap();
                });
                respond(vec![7; LEN])
            })
        })
        .await;
        let _control = pair.settings().await;
        let (mut send, reply) = pair.open(&POST).await;
        for _ in 0..LEN / CHUNK.len() {
            send.write_all(&data(&CHUNK)).await.unwrap();
        }
        send.finish().unwrap();
        assert_eq!(read.recv().await.unwrap(), Ok(LEN as u64));
        assert_eq!(reply.read().await.unwrap().1.len(), LEN);
        pair.stop().await;
    })
    .await;
}

// Requirement: at a shutdown, the requests that were accepted are answered.
// The GOAWAY names the first request that is not, and such a request is
// rejected in both directions, so the client knows that it can retry it (RFC
// 9114 Sections 4.1.1 and 5.2).
#[tokio::test(flavor = "multi_thread")]
async fn a_shutdown_answers_accepted_requests_and_rejects_later_ones() {
    within(async {
        let (finish, may_finish) = kanal::bounded_async::<()>(1);
        let (started_tx, started) = kanal::bounded_async::<()>(1);
        let pair = Pair::new(Http3Options::new(), move |_| {
            let may_finish = may_finish.clone();
            let started_tx = started_tx.clone();
            Box::pin(async move {
                started_tx.send(()).await.unwrap();
                may_finish.recv().await.unwrap();
                respond("ok")
            })
        })
        .await;
        let _control = pair.settings().await;
        let (mut send, accepted) = pair.open(&GET).await;
        send.finish().unwrap();
        started.recv().await.unwrap();
        let mut control = pair.control().await;
        pair.shutdown.cancel();
        assert_eq!(control.goaway().await, 4);

        let (send, rejected) = pair.open(&POST).await;
        assert_eq!(rejected.read().await, Err(0x010b));
        assert_eq!(
            send.stopped().await.unwrap().map(quinn::VarInt::into_inner),
            Some(0x010b)
        );

        finish.send(()).await.unwrap();
        assert_eq!(
            accepted.read().await.unwrap(),
            ("200".into(), b"ok".to_vec())
        );
        pair.stop().await;
    })
    .await;
}

// Requirement: a GOAWAY of a server that accepted nothing says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_shutdown_without_requests_accepts_none() {
    within(async {
        let pair = Pair::new(Http3Options::new(), |_| Box::pin(async { respond("ok") })).await;
        let _control = pair.settings().await;
        let mut control = pair.control().await;
        let (id, ()) = tokio::join!(control.goaway(), async { pair.shutdown.cancel() });
        assert_eq!(id, 0);
        pair.stop().await;
    })
    .await;
}
