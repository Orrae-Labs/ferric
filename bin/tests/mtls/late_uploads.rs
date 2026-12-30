//! Uploads that a backend neither reads nor refuses after its answer.

use std::io::Write as _;
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::Mutex;

use super::http3_backend::{Backend, Options, REQUEST_CANCELLED, Upload};
use super::support::{Ferric, connect, free_port, get, read_head, wait_until};
use super::{GLOBAL, Lab, assert_ok, upstream};

/// More than the windows and the buffers of the sockets take.
const LENGTH: usize = 1_000_000_000;

/// How long Ferric lets such an upload go on.
const LIMIT: Duration = Duration::from_secs(10);

/// A cleartext HTTP/2 backend. It answers each POST with 413 at once, and reads nothing
/// of the body.
struct Http2Backend {
    address: SocketAddr,
    /// How each upload ended.
    ends: Arc<Mutex<Vec<Option<h2::Reason>>>>,
}

impl Http2Backend {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let ends = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&ends);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(serve(stream, Arc::clone(&log)));
                }
            });
        });
        Self { address, ends }
    }
}

async fn serve(
    stream: tokio::net::TcpStream,
    ends: Arc<Mutex<Vec<Option<h2::Reason>>>>,
) -> Result<(), h2::Error> {
    let mut connection = h2::server::handshake(stream).await?;
    while let Some(request) = connection.accept().await {
        let (request, mut respond) = request?;
        let is_post = request.method() == http::Method::POST;
        let mut response = http::Response::new(());
        *response.status_mut() =
            http::StatusCode::from_u16(if is_post { 413 } else { 200 }).unwrap_or_default();
        let mut stream = respond.send_response(response, false)?;
        stream.send_data(Bytes::from_static(b"page"), true)?;
        if is_post {
            let ends = Arc::clone(&ends);
            tokio::spawn(async move {
                let mut body = request.into_body();
                // The window stays used up.
                let end = loop {
                    match body.data().await {
                        Some(Ok(_)) => {}
                        Some(Err(error)) => break error.reason(),
                        None => break None,
                    }
                };
                ends.lock().push(end);
            });
        }
    }
    Ok(())
}

/// A cleartext HTTP/1.1 backend that answers with 413, and reads only the head.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn start_http1_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            read_head(&mut stream).unwrap();
            stream
                .write_all(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            // Without an end, so that only Ferric can close it.
            std::thread::spawn(move || {
                std::thread::park();
                drop(stream);
            });
        }
    });
    address
}

/// Sends a POST to `path`, reads the answer, sends as much of the body as Ferric takes
/// without a backend that reads, and leaves.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn abandon_upload(port: u16, path: &str) {
    let mut client = connect(port).unwrap();
    write!(
        client,
        "POST {path} HTTP/1.1\r\nHost: a.example\r\nContent-Length: {LENGTH}\r\n\r\n"
    )
    .unwrap();
    let head = String::from_utf8(read_head(&mut client).unwrap()).unwrap();
    assert!(head.starts_with("HTTP/1.1 413"), "{head}");
    client
        .set_write_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let piece = vec![b'x'; 65_536];
    let mut left = LENGTH;
    while let Ok(length) = client.write(&piece) {
        left = left.checked_sub(length).unwrap();
    }
}

// Requirement: a client can cancel what the server does not take after its answer (RFC
// 9114 section 4.1.1). Ferric does so, also if only its client knows that nobody will send
// the rest, and other requests go on.
#[test]
fn a_late_upload_to_an_http3_backend_is_reset() {
    let lab = Lab::new();
    let backend = Backend::start(&lab, Options::default());
    let identity = lab.ca.client("edge");
    let (port, _edge) = lab.edge(&format!(
        "http3_only\n{}",
        upstream(&backend.url(), &lab.ca, &identity, "")
    ));
    let start = Instant::now();
    for _ in 0..3 {
        abandon_upload(port, "/unread-upload");
    }
    wait_until("the uploads are reset", || backend.uploads().len() == 3);
    let took = start.elapsed();
    assert!(took < LIMIT + Duration::from_secs(5), "{took:?}");
    assert!(
        backend
            .uploads()
            .iter()
            .all(|end| *end == Upload::Reset(REQUEST_CANCELLED)),
        "{:?}",
        backend.uploads()
    );
    assert_ok(&get(port, "a.example", &[]), "page");
}

fn http2_edge(lab: &Lab, backend: &Http2Backend) -> (u16, Ferric) {
    let port = free_port();
    let config = format!(
        "{GLOBAL}\n*:{port} {{\nproxy {{\nupstream \"http://{}\"\nhttp2_only\n}}\n}}\n",
        backend.address
    );
    (port, Ferric::start(lab.path(), "edge", port, &config))
}

// Requirement: the same for HTTP/2 backends (RFC 9113 section 8.1).
#[test]
fn a_late_upload_to_an_http2_backend_ends() {
    let lab = Lab::new();
    let backend = Http2Backend::start();
    let (port, _edge) = http2_edge(&lab, &backend);
    let start = Instant::now();
    for _ in 0..3 {
        abandon_upload(port, "/");
    }
    wait_until("the uploads end", || backend.ends.lock().len() == 3);
    let took = start.elapsed();
    assert!(took < LIMIT + Duration::from_secs(5), "{took:?}");
    assert_ok(&get(port, "a.example", &[]), "page");
}

// Requirement: the same for HTTP/1.1 backends, whose connection is of no use then (RFC
// 9112 section 9.3).
#[test]
fn a_late_upload_to_an_http1_backend_ends() {
    let lab = Lab::new();
    let backend = start_http1_backend();
    let (port, edge) = lab.edge(&format!("upstream \"http://{backend}\""));
    let before = edge.open_files();
    let start = Instant::now();
    for _ in 0..3 {
        abandon_upload(port, "/");
    }
    assert!(edge.open_files() > before);
    wait_until("the uploads end", || edge.open_files() <= before);
    let took = start.elapsed();
    assert!(took < LIMIT + Duration::from_secs(5), "{took:?}");
}

// Requirement: such an upload is no work for a client, so a stop does not wait for it.
#[test]
fn a_stop_does_not_wait_for_a_late_upload() {
    let lab = Lab::new();
    let http3 = Backend::start(&lab, Options::default());
    let identity = lab.ca.client("edge");
    let proxy = upstream(&http3.url(), &lab.ca, &identity, "");
    let (port, mut edge) = lab.edge(&format!("http3_only\n{proxy}"));
    abandon_upload(port, "/unread-upload");
    let start = Instant::now();
    edge.stop();
    let _status = edge.exit_status();
    let took = start.elapsed();
    assert!(took < Duration::from_secs(3), "{took:?}");

    let http2 = Http2Backend::start();
    let http1 = start_http1_backend();
    for (port, mut edge) in [
        http2_edge(&lab, &http2),
        lab.edge(&format!("upstream \"http://{http1}\"")),
    ] {
        abandon_upload(port, "/");
        let start = Instant::now();
        edge.stop();
        let _status = edge.exit_status();
        let took = start.elapsed();
        assert!(took < Duration::from_secs(3), "{took:?}");
    }
}
