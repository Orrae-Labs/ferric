//! Uploads that fail, because of the client or because of the backend.

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::support::{
    Ferron, Response, block_on, connect, exchange, free_port, get, get_path, http3_client,
    tls_client, wait_until,
};
use super::{GLOBAL, Lab, assert_ok, upstream};

const BREAKER: &str = "circuit_breaker {\nmax_fails 3\nopen_duration \"1h\"\n}\n";

/// What a [`Backend`] does with an upload.
#[derive(Clone, Copy)]
enum Upload {
    /// Reads all of it, and answers then.
    Read,
    /// Waits before each answer, also without an upload.
    Slow(Duration),
    /// Resets the connection in the middle of it.
    Reset,
}

/// A cleartext backend that answers a request after its body.
struct Backend {
    address: SocketAddr,
    /// How many uploads have started.
    uploads: Arc<AtomicUsize>,
}

impl Backend {
    fn start(upload: Upload) -> Self {
        Self::start_on(TcpListener::bind("127.0.0.1:0").unwrap(), upload)
    }

    fn start_on(listener: TcpListener, upload: Upload) -> Self {
        let address = listener.local_addr().unwrap();
        let uploads = Arc::new(AtomicUsize::new(0));
        let started = Arc::clone(&uploads);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let started = Arc::clone(&started);
                std::thread::spawn(move || serve(stream.unwrap(), upload, &started));
            }
        });
        Self { address, uploads }
    }

    fn wait_for_uploads(&self, count: usize) {
        wait_until("the backend got the upload", || {
            self.uploads.load(Ordering::SeqCst) == count
        });
    }
}

fn serve(mut stream: TcpStream, upload: Upload, started: &AtomicUsize) -> std::io::Result<()> {
    loop {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            head.extend(byte);
        }
        if head.starts_with(b"POST") {
            started.fetch_add(1, Ordering::SeqCst);
            match upload {
                Upload::Read | Upload::Slow(_) => stream.read_exact(&mut [0; 10])?,
                // Closing a socket with unread data resets the connection.
                Upload::Reset => return stream.read_exact(&mut [0; 1]),
            }
        }
        if let Upload::Slow(delay) = upload {
            std::thread::sleep(delay);
        }
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")?;
    }
}

/// Starts an edge with a port for HTTP/1.1 and one for cleartext HTTP/2, which
/// share one backend.
fn edge(lab: &Lab, proxy: &str) -> (u16, u16, Ferron) {
    let (http1, http2) = (free_port(), free_port());
    let config = format!(
        "{GLOBAL}\n*:{http1} {{\nconsole_log\nproxy {{\n{proxy}\n}}\n}}\n\
         *:{http2} {{\nconsole_log\nhttp {{\nprotocols h2c\n}}\nproxy {{\n{proxy}\n}}\n}}\n"
    );
    (
        http1,
        http2,
        Ferron::start(lab.path(), "edge", http1, &config),
    )
}

const POST: &str = "POST / HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\
     Content-Length: 10\r\n\r\nabc";
const CHUNKED_POST: &str = "POST / HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\
     Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n";

/// Sends the start of an upload over HTTP/1.1, and no more.
fn break_off_http1(
    port: u16,
    start: &str,
    wait_for_backend: impl FnOnce(),
) -> std::io::Result<Response> {
    let mut stream = connect(port).unwrap();
    stream.write_all(start.as_bytes()).unwrap();
    wait_for_backend();
    stream.shutdown(Shutdown::Write).unwrap();
    exchange(stream, "")
}

const END_STREAM: u8 = 1;

/// Starts an upload over HTTP/2 with the first `start` of its 10 bytes.
fn start_http2(port: u16, start: &[u8]) -> TcpStream {
    const HEADERS: u8 = 1;
    const SETTINGS: u8 = 4;
    const END_HEADERS: u8 = 4;

    // POST, http, /, then `:authority` and `content-length` as literals.
    let mut fields = vec![0x83, 0x86, 0x84, 0x41, 11];
    fields.extend(b"app.example");
    fields.extend([0x0f, 0x0d, 2]);
    fields.extend(b"10");

    let mut stream = connect(port).unwrap();
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .unwrap();
    for frame in [
        http2_frame(SETTINGS, 0, 0, &[]),
        http2_frame(HEADERS, END_HEADERS, 1, &fields),
        http2_frame(0, 0, 1, start),
    ] {
        stream.write_all(&frame).unwrap();
    }
    stream
}

fn http2_frame(kind: u8, flags: u8, stream: u8, payload: &[u8]) -> Vec<u8> {
    let length = u8::try_from(payload.len()).unwrap();
    let mut frame = vec![0, 0, length, kind, flags, 0, 0, 0, stream];
    frame.extend(payload);
    frame
}

/// Sends the start of an upload over HTTP/2, and cancels the stream. The
/// connection stays open until the result is dropped.
fn cancel_http2(port: u16, wait_for_backend: impl FnOnce()) -> TcpStream {
    const RST_STREAM: u8 = 3;
    const CANCEL: [u8; 4] = [0, 0, 0, 8];

    let mut stream = start_http2(port, b"abc");
    wait_for_backend();
    stream
        .write_all(&http2_frame(RST_STREAM, 0, 1, &CANCEL))
        .unwrap();
    stream
}

/// The settings to reach `backend` over HTTP/1.1, and over HTTP/2 through
/// another Ferron.
fn over_both_protocols(lab: &Lab, backend: &Backend) -> (String, String, Ferron) {
    let cleartext = format!("upstream \"http://{}\"", backend.address);
    let (middle_port, middle) = lab.backend(&format!("proxy {{\n{BREAKER}{cleartext}\n}}"));
    let http2 = format!(
        "http2_only true\n{}",
        upstream(
            &format!("https://localhost:{middle_port}"),
            &lab.ca,
            &lab.ca.client("edge"),
            "",
        )
    );
    (cleartext, http2, middle)
}

const LATENCY_BREAKER: &str = "algorithm p2c_ewma\n\
     circuit_breaker {\nmax_fails 1\nopen_duration \"1h\"\nlatency_threshold \"0.5s\"\n}\n";

/// Longer than the latency threshold.
const PAUSE: Duration = Duration::from_millis(900);

// Requirement: slow clients cannot make a fast backend look slow.
#[test]
fn slow_clients_do_not_count_as_latency_of_the_backend() {
    let lab = Lab::new();
    let backend = Backend::start(Upload::Read);
    let (cleartext, http2, _middle) = over_both_protocols(&lab, &backend);
    for proxy in [cleartext, http2] {
        let metrics = free_port();
        let proxy = format!("{LATENCY_BREAKER}{proxy}");
        let (http1, http2) = (free_port(), free_port());
        let observability = format!(
            "observability {{\nprovider prometheus\nendpoint_listen \"127.0.0.1:{metrics}\"\n}}"
        );
        let config = format!(
            "{GLOBAL}\n*:{http1} {{\n{observability}\nproxy {{\n{proxy}\n}}\n}}\n\
             *:{http2} {{\nconsole_log\nhttp {{\nprotocols h2c\n}}\nproxy {{\n{proxy}\n}}\n}}\n"
        );
        let edge = Ferron::start(lab.path(), "edge", http1, &config);

        // HTTP/1.1, with a declared length and without one.
        for (start, end) in [
            (POST, "defghij"),
            (CHUNKED_POST, "7\r\ndefghij\r\n0\r\n\r\n"),
        ] {
            let mut stream = connect(http1).unwrap();
            stream.write_all(start.as_bytes()).unwrap();
            std::thread::sleep(PAUSE);
            assert_eq!(exchange(stream, end).unwrap().status, 200);
        }
        // The answer comes before the end of the stream.
        for start in [&b"abc"[..], b"abcdefghij"] {
            let mut stream = start_http2(http2, start);
            std::thread::sleep(PAUSE);
            let end = http2_frame(0, END_STREAM, 1, &b"abcdefghij"[start.len()..]);
            stream.write_all(&end).unwrap();
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(edge.log().matches("\"POST / HTTP/2.0\" 200").count(), 2);
        assert_ok(&get(http1, "app.example", &[]), "ok");

        let text = get_path(metrics, "/metrics").unwrap().text;
        let latency: f64 = text
            .lines()
            .find(|line| line.starts_with("ferron_proxy_lb_ewma_latency{"))
            .and_then(|line| line.rsplit(' ').next()?.parse().ok())
            .unwrap();
        assert!(latency < 0.1, "{latency}");
    }
}

// Requirement: the backend cannot look slow because of a client that reads the
// response slowly.
#[test]
fn a_slow_reader_does_not_count_as_latency_of_the_backend() {
    let lab = Lab::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let body = vec![b'x'; 32 * 1024 * 1024];
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                head.extend(byte);
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(&body).unwrap();
        }
    });
    let (port, _http2_port, _edge) = edge(
        &lab,
        &format!("{LATENCY_BREAKER}upstream \"http://{address}\""),
    );
    for _ in 0..2 {
        let mut stream = connect(port).unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\r\n")
            .unwrap();
        std::thread::sleep(PAUSE);
        assert_eq!(exchange(stream, "").unwrap().status, 200);
    }
}

#[test]
fn a_slow_answer_to_an_upload_counts_as_latency_of_the_backend() {
    let lab = Lab::new();
    let backend = Backend::start(Upload::Slow(PAUSE));
    let (cleartext, http2, _middle) = over_both_protocols(&lab, &backend);
    for proxy in [cleartext, http2] {
        let (port, _http2_port, _edge) = edge(&lab, &format!("{LATENCY_BREAKER}{proxy}"));
        let request = format!("{POST}defghij");
        let response = exchange(connect(port).unwrap(), &request).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(get(port, "app.example", &[]).status, 503);
    }
    // The same without a body.
    let (port, _http2_port, _edge) = edge(
        &lab,
        &format!("{LATENCY_BREAKER}upstream \"http://{}\"", backend.address),
    );
    assert_eq!(
        [(); 2].map(|()| get(port, "app.example", &[]).status),
        [200, 503]
    );
}

// Requirement: clients cannot take a healthy backend away from the others.
#[test]
fn uploads_that_clients_break_off_do_not_open_the_circuit() {
    let lab = Lab::new();
    let backend = Backend::start(Upload::Read);
    let (cleartext, http2, _middle) = over_both_protocols(&lab, &backend);
    let mut uploads = 0;
    for proxy in [cleartext, http2] {
        let (http1_port, http2_port, edge) = edge(&lab, &format!("{BREAKER}{proxy}"));
        assert_ok(&get(http1_port, "app.example", &[]), "ok");
        for request in [POST, CHUNKED_POST] {
            for _ in 0..4 {
                uploads += 1;
                let response =
                    break_off_http1(http1_port, request, || backend.wait_for_uploads(uploads));
                assert_eq!(response.unwrap().status, 400);
            }
        }
        assert_ok(&get(http1_port, "app.example", &[]), "ok");
        let _connections: Vec<TcpStream> = (0..4)
            .map(|_| {
                uploads += 1;
                cancel_http2(http2_port, || backend.wait_for_uploads(uploads))
            })
            .collect();
        wait_until("the edge got each cancellation", || {
            edge.log().matches("\"POST / HTTP/2.0\" 499").count() == 4
        });
        assert_ok(&get(http1_port, "app.example", &[]), "ok");
    }
}

// Requirement: clients can't hide requests from the access log, nor from what
// bans and limits them, when they don't wait for the answer.
#[test]
fn requests_that_clients_give_up_are_logged_and_counted() {
    let lab = Lab::new();
    let backend = Backend::start(Upload::Slow(PAUSE));
    let (tls_port, http2_port) = (free_port(), free_port());
    let host = |protection: &str| {
        format!(
            "console_log\n{protection}\nproxy {{\nupstream \"http://{}\"\n}}",
            backend.address
        )
    };
    let config = |protection: &str| {
        format!(
            "{GLOBAL}\n*:{tls_port} {{\ntls \"{}\" \"{}\"\nhttp {{\nprotocols h1 h3\n}}\n{}\n}}\n\
             *:{http2_port} {{\nhttp {{\nprotocols h2c\n}}\n{}\n}}\n",
            lab.server.cert.display(),
            lab.server.key.display(),
            host(""),
            host(protection),
        )
    };
    let edge = Ferron::start(lab.path(), "edge", tls_port, &config(""));

    // HTTP/2: the client cancels the stream, or closes the connection.
    let cancelled = cancel_http2(http2_port, || backend.wait_for_uploads(1));
    let closed = start_http2(http2_port, b"abc");
    backend.wait_for_uploads(2);
    drop(closed);
    wait_until("both are in the log", || {
        edge.log().matches("\"POST / HTTP/2.0\" 499").count() == 2
    });
    drop(cancelled);

    // HTTP/3
    block_on(async {
        let mut client = http3_client(lab.ca.roots(), tls_port).await;
        let request = http::Request::post(format!("https://localhost:{tls_port}/"))
            .body(())
            .unwrap();
        let mut stream = client.send_request(request).await.unwrap();
        stream
            .send_data(bytes::Bytes::from_static(b"abc"))
            .await
            .unwrap();
        while backend.uploads.load(Ordering::SeqCst) < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        while !edge.log().contains("\"POST / HTTP/3.0\" 499") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });

    // HTTP/1.1 has no cancellation, and the request goes on without the client.
    let mut stream = tls_client(connect(tls_port).unwrap(), &lab.ca.roots(), None);
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    stream.flush().unwrap();
    drop(stream);
    wait_until("it is in the log", || {
        edge.log().contains("\"GET / HTTP/1.1\" ")
    });
    drop(edge);

    for (protection, refusal) in [
        (
            "abuse_protection {\nerror_rate_threshold {\nevents 2\nwindow \"60s\"\n\
             status_codes \"499\"\n}\n}",
            403,
        ),
        ("rate_limit {\nrate 1\nburst 1\nkey remote_address\n}", 429),
    ] {
        let edge = Ferron::start(lab.path(), "edge", tls_port, &config(protection));
        let _streams: Vec<_> = (0..4)
            .map(|_| cancel_http2(http2_port, || std::thread::sleep(PAUSE / 9)))
            .collect();
        wait_until("the client is refused", || {
            edge.log()
                .contains(&format!("\"POST / HTTP/2.0\" {refusal}"))
        });
        assert!(edge.log().contains("\"POST / HTTP/2.0\" 499"));
    }
}

// Requirement: one client cannot keep a backend that works again away from the
// others.
#[test]
fn a_slow_upload_does_not_hold_the_trial_forever() {
    let lab = Lab::new();
    // Nothing listens on the port at first.
    let address = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let proxy = format!(
        "circuit_breaker {{\nmax_fails 1\nopen_duration \"1s\"\n}}\nupstream \"http://{address}\""
    );
    let (port, _http2_port, _edge) = edge(&lab, &proxy);
    let status = || get(port, "app.example", &[]).status;
    assert_ne!(status(), 200);
    assert_eq!(status(), 503);

    let backend = Backend::start_on(TcpListener::bind(address).unwrap(), Upload::Read);
    std::thread::sleep(Duration::from_millis(1200));
    let mut trial = connect(port).unwrap();
    trial.write_all(POST.as_bytes()).unwrap();
    backend.wait_for_uploads(1);
    assert_eq!(status(), 503);
    wait_until("another request makes the trial", || status() == 200);
    drop(trial);
}

// Requirement: a backend that needs longer than `open_duration` for an answer
// can recover, however many requests there are.
#[test]
fn a_slow_backend_recovers_under_load() {
    let lab = Lab::new();
    // Nothing listens on the port at first.
    let address = SocketAddr::from(([127, 0, 0, 1], free_port()));
    let proxy = format!(
        "circuit_breaker {{\nmax_fails 1\nopen_duration \"1s\"\n}}\nupstream \"http://{address}\""
    );
    let (port, _http2_port, edge) = edge(&lab, &proxy);
    assert_ne!(get(port, "app.example", &[]).status, 200);

    let listener = TcpListener::bind(address).unwrap();
    let _backend = Backend::start_on(listener, Upload::Slow(Duration::from_secs(2)));
    std::thread::scope(|scope| {
        wait_until("the circuit is closed", || {
            scope.spawn(|| get(port, "app.example", &[]));
            edge.log().contains("circuit closed after")
        });
    });
}

#[test]
fn a_backend_that_resets_uploads_opens_the_circuit() {
    let lab = Lab::new();
    let backend = Backend::start(Upload::Reset);
    let proxy = format!("{BREAKER}upstream \"http://{}\"", backend.address);
    let (port, _http2_port, _edge) = edge(&lab, &proxy);
    let statuses = [(); 4].map(|()| {
        let request = format!("{POST}defghij");
        exchange(connect(port).unwrap(), &request).unwrap().status
    });
    assert_eq!(statuses, [502, 502, 502, 503]);
}
