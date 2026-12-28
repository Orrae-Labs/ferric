//! What Ferron takes for a request on an HTTP/1 connection.

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::support::{Ferron, connect, free_port, get_path, tls_client, wait_until};
use super::{ECHO, GLOBAL, Lab};

const NEXT: &str = "GET /next HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";

struct Server {
    port: u16,
    process: Ferron,
    _dir: tempfile::TempDir,
}

impl Server {
    fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let port = free_port();
        let config = format!("{GLOBAL}\n*:{port} {{\nconsole_log\n{ECHO}\n}}\n");
        let process = Ferron::start(dir.path(), "http1", port, &config);
        Self {
            port,
            process,
            _dir: dir,
        }
    }

    /// Sends `bytes` and returns the status of each response, once the server has ended the
    /// connection.
    fn statuses(&self, bytes: &str) -> Vec<String> {
        let mut stream = connect(self.port).unwrap();
        stream.write_all(bytes.as_bytes()).unwrap();
        let mut answer = Vec::new();
        // The server can reset the connection, because it does not read the rest.
        let _reset = stream.read_to_end(&mut answer);
        String::from_utf8_lossy(&answer)
            .split("HTTP/1.1 ")
            .skip(1)
            .map(|response| response[..3].to_owned())
            .collect()
    }
}

// Requirement: RFC 9112 sections 3.2, 6.1 and 6.3. Nothing after a refused request counts as a
// request.
#[test]
fn a_request_without_a_clear_end_or_host_is_refused() {
    let server = Server::start();
    for (fields, status) in [
        ("Host: a\r\nContent-Length: 3, 3", "400"),
        ("Host: a\r\nContent-Length: 0\r\nContent-Length: 3", "400"),
        ("Host: a\r\nContent-Length: +3", "400"),
        (
            "Host: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked",
            "400",
        ),
        ("Host: a\r\nTransfer-Encoding: xchunked", "501"),
        ("Accept: */*", "400"),
        ("Host: a\r\nHost: b", "400"),
    ] {
        let request = format!("POST / HTTP/1.1\r\n{fields}\r\n\r\n{NEXT}");
        assert_eq!(server.statuses(&request), [status], "{fields:?}");
    }
    for reason in [
        "400 request error: Invalid request framing: more than one Content-Length header",
        "501 request error: Invalid request framing: the Transfer-Encoding is not just `chunked`",
        "400 request error: bad request: no Host header",
    ] {
        wait_until(reason, || server.process.log().contains(reason));
    }
    assert_eq!(server.statuses(NEXT), ["200"]);
}

// Requirement: RFC 9112 sections 7.1.2 and 9.3. Trailers belong to the request before them, also if
// the client did not announce them, and the connection goes on after a chunked body.
#[test]
fn trailers_are_not_a_request() {
    let server = Server::start();
    let post = |trailers: &str| {
        format!(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n\
             3\r\nabc\r\n0\r\n{trailers}\r\n"
        )
    };
    let trailers = post("x:GET /trailer HTTP/1.1\r\nHost: b\r\n");
    let requests = [post(""), trailers, NEXT.to_owned()].concat();
    assert_eq!(server.statuses(&requests), ["200", "200", "200"]);
}

// Requirement: RFC 9112 section 2.2. Lines end with CRLF, and empty ones before a request do not
// count.
#[test]
fn a_line_without_crlf_is_refused() {
    let server = Server::start();
    let request = format!("GET / HTTP/1.1\r\nHost: a\n\r\n{NEXT}");
    assert_eq!(server.statuses(&request), ["400"]);
    assert_eq!(server.statuses(&format!("\r\n\r\n{NEXT}")), ["200"]);
}

// Requirement: a client gets the answer to a request that Ferron answers without its body, also if
// it waits for the answer before it sends the body.
#[test]
fn an_answer_does_not_wait_for_the_body() {
    let server = Server::start();
    for fields in [
        "Content-Length: 3",
        "Content-Length: 3\r\nExpect: 100-continue",
        "Transfer-Encoding: chunked",
    ] {
        let request = format!("POST / HTTP/1.1\r\nHost: a\r\n{fields}\r\n\r\n");
        let start = Instant::now();
        assert_eq!(server.statuses(&request), ["200"], "{fields:?}");
        assert!(start.elapsed() < Duration::from_secs(5), "{fields:?}");
    }
}

/// A backend that announces ten bytes, but sends only three.
fn start_broken_backend() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                head.extend(byte);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
                .unwrap();
        }
    });
    port
}

// Requirement: RFC 9112 section 9.8. The closure alert of TLS tells the client that it got
// everything, so it comes after a complete response, and not after one that broke off.
#[test]
fn a_tls_connection_ends_with_a_closure_alert_only_after_a_complete_response() {
    let lab = Lab::new();
    let port = free_port();
    let tls = format!(
        "tls \"{}\" \"{}\"",
        lab.server.cert.display(),
        lab.server.key.display()
    );
    let config = format!(
        "{GLOBAL}\n*:{port} {{\n{tls}\nlocation \"/broken\" {{\nproxy \"http://127.0.0.1:{}\"\n}}\n\
         location \"/whole\" {{\n{ECHO}\n}}\n}}\n",
        start_broken_backend()
    );
    let _server = Ferron::start(lab.path(), "http1", port, &config);
    for (request, is_complete) in [
        (
            "GET /whole HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            true,
        ),
        ("GET /whole HTTP/1.0\r\nHost: localhost\r\n\r\n", true),
        (
            "GET /whole HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1, 1\r\n\r\n",
            true,
        ),
        (
            "GET /broken HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            false,
        ),
    ] {
        let mut stream = tls_client(connect(port).unwrap(), &lab.ca.roots(), None);
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = Vec::new();
        let result = stream.read_to_end(&mut response);
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1."), "{request:?}: {result:?}");
        assert_eq!(
            result.is_ok(),
            is_complete,
            "{request:?}: {result:?} {response}"
        );
    }
}

// Requirement: RFC 9110 section 9.3.2. A response to HEAD has no body, also if it is an error page
// from a file, so the next response on the connection stays in its place.
#[test]
fn a_response_to_head_has_no_body() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("page.html"), "the error page").unwrap();
    std::fs::write(dir.path().join("file.txt"), "the file").unwrap();
    let port = free_port();
    let root = dir.path().display();
    let config = format!(
        "{GLOBAL}\n*:{port} {{\nroot \"{root}\"\nerror_page 404 \"{root}/page.html\"\n}}\n"
    );
    let _server = Ferron::start(dir.path(), "http1", port, &config);
    for path in ["/missing", "/file.txt"] {
        let mut stream = connect(port).unwrap();
        let request = format!(
            "HEAD {path} HTTP/1.1\r\nHost: a\r\n\r\n\
             GET /file.txt HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut text = String::new();
        stream.read_to_string(&mut text).unwrap();
        let (_, rest) = text.split_once("\r\n\r\n").unwrap();
        assert!(rest.starts_with("HTTP/1.1 200 "), "{path}: {text}");
        assert!(rest.ends_with("\r\n\r\nthe file"), "{path}: {text}");
    }
}

// Requirement: RFC 9112 section 9.6. A client gets the whole response although something from it is
// still unread when Ferron ends the connection.
#[test]
fn a_last_response_arrives_whole() {
    const SIZE: usize = 16 << 20;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("file.bin"), vec![b'x'; SIZE]).unwrap();
    let port = free_port();
    let config = format!(
        "{GLOBAL}\n*:{port} {{\nroot \"{}\"\nlocation \"/no\" {{\nstatus 403\n}}\n}}\n",
        dir.path().display()
    );
    let _server = Ferron::start(dir.path(), "http1", port, &config);

    // An empty line after the request, as some clients send it
    let mut stream = connect(port).unwrap();
    stream
        .write_all(b"GET /file.bin HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    stream.write_all(b"\r\n").unwrap();
    let mut response = Vec::new();
    let mut buffer = vec![0; 1 << 16];
    loop {
        let read = stream.read(&mut buffer).unwrap();
        if read == 0 {
            break;
        }
        response.extend_from_slice(&buffer[..read]);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(response.len() > SIZE, "{} bytes", response.len());

    // A client that reads nothing before it has sent the whole body
    let mut stream = connect(port).unwrap();
    stream
        .write_all(
            format!("POST /no HTTP/1.1\r\nHost: a\r\nContent-Length: {SIZE}\r\n\r\n").as_bytes(),
        )
        .unwrap();
    for part in vec![b'x'; SIZE].chunks(1 << 20) {
        stream.write_all(part).unwrap();
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
}

/// A backend that never answers. Tells when Ferron ends the connection.
fn start_silent_backend() -> (u16, mpsc::Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (event_tx, event_rx) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let event_tx = event_tx.clone();
            std::thread::spawn(move || {
                let mut head = [0; 1024];
                assert_ne!(stream.read(&mut head).unwrap(), 0);
                event_tx.send(()).unwrap();
                while stream.read(&mut head).is_ok_and(|read| read > 0) {}
                event_tx.send(()).unwrap();
            });
        }
    });
    (port, event_rx)
}

// Requirement: a client that has left does not keep a request to a backend that never answers.
#[test]
fn a_request_ends_when_its_client_leaves() {
    const LIMIT: Duration = Duration::from_secs(20);
    let dir = tempfile::tempdir().unwrap();
    let (backend, events) = start_silent_backend();
    let port = free_port();
    let config = format!(
        "{GLOBAL}\n*:{port} {{\nlocation \"/silent\" {{\nproxy \"http://127.0.0.1:{backend}\"\n}}\n\
         location \"/echo\" {{\n{ECHO}\n}}\n}}\n"
    );
    let _server = Ferron::start(dir.path(), "http1", port, &config);
    let silent = "GET /silent HTTP/1.1\r\nHost: a\r\n\r\n";
    for (requests, earliest, latest) in [
        // The client sends the end of the stream when it closes.
        (silent.to_owned(), 9, 20),
        // It resets the connection, because it has not read the first response.
        (
            format!("GET /echo HTTP/1.1\r\nHost: a\r\n\r\n{silent}"),
            0,
            5,
        ),
    ] {
        let mut stream = connect(port).unwrap();
        stream.write_all(requests.as_bytes()).unwrap();
        events.recv_timeout(LIMIT).unwrap();
        let start = Instant::now();
        drop(stream);
        events.recv_timeout(LIMIT).unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_secs(earliest) && elapsed < Duration::from_secs(latest),
            "{requests:?}: {elapsed:?}"
        );
    }
}

// Requirement: RFC 9112 section 6.3. A backend response with a transfer coding is as long as that
// says, whatever its `Content-Length` is, also when the cache serves it.
#[test]
fn a_transfer_coding_overrides_the_length_of_a_backend_response() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut head = [0; 1024];
            // Ferron can also open a connection without a request.
            if stream.read(&mut head).is_ok_and(|read| read > 0) {
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\
                          Cache-Control: max-age=60\r\nConnection: close\r\n\r\n\
                          b\r\nhello world\r\n0\r\n\r\n",
                    )
                    .unwrap();
            }
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let config = format!(
        "{GLOBAL}\n*:{port} {{\nlocation \"/cached\" {{\ncache\n\
         proxy \"http://127.0.0.1:{backend}\"\n}}\n\
         location \"/direct\" {{\nproxy \"http://127.0.0.1:{backend}\"\n}}\n}}\n"
    );
    let _server = Ferron::start(dir.path(), "http1", port, &config);
    for path in ["/direct", "/cached", "/cached"] {
        let response = get_path(port, path).unwrap();
        assert_eq!(response.status, 200, "{path}");
        assert!(
            response.text.contains("hello world"),
            "{path}: {response:?}"
        );
        assert!(
            !response.text.contains("length: 3\r\n"),
            "{path}: {response:?}"
        );
    }
}

/// A backend that answers each request with `body` in one chunk.
fn start_chunked_backend(body: &str) -> u16 {
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
        body.len()
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut head = [0; 1024];
            // Ferron can also open a connection without a request.
            if stream.read(&mut head).is_ok_and(|read| read > 0) {
                // The answer to HEAD ends after its header section.
                let end = if head.starts_with(b"HEAD ") {
                    response.find("\r\n\r\n").unwrap() + 4
                } else {
                    response.len()
                };
                stream.write_all(&response.as_bytes()[..end]).unwrap();
            }
        }
    });
    port
}

// Requirement: RFC 9112 section 6.1. An HTTP/1.0 client never gets a transfer coding. A body of
// unknown length ends with the connection, whoever produced it.
#[test]
fn an_http_1_0_client_never_gets_a_transfer_coding() {
    let text = "hello world ".repeat(10_000);
    let backend = start_chunked_backend(&text);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("file.txt"), &text).unwrap();
    let port = free_port();
    let proxy = format!("proxy \"http://127.0.0.1:{backend}\"");
    let config = format!(
        "{GLOBAL}\n*:{port} {{\nroot \"{}\"\nlocation \"/proxied\" {{\n{proxy}\n}}\n\
         location \"/compressed\" {{\ndynamic_compressed\n{proxy}\n}}\n}}\n",
        dir.path().display()
    );
    let _server = Ferron::start(dir.path(), "http1", port, &config);
    let exchange = |method: &str, path: &str, version: &str| {
        let mut stream = connect(port).unwrap();
        let request = format!(
            "{method} {path} HTTP/{version}\r\nHost: a\r\nAccept-Encoding: gzip\r\n\
             Connection: {}\r\n\r\n",
            // Without a length, only the response to GET has to end the connection.
            if (method, version) == ("GET", "1.0") {
                "keep-alive"
            } else {
                "close"
            }
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        let end = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let body = response.split_off(end);
        (String::from_utf8(response).unwrap().to_lowercase(), body)
    };
    for (path, is_gzip) in [
        ("/file.txt", true),
        ("/compressed", true),
        ("/proxied", false),
    ] {
        // The same body has an unknown length: HTTP/1.1 needs chunks for it.
        let (head, _) = exchange("GET", path, "1.1");
        assert!(head.contains("transfer-encoding: chunked\r\n"), "{head}");

        for method in ["GET", "HEAD"] {
            let (head, body) = exchange(method, path, "1.0");
            assert!(head.starts_with("http/1.0 200 "), "{method} {path}: {head}");
            assert!(!head.contains("transfer-encoding"), "{path}: {head}");
            assert!(!head.contains("content-length"), "{path}: {head}");
            assert!(head.contains("connection: close\r\n"), "{path}: {head}");
            if method == "HEAD" {
                assert_eq!(body, b"", "{path}");
            } else if is_gzip {
                assert!(head.contains("content-encoding: gzip\r\n"), "{head}");
                assert_eq!(body[..2], [0x1f, 0x8b], "{path}");
                // gzip ends with the size of the content.
                let size = u32::try_from(text.len()).unwrap().to_le_bytes();
                assert_eq!(body[body.len() - 4..], size, "{path}");
            } else {
                assert_eq!(body, text.as_bytes(), "{path}");
            }
        }
    }
}

// Requirement: RFC 9112 section 8. The end of the connection ends the body for an HTTP/1.0 client,
// so a body that breaks off must end differently.
#[test]
fn an_http_1_0_client_notices_a_body_that_breaks_off() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut head = [0; 1024];
            // Ferron can also open a connection without a request.
            if let Ok(read) = stream.read(&mut head)
                && read > 0
            {
                let end = if head.starts_with(b"GET /whole") {
                    "0\r\n\r\n"
                } else {
                    ""
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n{end}"
                );
                stream.write_all(response.as_bytes()).unwrap();
            }
        }
    });
    let lab = Lab::new();
    let (port, tls_port) = (free_port(), free_port());
    let proxy = format!("proxy \"http://127.0.0.1:{backend}\"");
    let config = format!(
        "{GLOBAL}\n*:{port} {{\n{proxy}\n}}\n\
         *:{tls_port} {{\ntls \"{}\" \"{}\"\n{proxy}\n}}\n",
        lab.server.cert.display(),
        lab.server.key.display()
    );
    let _server = Ferron::start(lab.path(), "http1", port, &config);
    for (path, is_whole) in [("/whole", true), ("/broken", false)] {
        let request = format!("GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n");
        let mut stream = connect(port).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = Vec::new();
        let result = stream.read_to_end(&mut response);
        assert_eq!(result.is_ok(), is_whole, "{path}: {result:?}");
        if is_whole {
            assert!(response.ends_with(b"\r\n\r\nhello"), "{response:?}");
        }

        let mut stream = tls_client(connect(tls_port).unwrap(), &lab.ca.roots(), None);
        stream.write_all(request.as_bytes()).unwrap();
        let result = stream.read_to_end(&mut Vec::new());
        assert_eq!(result.is_ok(), is_whole, "TLS {path}: {result:?}");
    }
}

// Requirement: RFC 9112 section 9.6. A client gets the whole last response, also if it sends
// something after Ferron has written the end of it, but before that arrives.
#[cfg(target_os = "linux")]
#[test]
fn a_last_response_on_its_way_arrives_whole() {
    const SIZE: usize = 150_000;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("file.bin"), vec![b'x'; SIZE]).unwrap();
    let port = free_port();
    // The system takes the whole response at once, but the client has little room for it.
    let config = format!(
        "{}\n*:{port} {{\nroot \"{}\"\n}}\n",
        GLOBAL.replace("tcp {", "tcp {\n        send_buf 1000000"),
        dir.path().display()
    );
    let _server = Ferron::start(dir.path(), "http1", port, &config);
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    socket.connect(&address.into()).unwrap();
    let mut stream = std::net::TcpStream::from(socket);
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream
        .write_all(b"GET /file.bin HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    stream.write_all(b"\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    assert!(response.len() > SIZE, "{} bytes", response.len());
}
