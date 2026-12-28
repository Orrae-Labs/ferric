//! What Ferron takes for a request on an HTTP/1 connection.

use std::io::{Read as _, Write as _};

use std::time::{Duration, Instant};

use super::support::{Ferron, connect, free_port};
use super::{ECHO, GLOBAL};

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
    let log = server.process.log();
    for reason in [
        "400 request error: Invalid request framing: more than one Content-Length header",
        "501 request error: Invalid request framing: the Transfer-Encoding is not just `chunked`",
        "400 request error: bad request: no Host header",
    ] {
        assert!(log.contains(reason), "{log}");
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
