//! Requests whose end is not clear.

use std::io::{Read as _, Write as _};

use super::support::{RawBackend, connect, get};
use super::{Lab, upstream};

struct Framing {
    lab: Lab,
    backend: RawBackend,
}

impl Framing {
    fn new() -> Self {
        let lab = Lab::new();
        // This backend takes a body for another request, so a connection that is
        // used again could hide the request after it.
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        let backend = RawBackend::start("127.0.0.1:0", &lab.ca, &lab.server, response);
        Self { lab, backend }
    }

    fn proxy(&self) -> String {
        let url = format!("https://localhost:{}", self.backend.address.port());
        upstream(&url, &self.lab.ca, &self.lab.ca.client("edge"), "")
    }

    /// The request lines that the backend got since the last call. It takes the
    /// body of a request for another one, which is left out here.
    fn request_lines(&self) -> Vec<String> {
        self.backend
            .take_seen()
            .iter()
            .filter_map(|seen| seen.head.lines().next().map(str::to_owned))
            .filter(|line| line.ends_with(" http/1.1"))
            .collect()
    }
}

/// Sends `bytes` and returns the status of each response, once the server has
/// ended the connection.
fn statuses(port: u16, bytes: &str) -> Vec<String> {
    let mut stream = connect(port).unwrap();
    stream.write_all(bytes.as_bytes()).unwrap();
    let mut answer = Vec::new();
    // The server can reset the connection, because it does not read the rest.
    let _reset = stream.read_to_end(&mut answer);
    String::from_utf8_lossy(&answer)
        .split("HTTP/1.")
        .skip(1)
        .map(|response| response[2..5].to_owned())
        .collect()
}

// Requirement: if the end of a request is not clear, no module and no backend
// gets it, and nothing after it counts as a request.
#[test]
fn a_request_without_a_clear_end_is_refused() {
    let framing = Framing::new();
    let (port, edge) = framing.lab.edge(&framing.proxy());
    let next = "GET /next HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\r\n";
    for (version, fields, body, status) in [
        ("1.1", "Content-Length: 3, 3", "", "400"),
        ("1.1", "Content-Length: 0\r\nContent-Length: 3", "", "400"),
        (
            "1.1",
            "Content-Length: 3\r\nContent-Length: 3",
            "abc",
            "400",
        ),
        ("1.1", "Content-Length: 3x", "", "400"),
        ("1.1", "Content-Length: +0", "", "400"),
        ("1.1", "Content-Length: -3", "", "400"),
        ("1.1", "Content-Length: 99999999999999999999", "", "400"),
        ("1.1", "Content-Length:", "", "400"),
        (
            "1.0",
            "Connection: keep-alive\r\nContent-Length: 3, 3",
            "",
            "400",
        ),
        (
            "1.1",
            "Content-Length: 3\r\nTransfer-Encoding: chunked",
            "0\r\n\r\n",
            "400",
        ),
        (
            "1.0",
            "Connection: keep-alive\r\nTransfer-Encoding: chunked",
            "0\r\n\r\n",
            "400",
        ),
        ("1.1", "Transfer-Encoding: identity", "", "501"),
        ("1.1", "Transfer-Encoding: xchunked", "", "501"),
        (
            "1.1",
            "Transfer-Encoding: gzip, chunked",
            "0\r\n\r\n",
            "501",
        ),
        (
            "1.1",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity",
            "0\r\n\r\n",
            "501",
        ),
    ] {
        for method in ["GET", "PUT", "POST"] {
            let request = format!(
                "{method} / HTTP/{version}\r\nHost: app.example\r\n{fields}\r\n\r\n{body}{next}"
            );
            assert_eq!(statuses(port, &request), [status], "{method} {fields:?}");
        }
    }
    assert_eq!(framing.request_lines(), [""; 0]);
    assert!(edge.log().contains("Invalid request framing"));
    assert_eq!(get(port, "app.example", &[]).status, 200);
}

// Requirement: trailers belong to the request before them, also if the client did
// not announce them.
#[test]
fn trailers_are_not_a_request() {
    let framing = Framing::new();
    let (port, _edge) = framing.lab.edge(&framing.proxy());
    let next = "GET /next HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\r\n";
    let request = |announced: &str, trailers: &str| {
        format!(
            "PUT / HTTP/1.1\r\nHost: app.example\r\nTransfer-Encoding: chunked\r\n{announced}\r\n\
             3\r\nabc\r\n0\r\n{trailers}\r\n{next}"
        )
    };
    let trailers = "a:GET /trailer HTTP/1.1\r\nHost: app.example\r\n";
    for announced in ["", "Trailer: a\r\n"] {
        assert_eq!(
            statuses(port, &request(announced, trailers)),
            ["200", "200"]
        );
        assert_eq!(
            framing.request_lines(),
            ["put / http/1.1", "get /next http/1.1"]
        );
    }
}
