//! Requests whose end is not clear.

use std::io::{Read as _, Write as _};

use bytes::Bytes;
use http::Request;

use super::support::{
    Ferric, RawBackend, block_on, connect, free_port, get, http3_client, tls_client,
};
use super::{GLOBAL, Lab, upstream};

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

// Requirement: a length that does not match the DATA frames never reaches a
// backend as a request that it would wait for the rest of.
#[test]
fn a_wrong_length_over_http2_or_http3_does_not_reach_later_requests() {
    let framing = Framing::new();
    let port = free_port();
    let config = |protocols: &str, tls: &str| {
        format!(
            "{GLOBAL}\n*:{port} {{\nconsole_log\n{tls}\nhttp {{\nprotocols {protocols}\n}}\n\
             proxy {{\ncircuit_breaker false\n{}\n}}\n}}\n",
            framing.proxy()
        )
    };
    let dir = framing.lab.path();
    let requests: [(&[&str], &str); 6] = [
        (&["40"], ""),
        (&["40"], "abc"),
        (&["3"], "abcdefgh"),
        (&["0"], "abc"),
        (&["40, 40"], ""),
        (&["3", "3"], "abc"),
    ];
    let request = |method: &str, scheme: &str, lengths: &[&str]| {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("{scheme}://localhost:{port}/"));
        for length in lengths {
            request = request.header("content-length", *length);
        }
        request.body(()).unwrap()
    };
    let assert_clean = || {
        for line in framing.request_lines() {
            assert!(
                ["get / http/1.1", "put / http/1.1"].contains(&line.as_str()),
                "{line}"
            );
        }
    };

    {
        let _edge = Ferric::start(dir, "edge", port, &config("h2c", ""));
        for method in ["GET", "PUT"] {
            for (lengths, body) in requests {
                block_on(async {
                    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                        .await
                        .unwrap();
                    let (mut client, connection) = h2::client::handshake(stream).await.unwrap();
                    tokio::spawn(connection);
                    let bad = request(method, "http", lengths);
                    let (response, mut data) = client.send_request(bad, body.is_empty()).unwrap();
                    if !body.is_empty() {
                        // The edge may have refused the stream already.
                        let _refused = data.send_data(Bytes::from_static(body.as_bytes()), true);
                    }
                    if let Ok(response) = response.await {
                        assert_ne!(response.status(), 200, "{method} {lengths:?} {body:?}");
                    }
                    let good = request("GET", "http", &[]);
                    let mut client = client.ready().await.unwrap();
                    let (response, _) = client.send_request(good, true).unwrap();
                    assert_eq!(response.await.unwrap().status(), 200);
                });
                assert_clean();
            }
        }
    }

    let tls = format!(
        "tls \"{}\" \"{}\"",
        framing.lab.server.cert.display(),
        framing.lab.server.key.display()
    );
    let _edge = Ferric::start(dir, "edge", port, &config("h1 h3", &tls));
    for method in ["GET", "PUT"] {
        for (lengths, body) in requests {
            block_on(async {
                let mut client = http3_client(framing.lab.ca.roots(), port).await;
                let bad = request(method, "https", lengths);
                let mut stream = client.send_request(bad).await.unwrap();
                if !body.is_empty() {
                    let _refused = stream.send_data(Bytes::from_static(body.as_bytes())).await;
                }
                let _refused = stream.finish().await;
                // Nobody asks for the DATA of an empty body, so it is only ignored.
                if let Ok(response) = stream.recv_response().await
                    && lengths != ["0"]
                {
                    assert_ne!(response.status(), 200, "{method} {lengths:?} {body:?}");
                }
                let mut stream = client
                    .send_request(request("GET", "https", &[]))
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
                assert_eq!(stream.recv_response().await.unwrap().status(), 200);
            });
            assert_clean();
        }
    }
}

// Requirement: if a file becomes shorter during a download, the client can tell
// that it has only a part, and does not take the next response for the rest.
#[test]
fn a_file_that_becomes_shorter_ends_the_connection() {
    const SIZE: u64 = 64 << 20;

    let lab = Lab::new();
    let port = free_port();
    let root = lab.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let config = format!(
        "{GLOBAL}\n*:{port} {{\ntls \"{}\" \"{}\"\nroot \"{}\"\n}}\n",
        lab.server.cert.display(),
        lab.server.key.display(),
        root.display()
    );
    let _edge = Ferric::start(lab.path(), "edge", port, &config);
    for coding in ["identity", "gzip"] {
        let file = std::fs::File::create(root.join("large.txt")).unwrap();
        // Text that does not compress well enough to fit into the buffers.
        let mut state = 1_u32;
        let text: Vec<u8> = std::iter::repeat_with(|| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            b'0' + (state >> 26).to_le_bytes()[0]
        })
        .take(usize::try_from(SIZE).unwrap())
        .collect();
        (&file).write_all(&text).unwrap();

        let mut client = tls_client(connect(port).unwrap(), &lab.ca.roots(), None);
        for (path, connection) in [("large.txt", "keep-alive"), ("missing", "close")] {
            let request = format!(
                "GET /{path} HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: {coding}\r\n\
                 Connection: {connection}\r\n\r\n"
            );
            client.write_all(request.as_bytes()).unwrap();
        }
        let mut answer = vec![0; 1 << 16];
        client.read_exact(&mut answer).unwrap();
        file.set_len(1).unwrap();
        // The connection can end without a TLS closure alert.
        let _cut_off = client.read_to_end(&mut answer);

        let start = String::from_utf8_lossy(&answer[..1024]).to_lowercase();
        assert!(start.starts_with("http/1.1 200"), "{start}");
        let announced = if coding == "gzip" {
            assert!(!answer.ends_with(b"\r\n0\r\n\r\n"), "the body has an end");
            "transfer-encoding: chunked".to_owned()
        } else {
            format!("content-length: {SIZE}")
        };
        assert!(start.contains(&announced), "{start}");
        assert!(answer.len() < text.len());
        let responses = answer.windows(9).filter(|part| part == b"HTTP/1.1 ");
        assert_eq!(responses.count(), 1, "{coding}");
    }
}

// Requirement: an error handler gets the request without its body, and also
// without what announces the body. The backend of the error handler answers
// before it has read a body, and gets the next request in full.
#[test]
fn an_error_handler_does_not_wait_for_the_body() {
    let framing = Framing::new();
    let port = free_port();
    // Takes the request, and ends the connection without an answer.
    let broken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = broken.local_addr().unwrap();
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = broken.accept() {
            let mut request: Vec<u8> = Vec::new();
            let mut buffer = [0; 1024];
            while !request.windows(80).any(|part| part == [b'x'; 80]) {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(length) => request.extend(&buffer[..length]),
                }
            }
        }
    });
    let config = format!(
        "{GLOBAL}\n*:{port} {{\nproxy {{\ncircuit_breaker false\n\
         upstream \"http://{address}\"\n}}\n\
         handle_error 502 503 {{\nproxy {{\n{}\n}}\n}}\n}}\n",
        framing.proxy()
    );
    let _edge = Ferric::start(framing.lab.path(), "edge", port, &config);
    let content = "x".repeat(80);
    for (fields, body) in [
        ("Content-Length: 80\r\n", content.clone()),
        (
            "Transfer-Encoding: chunked\r\nTrailer: a\r\nExpect: 100-continue\r\n",
            format!("50\r\n{content}\r\n0\r\na: b\r\n\r\n"),
        ),
    ] {
        for method in ["GET", "PUT", "POST"] {
            let request = format!(
                "{method} /upload HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\
                 {fields}\r\n{body}"
            );
            let answer = statuses(port, &request);
            assert_eq!(answer.last().unwrap(), "200", "{answer:?}");
            let next = "GET /next HTTP/1.1\r\nHost: app.example\r\nContent-Length: 80\r\n\
                        Connection: close\r\n\r\n";
            assert_eq!(statuses(port, &format!("{next}{content}")), ["200"]);

            let seen = framing.backend.take_seen();
            let lines: Vec<_> = seen
                .iter()
                .map(|seen| seen.head.lines().next().unwrap_or_default().to_owned())
                .collect();
            let upload = format!("{} /upload http/1.1", method.to_lowercase());
            assert_eq!(lines, [upload.as_str(), "get /next http/1.1"], "{fields}");
            for name in [
                "transfer-encoding",
                "trailer",
                "expect",
                "content-length: 80",
            ] {
                assert!(!seen[0].head.contains(name), "{}", seen[0].head);
            }
        }
    }
}
