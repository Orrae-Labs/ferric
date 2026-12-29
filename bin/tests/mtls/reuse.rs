//! When a connection to a backend serves more than one request.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;

use super::support::{Ferric, RawBackend, connect, exchange, free_port, get, get_path, wait_until};
use super::{ECHO, Lab, assert_ok, edge_config, upstream};

const CHUNKED: &str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
     5\r\nhello\r\n0\r\nX-Sum: 1\r\n\r\n";

/// The backend connection that each of three requests used, one after the
/// other, with mutual TLS and room for one connection.
fn connections_of_three_requests(response: &'static str) -> Vec<usize> {
    let lab = Lab::new();
    let backend = RawBackend::start("127.0.0.1:0", &lab.ca, &lab.server, response);
    let (port, _edge) = lab.edge(&upstream(
        &format!("https://{}", backend.address),
        &lab.ca,
        &lab.ca.client("edge"),
        "limit 1",
    ));
    for _ in 0..3 {
        assert_ok(&get(port, "app.example", &[]), "hello");
    }
    let seen = backend.take_seen();
    assert!(seen.iter().all(|request| request.client_cert.is_some()));
    seen.iter().map(|request| request.connection).collect()
}

#[test]
fn chunked_responses_share_a_connection_with_mutual_tls() {
    assert_eq!(connections_of_three_requests(CHUNKED), [0, 0, 0]);
    // The backend announces the end of the connection, but leaves it open.
    let last = "HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n\
                5\r\nhello\r\n0\r\n\r\n";
    assert_eq!(connections_of_three_requests(last), [0, 1, 2]);
}

#[test]
fn chunked_responses_share_a_connection_without_tls() {
    let lab = Lab::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    // Serves one connection only.
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        for line in BufReader::new(stream.try_clone().unwrap()).lines() {
            if line.unwrap().is_empty() {
                stream.write_all(CHUNKED.as_bytes()).unwrap();
            }
        }
    });
    let (port, _edge) = lab.edge(&format!("upstream \"http://{address}\""));
    for _ in 0..3 {
        assert_ok(&get(port, "app.example", &[]), "hello");
    }
}

#[test]
fn the_pool_metrics_count_one_idle_connection_after_the_requests() {
    let lab = Lab::new();
    let identity = lab.ca.client("edge");
    let chunked = RawBackend::start("127.0.0.1:0", &lab.ca, &lab.server, CHUNKED);
    let (http2_port, _http2_backend) = lab.backend(ECHO);
    for (setting, url) in [
        ("http2 false", format!("https://{}", chunked.address)),
        ("http2_only true", format!("https://localhost:{http2_port}")),
    ] {
        let (port, metrics) = (free_port(), free_port());
        let proxy = format!(
            "{setting}\n{}",
            upstream(&url, &lab.ca, &identity, "limit 1")
        );
        let config = edge_config(port, &proxy).replacen(
            "runtime {",
            &format!(
                "observability {{\nprovider prometheus\nendpoint_listen \"127.0.0.1:{metrics}\"\n}}\n\
                 runtime {{"
            ),
            1,
        );
        let _edge = Ferric::start(lab.path(), "edge", port, &config);
        for _ in 0..5 {
            assert_eq!(get(port, "app.example", &[]).status, 200, "{setting}");
        }
        let has = |text: &str, name: &str, value: &str| {
            text.lines()
                .any(|line| line.starts_with(name) && line.ends_with(value))
        };
        wait_until(&format!("the gauges for {setting}"), || {
            let text = get_path(metrics, "/metrics").map_or_else(|e| e.to_string(), |r| r.text);
            has(&text, "ferric_proxy_pool_idle", " 1.0")
                && has(&text, "ferric_proxy_pool_outstanding", " 0.0")
        });
    }
}

/// When a [`HastyBackend`] closes a connection.
#[derive(Clone, Copy)]
enum Closes {
    /// This long after the first response, whatever comes.
    After(Duration),
    /// When no request came for this long.
    WhenIdle(Duration),
}

/// A cleartext backend that does not keep its connections for long.
struct HastyBackend {
    address: SocketAddr,
    /// The bodies of the requests that it read.
    bodies: Arc<Mutex<Vec<String>>>,
}

impl HastyBackend {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn start(closes: Closes) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&bodies);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let log = Arc::clone(&log);
                std::thread::spawn(move || Self::serve(&stream.unwrap(), closes, &log));
            }
        });
        Self { address, bodies }
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn serve(
        stream: &TcpStream,
        closes: Closes,
        bodies: &Mutex<Vec<String>>,
    ) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream);
        loop {
            let mut length = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line)? == 0 {
                    return Ok(());
                }
                let line = line.to_ascii_lowercase();
                if let Some(value) = line.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body)?;
            bodies.lock().push(String::from_utf8(body).unwrap());
            (&*stream).write_all(CHUNKED.as_bytes())?;
            match closes {
                Closes::After(time) => {
                    std::thread::sleep(time);
                    return Ok(());
                }
                Closes::WhenIdle(time) => stream.set_read_timeout(Some(time))?,
            }
        }
    }
}

// Requirement: a backend may close its idle connections. That is no failure of
// the backend, and it gets each POST at most once and as a whole.
#[test]
fn a_backend_that_closes_idle_connections_stays_available() {
    let lab = Lab::new();
    let ms = Duration::from_millis;
    for (closes, pauses) in [
        (Closes::After(ms(1)), [0, 1, 2, 3].map(ms)),
        (Closes::WhenIdle(ms(20)), [16, 18, 20, 22].map(ms)),
    ] {
        let backend = HastyBackend::start(closes);
        let (port, edge) = lab.edge(&format!(
            "circuit_breaker {{\nmax_fails 1\nopen_duration \"1h\"\n}}\n\
             upstream \"http://{}\"",
            backend.address
        ));
        let mut answered = Vec::new();
        for index in 0..200 {
            let body = format!("{index:04}{}", "x".repeat(20_000));
            let request = format!(
                "POST / HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let response = exchange(connect(port).unwrap(), &request).unwrap();
            // A request that was on its way when the backend closed the
            // connection cannot be sent again.
            match response.status {
                200 => answered.push(body),
                502 => {}
                status => panic!("{status}"),
            }
            std::thread::sleep(pauses[index % pauses.len()]);
        }
        assert!(answered.len() > 100, "{}", answered.len());
        let mut received = backend.bodies.lock().clone();
        received.sort_unstable();
        assert!(received.is_sorted_by(|a, b| a < b), "a POST came twice");
        assert!(answered.iter().all(|body| received.contains(body)));
        assert!(!edge.log().contains("circuit opened"));
    }
}

// Requirement: a response that cannot have a body is complete after its
// headers, also if they tell the length of the body that a GET would get.
#[test]
fn a_response_without_a_body_is_not_truncated() {
    let lab = Lab::new();
    for (method, status) in [
        ("HEAD", "200 OK"),
        ("GET", "304 Not Modified"),
        ("GET", "204 No Content"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let connections = Arc::new(Mutex::new(0));
        let count = Arc::clone(&connections);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                *count.lock() += 1;
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.unwrap());
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap() > 0 {
                        if line == "\r\n" {
                            let head = format!("HTTP/1.1 {status}\r\nContent-Length: 5\r\n\r\n");
                            reader.get_mut().write_all(head.as_bytes()).unwrap();
                        }
                        line.clear();
                    }
                });
            }
        });
        let (port, edge) = lab.edge(&format!("upstream \"http://{address}\""));
        for _ in 0..3 {
            let request =
                format!("{method} / HTTP/1.1\r\nHost: app.example\r\nConnection: close\r\n\r\n");
            let response = exchange(connect(port).unwrap(), &request).unwrap();
            assert!(status.starts_with(&response.status.to_string()));
        }
        assert_eq!(*connections.lock(), 1, "{method} {status}");
        assert!(!edge.log().contains("ended prematurely"), "{}", edge.log());
    }
}

// Requirement: new connections with a client certificate resume the TLS session of
// earlier ones, and none resumes a session from before a reload, which can
// belong to another certificate.
#[test]
fn connections_with_a_client_certificate_resume_tls_sessions() {
    let lab = Lab::new();
    let identity = lab.ca.client("edge");
    let backend = RawBackend::start(
        "127.0.0.1:0",
        &lab.ca,
        &lab.server,
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello",
    );
    let (port, edge) = lab.edge(&upstream(
        &format!("https://{}", backend.address),
        &lab.ca,
        &identity,
        "",
    ));
    let request = || {
        assert_ok(&get(port, "app.example", &[]), "hello");
        let seen = backend.take_seen().remove(0);
        (seen.resumed, seen.client_cert.unwrap())
    };
    let old = identity.chain().remove(0);
    assert_eq!(request(), (false, old.clone()));
    for _ in 0..3 {
        assert_eq!(request(), (true, old.clone()));
    }

    let renewed = lab.ca.client("edge-renewed");
    let new = renewed.chain().remove(0);
    identity.replace_with(&renewed);
    edge.reload();
    let mut resumed = false;
    wait_until("the edge presents the new certificate", || {
        let (is_resumed, certificate) = request();
        resumed = is_resumed;
        certificate == new
    });
    assert!(!resumed);
    assert_eq!(request(), (true, new));
}
