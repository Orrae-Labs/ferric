//! When a connection to a backend serves more than one request.

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::TcpListener;

use super::support::{Ferron, RawBackend, free_port, get, get_path, wait_until};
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
        let _edge = Ferron::start(lab.path(), "edge", port, &config);
        for _ in 0..5 {
            assert_eq!(get(port, "app.example", &[]).status, 200, "{setting}");
        }
        let has = |text: &str, name: &str, value: &str| {
            text.lines()
                .any(|line| line.starts_with(name) && line.ends_with(value))
        };
        wait_until(&format!("the gauges for {setting}"), || {
            let text = get_path(metrics, "/metrics").map_or_else(|e| e.to_string(), |r| r.text);
            has(&text, "ferron_proxy_pool_idle", " 1")
                && has(&text, "ferron_proxy_pool_outstanding", " 0")
        });
    }
}
