//! Backends that Ferric reaches over HTTP/3, with `http3_only`.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use h3_quinn::quinn;
use rcgen::{PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_65};
use zincio_http::Frame;

use super::http3_backend::{Backend, NO_ERROR, Options, REQUEST_CANCELLED, Upload, pattern};
use super::support::{
    Ca, Ferric, Validity, block_on, connect, free_port, get, get_path, http3_client, read_head,
    read_until_closed, upgrade_and_echo, validate, wait_until,
};
use super::{GLOBAL, Lab, assert_ok, edge_config, upstream};

/// A `proxy` block for `backend`, with the certificate of `edge.crt`.
fn proxy(lab: &Lab, backend: &Backend, more: &str) -> String {
    let identity = lab.ca.client("edge");
    format!(
        "http3_only\n{more}\n{}",
        upstream(&backend.url(), &lab.ca, &identity, "")
    )
}

fn start(options: Options) -> (Lab, Backend, u16, Ferric) {
    let lab = Lab::new();
    let backend = Backend::start(&lab, options);
    let (port, edge) = lab.edge(&proxy(&lab, &backend, ""));
    (lab, backend, port, edge)
}

/// Sends a request with a body in several steps.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn begin_post(port: u16, path: &str, length: usize) -> TcpStream {
    let mut stream = connect(port).unwrap();
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\nContent-Length: {length}\r\n\r\n"
    )
    .unwrap();
    stream
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn post(port: u16, path: &str, body: &[u8]) -> (String, Vec<u8>) {
    let mut stream = begin_post(port, path, body.len());
    let mut reading = stream.try_clone().unwrap();
    let answer = std::thread::spawn(move || {
        let head = String::from_utf8(read_head(&mut reading).unwrap()).unwrap();
        let body = read_until_closed(reading).unwrap();
        (head, body)
    });
    // The server can answer before it has all of the body.
    let _refused = stream.write_all(body);
    answer.join().unwrap()
}

/// The content of a chunked body, without a check of its end.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn unchunked(mut body: &[u8]) -> Vec<u8> {
    let mut content = Vec::new();
    while let Some(end) = body.windows(2).position(|window| window == b"\r\n") {
        let (length, rest) = body.split_at(end);
        let length = usize::from_str_radix(std::str::from_utf8(length).unwrap(), 16).unwrap();
        let (chunk, rest) = rest.split_at(2).1.split_at(length);
        if length == 0 {
            break;
        }
        content.extend_from_slice(chunk);
        body = rest.split_at(2).1;
    }
    content
}

// Requirement: the backend gets the client certificate, and well-formed requests (RFC
// 9114 sections 4.2 and 4.3.1). Requests share a connection, also while others on it
// still wait for their response.
#[test]
fn requests_share_a_connection_with_mtls() {
    let lab = Lab::new();
    let backend = Backend::start(&lab, Options::default());
    let identity = lab.ca.client("edge");
    let (port, _edge) = lab.edge(&format!(
        "http3_only\n{}",
        upstream(&backend.url(), &lab.ca, &identity, "")
    ));
    let headers = [
        ("Cookie", "a=1"),
        ("Keep-Alive", "timeout=5"),
        ("X-Kept", "1"),
    ];
    assert_ok(&get(port, "a.example", &headers), "page");
    let seen = &backend.seen()[0];
    assert_eq!(seen.client_cert.as_ref(), identity.chain().first());
    for (name, value) in [
        (":method", Some("GET")),
        (":scheme", Some("https")),
        (":authority", Some("a.example")),
        (":path", Some("/")),
        ("cookie", Some("a=1")),
        ("x-kept", Some("1")),
        ("x-forwarded-for", Some("127.0.0.1")),
        ("host", None),
        ("connection", None),
        ("keep-alive", None),
    ] {
        assert_eq!(seen.field(name), value, "{name}");
    }

    let held: Vec<_> = (0..8)
        .map(|_| std::thread::spawn(move || get_path(port, "/hold").unwrap()))
        .collect();
    wait_until("the backend has all requests", || backend.seen().len() == 9);
    assert_ok(&get(port, "a.example", &[]), "page");
    backend.release(8);
    for request in held {
        assert_ok(&request.join().unwrap(), "held");
    }
    assert!(backend.seen().iter().all(|seen| seen.connection == 0));
}

// Requirement: a client certificate that the backend refuses is a 502, and the log
// names the alert. The same holds for a backend whose certificate is not trusted.
#[test]
fn certificates_are_checked_on_both_sides() {
    let lab = Lab::new();
    let backend = Backend::start(&lab, Options::default());
    let other_ca = Ca::new(lab.path(), "other-ca");
    let expired = lab
        .ca
        .issue("expired", &PKCS_ECDSA_P256_SHA256, Validity::Expired);
    let edge = lab.ca.client("edge");
    let url = backend.url();
    let wrong_name = format!("https://127.0.0.2:{}", backend.address.port());
    let ca_only = format!("ca \"{}\"\nupstream \"{url}\"", lab.ca.cert.display());
    for (proxy, reason) in [
        (ca_only, "CertificateRequired"),
        (
            upstream(&url, &lab.ca, &other_ca.client("edge"), ""),
            "UnknownCA",
        ),
        (upstream(&url, &lab.ca, &expired, ""), "CertificateExpired"),
        (upstream(&url, &other_ca, &edge, ""), "UnknownIssuer"),
        (upstream(&wrong_name, &lab.ca, &edge, ""), "not valid for"),
    ] {
        let (port, edge) = lab.edge(&format!("http3_only\ncircuit_breaker false\n{proxy}"));
        assert_eq!(get(port, "a.example", &[]).status, 502, "{reason}");
        wait_until(&format!("the log says {reason}"), || {
            edge.log().contains(reason)
        });
    }
    assert!(backend.seen().is_empty());

    let ml_dsa = lab.ca.issue("mldsa", &PKCS_ML_DSA_65, Validity::Current);
    let unverified = format!(
        "no_verification\n{}",
        upstream(&wrong_name, &other_ca, &edge, "")
    );
    for proxy in [upstream(&url, &lab.ca, &ml_dsa, ""), unverified] {
        let (port, _edge) = lab.edge(&format!("http3_only\n{proxy}"));
        assert_ok(&get(port, "a.example", &[]), "page");
    }
}

// Requirement: after a reload, new requests use the new certificate files, and a
// request in progress ends on its connection.
#[test]
fn a_reload_changes_the_client_certificate() {
    let lab = Lab::new();
    let backend = Backend::start(&lab, Options::default());
    let identity = lab.ca.client("edge");
    let first = identity.chain();
    let directives = format!(
        "http3_only\n{}",
        upstream(&backend.url(), &lab.ca, &identity, "")
    );
    let (port, edge) = lab.edge(&directives);
    let held = std::thread::spawn(move || get_path(port, "/hold").unwrap());
    wait_until("the backend has the request", || backend.seen().len() == 1);

    identity.replace_with(&lab.ca.client("renewed"));
    edge.reload();
    wait_until("the backend gets the new certificate", || {
        assert_ok(&get(port, "a.example", &[]), "page");
        let seen = backend.seen();
        seen.last().unwrap().client_cert.as_ref() != first.first()
    });
    assert_eq!(
        backend.seen().last().unwrap().client_cert.as_ref(),
        identity.chain().first()
    );
    backend.release(1);
    assert_ok(&held.join().unwrap(), "held");
    wait_until("the old connection ends", || {
        matches!(
            backend.ends()[0],
            Some(quinn::ConnectionError::ApplicationClosed(_))
        )
    });
}

// Requirement: large bodies pass unchanged in both directions, and an early answer
// reaches the client although the backend does not want the rest of the request.
#[test]
fn bodies_pass_in_both_directions() {
    let (_lab, backend, port, _edge) = start(Options::default());
    let body = pattern(20_000_000);
    let (head, echo) = post(port, "/upload", &body);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(unchunked(&echo) == body);
    assert_eq!(backend.uploads(), [Upload::Complete(body.into())]);

    let (head, answer) = post(port, "/ignored-upload", b"short");
    assert!(head.starts_with("HTTP/1.1 413"), "{head}");
    assert_eq!(unchunked(&answer), b"too long");
}

// Requirement: a client that does not read stops the backend, and so does a client
// that leaves.
#[test]
fn a_slow_client_holds_the_backend_back() {
    let (_lab, backend, port, _edge) = start(Options::default());
    let mut client = connect(port).unwrap();
    client
        .write_all(b"GET /endless HTTP/1.1\r\nHost: a.example\r\n\r\n")
        .unwrap();
    read_head(&mut client).unwrap();
    let mut sent = 0;
    let mut since = Instant::now();
    while since.elapsed() < Duration::from_millis(300) {
        let now_sent = backend.sent();
        if now_sent != sent {
            sent = now_sent;
            since = Instant::now();
        }
        // The buffers of the sockets can have some megabytes.
        assert!(sent < 50_000_000, "{sent}");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(sent > 0);
    // Other requests on the connection go on.
    assert_ok(&get(port, "a.example", &[]), "page");
    drop(client);
    wait_until("the backend stops", || !backend.uploads().is_empty());
}

// Requirement: a backend that does not read stops the client.
#[test]
fn a_slow_backend_holds_the_client_back() {
    let (_lab, backend, port, _edge) = start(Options::default());
    let mut client = begin_post(port, "/hold", 1_000_000_000);
    client
        .set_write_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let piece = pattern(65_536);
    let mut sent = 0;
    while let Ok(length) = client.write(&piece) {
        sent += length;
        assert!(sent < 50_000_000, "{sent}");
    }
    backend.release(1);
    let head = String::from_utf8(read_head(&mut client).unwrap()).unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
}

// Requirement: a message that breaks off never looks complete to the other side.
#[test]
fn broken_messages_stay_incomplete() {
    let (_lab, backend, port, _edge) = start(Options::default());
    let mut client = begin_post(port, "/upload", 10);
    client.write_all(b"half").unwrap();
    wait_until("the backend has the request", || !backend.seen().is_empty());
    drop(client);
    wait_until("the backend learns of the end", || {
        !backend.uploads().is_empty()
    });
    assert_eq!(backend.uploads(), [Upload::Reset(REQUEST_CANCELLED)]);

    let mut client = connect(port).unwrap();
    client
        .write_all(b"GET /cut HTTP/1.1\r\nHost: a.example\r\n\r\n")
        .unwrap();
    let answer = read_until_closed(client).unwrap();
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.contains("the first part"), "{answer}");
    assert!(!answer.contains("\r\n0\r\n"), "{answer}");
    assert_ok(&get(port, "a.example", &[]), "page");
}

// Requirement: interim responses and trailers reach the client (RFC 9110 sections
// 15.2 and 6.5), as gRPC and early hints need.
#[test]
fn interim_responses_and_trailers_pass() {
    let lab = Lab::new();
    let backend = Backend::start(&lab, Options::default());
    let port = free_port();
    let config = format!(
        "{GLOBAL}\n*:{port} {{\ntls \"{}\" \"{}\"\nhttp {{\nprotocols h1 h3\n}}\nproxy {{\n{}\n}}\n}}\n",
        lab.server.cert.display(),
        lab.server.key.display(),
        proxy(&lab, &backend, ""),
    );
    let _edge = Ferric::start(lab.path(), "edge", port, &config);
    let mut client = super::support::tls_client(connect(port).unwrap(), &lab.ca.roots(), None);
    client
        .write_all(b"GET /hints HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let interim = String::from_utf8(read_head(&mut client).unwrap()).unwrap();
    assert!(interim.starts_with("HTTP/1.1 103"), "{interim}");
    assert!(interim.contains("</a.css>; rel=preload"), "{interim}");
    let head = String::from_utf8(read_head(&mut client).unwrap()).unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");

    let trailers = block_on(async {
        let mut client = http3_client(lab.ca.roots(), port).await;
        let request = http::Request::get(format!("https://localhost:{port}/trailers"));
        let request = request.body(()).unwrap();
        let mut stream = client.send_request(request).await.unwrap();
        stream.finish().await.unwrap();
        assert_eq!(stream.recv_response().await.unwrap().status(), 200);
        while stream.recv_data().await.unwrap().is_some() {}
        stream.recv_trailers().await.unwrap().unwrap()
    });
    assert_eq!(trailers["grpc-status"], "0");
}

// Requirement: an upgrade becomes an extended CONNECT (RFC 9220), and its ends are
// passed on, also an abrupt one.
#[test]
fn upgrades_become_extended_connects() {
    let (_lab, backend, port, _edge) = start(Options::default());
    let message = "message".repeat(30_000);
    assert_eq!(upgrade_and_echo(port, &message), message);
    let seen = &backend.seen()[0];
    assert_eq!(seen.field(":method"), Some("CONNECT"));
    assert_eq!(seen.field(":protocol"), Some("echo"));
    assert_eq!(seen.field(":scheme"), Some("https"));
    assert_eq!(seen.field("upgrade"), None);

    let mut client = connect(port).unwrap();
    client
        .write_all(
            b"GET /chat HTTP/1.1\r\nHost: a.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
              Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .unwrap();
    let head = String::from_utf8(read_head(&mut client).unwrap()).unwrap();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(head.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), "{head}");
    client.write_all(b"last").unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"lastbye");
    wait_until("both tunnels end", || backend.uploads().len() == 2);
    assert!(
        backend
            .uploads()
            .contains(&Upload::Complete(bytes::Bytes::new()))
    );

    let mut client = connect(port).unwrap();
    client
        .write_all(b"GET /refuse HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, close\r\nUpgrade: echo\r\n\r\n")
        .unwrap();
    let head = String::from_utf8(read_head(&mut client).unwrap()).unwrap();
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    assert!(backend.seen().iter().all(|seen| seen.connection == 0));
}

// Requirement: Ferric asks only a backend that announces extended CONNECT for a tunnel
// (RFC 9220 section 3), and there is no other version to fall back to.
#[test]
fn a_backend_without_extended_connect_gets_no_upgrade() {
    let (_lab, backend, port, edge) = start(Options {
        extended_connect: false,
        ..Options::default()
    });
    let response = get(
        port,
        "a.example",
        &[("Connection", "Upgrade"), ("Upgrade", "echo")],
    );
    assert_eq!(response.status, 502, "{response:?}");
    // The line can come after the response.
    wait_until("the log has the reason", || {
        edge.log().contains("extended CONNECT")
    });
    assert!(backend.seen().is_empty());
}

// Requirement: a connection carries no more requests than the backend allows. Others
// get a new connection instead of waiting.
#[test]
fn the_stream_limit_of_the_backend_is_kept() {
    let (_lab, backend, port, _edge) = start(Options {
        max_requests: 1,
        ..Options::default()
    });
    let held = std::thread::spawn(move || get_path(port, "/hold").unwrap());
    wait_until("the backend has the request", || backend.seen().len() == 1);
    assert_ok(&get(port, "a.example", &[]), "page");
    backend.release(1);
    assert_ok(&held.join().unwrap(), "held");
    let connections: Vec<_> = backend.seen().iter().map(|seen| seen.connection).collect();
    assert_eq!(connections, [0, 1]);
    // The second handshake is a short one (RFC 9001 section 4.5).
    assert_eq!(backend.resumed(), 1);
}

// Requirement: a POST is only sent again if the backend surely did not process it (RFC
// 9114 sections 4.1.1 and 5.2, RFC 9110 section 9.2.2).
#[test]
fn only_an_unprocessed_request_is_sent_again() {
    let (_lab, backend, port, _edge) = start(Options::default());
    let (head, _) = post(port, "/reject-first", b"");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(backend.seen().len(), 2);

    let (_lab, backend, port, _edge) = start(Options::default());
    let (head, _) = post(port, "/close-first", b"");
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    assert_eq!(backend.seen().len(), 1);
    assert_ok(&get(port, "a.example", &[]), "page");
    assert_eq!(backend.seen()[1].connection, 1);
}

// Requirement: after a GOAWAY, requests in progress end, and new ones get a new
// connection (RFC 9114 section 5.2).
#[test]
fn a_goaway_moves_new_requests() {
    let (_lab, backend, port, _edge) = start(Options::default());
    let held = std::thread::spawn(move || get_path(port, "/hold").unwrap());
    wait_until("the backend has the request", || backend.seen().len() == 1);
    backend.send_control(&Frame::Goaway(4));
    wait_until("requests use a new connection", || {
        assert_ok(&get(port, "a.example", &[]), "page");
        backend.seen().last().unwrap().connection == 1
    });
    backend.release(1);
    assert_ok(&held.join().unwrap(), "held");
}

// Requirement: a backend that vanishes without a word fails its requests in a limited
// time, and the pool does not use its connection again.
#[test]
fn a_lost_backend_is_noticed() {
    let (lab, backend, port, _edge) = start(Options::default());
    let options = Options {
        port: backend.address.port(),
        ..Options::default()
    };
    let waiting = std::thread::spawn(move || post(port, "/hold", b""));
    wait_until("the backend has the request", || backend.seen().len() == 1);
    drop(backend);
    let restarted = Backend::start(&lab, options);
    let (head, _) = waiting.join().unwrap();
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    assert_ok(&get(port, "a.example", &[]), "page");
    assert_eq!(restarted.seen().len(), 1);
}

// Requirement: a backend that has crashed says nothing, so requests go to a new connection
// once the old one leaves the packets of a request without an answer for about a second,
// and not only after its idle timeout (RFC 9000 section 10.1).
#[test]
fn a_silent_connection_gets_no_new_requests() {
    let (lab, backend, port, _edge) = start(Options::default());
    let options = Options {
        port: backend.address.port(),
        ..Options::default()
    };
    assert_ok(&get(port, "a.example", &[]), "page");
    drop(backend);
    let _restarted = Backend::start(&lab, options);
    // Nobody can know yet when this one is sent.
    let first = std::thread::spawn(move || get(port, "a.example", &[]));
    std::thread::sleep(Duration::from_millis(1500));
    for _ in 0..3 {
        let start = Instant::now();
        let (head, body) = post(port, "/upload", b"body");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(unchunked(&body), b"body");
        let took = start.elapsed();
        assert!(took < Duration::from_secs(3), "{took:?}");
    }
    assert_ok(&first.join().unwrap(), "page");
}

// Requirement: a backend can work on a request for as long as it wants, and its
// connection stays in use.
#[test]
fn a_slow_answer_does_not_end_the_use_of_a_connection() {
    let (_lab, backend, port, _edge) = start(Options::default());
    let held = std::thread::spawn(move || get_path(port, "/hold").unwrap());
    wait_until("the backend has the request", || backend.seen().len() == 1);
    std::thread::sleep(Duration::from_millis(2500));
    assert_ok(&get(port, "a.example", &[]), "page");
    backend.release(1);
    assert_ok(&held.join().unwrap(), "held");
    assert!(backend.seen().iter().all(|seen| seen.connection == 0));
}

// Requirement: a request with larger header fields than the backend accepts is not sent
// (RFC 9114 section 4.2.2). That is the fault of the request, so the client gets 431 (RFC
// 6585 section 5), and the backend gets neither a retry nor a failure.
#[test]
fn a_request_with_too_large_fields_is_refused() {
    let lab = Lab::new();
    let options = Options {
        max_fields: Some(2000),
        ..Options::default()
    };
    let backend = Backend::start(&lab, options);
    let more = "circuit_breaker {\nmax_fails 1\nopen_duration \"1h\"\n}\n\
                max_retries_per_upstream 2";
    let (port, _edge) = lab.edge(&proxy(&lab, &backend, more));
    assert_ok(&get(port, "a.example", &[]), "page");
    let large = "x".repeat(3000);
    for _ in 0..10 {
        let refused = get(port, "a.example", &[("x-large", &large)]);
        assert_eq!(refused.status, 431, "{refused:?}");
    }
    assert_ok(&get(port, "a.example", &[]), "page");
    assert_eq!(backend.ends().len(), 1);
    assert_eq!(backend.seen().len(), 2);
}

// Requirement: an idle connection closes when its `idle_timeout` is over, also if no
// request comes. The keep-alive of QUIC would hold it open for ever.
#[test]
fn an_idle_connection_closes_in_time() {
    let lab = Lab::new();
    let backend = Backend::start(&lab, Options::default());
    let identity = lab.ca.client("edge");
    let (port, _edge) = lab.edge(&format!(
        "http3_only\n{}",
        upstream(&backend.url(), &lab.ca, &identity, "idle_timeout \"2s\"")
    ));
    assert_ok(&get(port, "a.example", &[]), "page");
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(backend.ends(), [None]);
    std::thread::sleep(Duration::from_millis(3500));
    let Some(quinn::ConnectionError::ApplicationClosed(close)) = &backend.ends()[0] else {
        panic!("{:?}", backend.ends());
    };
    assert_eq!(close.error_code, quinn::VarInt::from_u32(NO_ERROR));
}

// Requirement: a reload closes the idle connections of the old configuration, also if
// nothing uses the backend any more.
#[test]
fn a_reload_closes_idle_connections() {
    let (_lab, backend, port, edge) = start(Options::default());
    assert_ok(&get(port, "a.example", &[]), "page");
    edge.reload_with(&format!(
        "{GLOBAL}\n*:{port} {{\nstatus 200 {{\nbody \"new\"\n}}\n}}\n"
    ));
    let start = Instant::now();
    wait_until("the connection has ended", || backend.ends()[0].is_some());
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_ok(&get(port, "a.example", &[]), "new");
}

// Requirement: larger packets than those of Ethernet are used where the network lets
// them through, in both directions (RFC 9000 section 14.3).
#[test]
fn large_packets_are_used() {
    let (_lab, backend, port, _edge) = start(Options::default());
    let body = pattern(3_000_000);
    let (head, answer) = post(port, "/upload", &body);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(unchunked(&answer) == body);
    let stats = &backend.stats()[0];
    assert_eq!(stats.path.current_mtu, 4096);
    let received = stats.udp_rx;
    let average = received.bytes / received.datagrams;
    assert!(average > 1500, "{average}");
}

// Requirement: nothing that a backend sends takes unlimited memory or time, or harms
// other requests (RFC 9114 section 10.5).
#[test]
fn a_hostile_backend_only_fails_its_requests() {
    let (_lab, backend, port, edge) = start(Options::default());
    let fails = |path: &str| {
        let response = get_path(port, path).unwrap();
        assert_eq!(response.status, 502, "{path}: {response:?}");
    };
    for (path, reason) in [
        ("/huge", "too large"),
        ("/push", "pushed"),
        ("/garbage", "frame"),
    ] {
        fails(path);
        wait_until(&format!("the log says {reason}"), || {
            edge.log().contains(reason)
        });
        assert_ok(&get(port, "a.example", &[]), "page");
    }
    // The client gets what comes until the limit.
    let mut client = connect(port).unwrap();
    client
        .write_all(b"GET /endless-interim HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        .unwrap();
    let answer = read_until_closed(client).unwrap();
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.contains("HTTP/1.1 502"), "{answer}");
    assert_ok(&get(port, "a.example", &[]), "page");
    drop(backend);
}

// Requirement: the active checks use HTTP/3 and the client certificate as well.
#[test]
fn health_checks_use_http3() {
    let lab = Lab::new();
    let backend = Backend::start(&lab, Options::default());
    let identity = lab.ca.client("edge");
    for (text, status) in [("page", 200), ("something else", 503)] {
        let check =
            format!("active_check {{\nuri /health\ninterval \"0.1s\"\nbody_match \"{text}\"\n}}");
        let (port, _edge) = lab.edge(&format!(
            "http3_only\n{}",
            upstream(&backend.url(), &lab.ca, &identity, &check)
        ));
        let probes = || {
            let seen = backend.seen();
            seen.iter()
                .filter(|seen| seen.field(":path") == Some("/health"))
                .count()
        };
        // The checks start with the first request.
        assert_ok(&get(port, "a.example", &[]), "page");
        let before = probes();
        wait_until("some probes have ended", || probes() > before + 4);
        wait_until(&format!("the status is {status}"), || {
            get(port, "a.example", &[]).status == status
        });
    }
}

// Requirement: a stop lets a request to the backend end, and then closes the
// connection, so that the backend need not wait for a timeout.
#[test]
fn a_stop_closes_the_connections() {
    let (_lab, backend, port, mut edge) = start(Options::default());
    let held = std::thread::spawn(move || get_path(port, "/hold").unwrap());
    wait_until("the backend has the request", || backend.seen().len() == 1);
    edge.stop();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(backend.ends(), [None]);
    backend.release(1);
    assert_ok(&held.join().unwrap(), "held");
    assert!(edge.exit_status().success());
    wait_until("the connection has ended", || backend.ends()[0].is_some());
    let Some(quinn::ConnectionError::ApplicationClosed(close)) = &backend.ends()[0] else {
        panic!("{:?}", backend.ends());
    };
    assert_eq!(close.error_code, quinn::VarInt::from_u32(NO_ERROR));
}

// Requirement: a stop that has to break requests and tunnels off tells the backend, which
// can take none of them for complete.
#[test]
fn a_stop_breaks_requests_off() {
    let lab = Lab::new();
    let backend = Backend::start(&lab, Options::default());
    let port = free_port();
    let config = edge_config(port, &proxy(&lab, &backend, ""));
    let config = format!("{{\nshutdown_timeout \"0.5s\"\n}}\n{config}");
    let mut edge = Ferric::start(lab.path(), "edge", port, &config);
    let mut upload = begin_post(port, "/upload", 10);
    upload.write_all(b"half").unwrap();
    let mut tunnel = connect(port).unwrap();
    tunnel
        .write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n")
        .unwrap();
    let head = read_head(&mut tunnel).unwrap();
    assert!(head.starts_with(b"HTTP/1.1 101"), "{head:?}");
    wait_until("the backend has both", || backend.seen().len() == 2);
    edge.stop();
    assert!(edge.exit_status().success());
    wait_until("the backend learns of both ends", || {
        backend.uploads().len() == 2
    });
    let uploads = backend.uploads();
    let is_complete = |upload: &Upload| matches!(upload, Upload::Complete(_));
    assert!(!uploads.iter().any(is_complete), "{uploads:?}");
    for end in backend.ends() {
        let is_told = matches!(end, Some(quinn::ConnectionError::ApplicationClosed(_)));
        assert!(is_told, "{end:?}");
    }
}

// Requirement: a WebSocket that the client breaks off does not end like one that it
// closes (RFC 9220 section 3).
#[test]
fn a_broken_tunnel_is_reset() {
    let (_lab, backend, port, _edge) = start(Options::default());
    let mut client = connect(port).unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n")
        .unwrap();
    read_head(&mut client).unwrap();
    socket2::SockRef::from(&client)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(client);
    wait_until("the backend learns of the end", || {
        !backend.uploads().is_empty()
    });
    assert_eq!(backend.uploads(), [Upload::Reset(REQUEST_CANCELLED)]);
}

// Requirement: two Ferric processes work together over HTTP/3.
#[test]
fn ferric_reaches_ferric_over_http3() {
    let lab = Lab::new();
    let backend_port = free_port();
    let config = super::http3_tunnel::host(
        &lab,
        backend_port,
        "",
        "status 200 {\nbody \"version=<{{request.version}}> host=<{{request.header.host}}>\"\n}",
    );
    let _backend = Ferric::start(
        lab.path(),
        "backend",
        backend_port,
        &format!("{GLOBAL}\n{config}"),
    );
    let (port, _edge) = lab.edge(&format!(
        "http3_only\nca \"{}\"\nupstream \"https://localhost:{backend_port}\"",
        lab.ca.cert.display()
    ));
    for host in ["a.example", "b.example"] {
        assert_ok(
            &get(port, host, &[]),
            &format!("version=<HTTP/3.0> host=<{host}>"),
        );
    }
}

// Requirement: `http3_only` with something that cannot work with it is refused, with a
// reason.
#[test]
fn settings_that_exclude_http3_are_refused() {
    let lab = Lab::new();
    let https = "upstream \"https://localhost\"";
    for (directives, reason) in [
        ("upstream \"http://localhost\"".to_owned(), "https://"),
        ("srv \"_http._tcp.example.com\"".to_owned(), "_https."),
        (format!("{https} {{\nunix \"/run/a.sock\"\n}}"), "unix"),
        (format!("{https}\nproxy_header v2"), "proxy_header"),
        (format!("{https}\nhttp2"), "`http2`"),
        (format!("{https}\nhttp2_only"), "`http2_only`"),
    ] {
        let config = edge_config(8080, &format!("http3_only\n{directives}"));
        let (is_valid, output) = validate(lab.path(), &config);
        assert!(!is_valid, "{directives}");
        assert!(output.contains(reason), "{output}");
        let config = edge_config(8080, &format!("http3_only false\n{directives}"));
        let (is_valid, output) = validate(lab.path(), &config);
        assert!(is_valid, "{output}");
    }
    let config = edge_config(8080, &format!("http3_only\nhttp2 false\n{https}"));
    assert!(validate(lab.path(), &config).0);

    // A URL that depends on the request can only be checked then.
    let (port, edge) = lab.edge("http3_only\nupstream \"{{request.header.x-to}}\"");
    let to = [("X-To", "http://127.0.0.1:1")];
    assert_eq!(get(port, "a.example", &to).status, 502);
    wait_until("the log has the reason", || {
        edge.log().contains("http3_only")
    });
}
