//! The `Connection` header, whose sender names the fields that are only for the
//! next server.

#[cfg(target_os = "linux")]
use super::support::{Ferric, free_port, wait_until};
use super::support::{RawBackend, connect, exchange, get, upgrade_with};
use super::{Lab, assert_ok, upstream};

#[test]
fn a_client_cannot_name_the_headers_that_the_edge_adds() {
    let lab = Lab::new();
    let backend = RawBackend::start(
        "127.0.0.1:0",
        &lab.ca,
        &lab.server,
        "HTTP/1.1 200 OK\r\nConnection: x-one\r\nConnection: X-Two\r\nX-One: secret\r\n\
         X-Two: secret\r\nX-Three: 3\r\nContent-Length: 0\r\n\r\n",
    );
    let (port, _edge) = lab.edge(&format!(
        "request_header X-Client-CN \"verified\"\n{}",
        upstream(
            &format!("https://{}", backend.address),
            &lab.ca,
            &lab.ca.client("edge"),
            "",
        )
    ));

    let request = "GET / HTTP/1.1\r\nHost: app.example\r\nConnection: close, X-Private\r\n\
                   Connection: x-client-cn, host, x-forwarded-for, x-forwarded-proto\r\n\
                   Connection: forwarded, x-real-ip\r\nX-Private: 1\r\nX-Public: 1\r\n\
                   X-Client-CN: forged\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n";
    let response = exchange(connect(port).unwrap(), request).unwrap();
    assert_eq!(response.status, 200, "{response:?}");
    let text = response.text.to_lowercase();
    assert!(!text.contains("secret"), "{text}");
    assert!(text.contains("x-three: 3"), "{text}");

    let seen = backend.take_seen();
    assert_eq!(seen.len(), 1);
    let head = &seen[0].head;
    for expected in [
        "\r\nhost: app.example\r\n",
        "\r\nx-client-cn: verified\r\n",
        "\r\nx-forwarded-for: 203.0.113.9\r\n",
        "\r\nx-forwarded-proto: http\r\n",
        "\r\nforwarded: ",
        "\r\nx-real-ip: ",
        "\r\nx-public: 1\r\n",
    ] {
        assert!(head.contains(expected), "no {expected:?} in {head}");
    }
    assert!(!head.contains("x-private"), "{head}");
    assert!(!head.contains("forged"), "{head}");
}

#[test]
fn an_upgrade_works_with_every_form_of_the_connection_header() {
    let lab = Lab::new();
    let backend = RawBackend::start(
        "127.0.0.1:0",
        &lab.ca,
        &lab.server,
        "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n",
    );
    let (port, _edge) = lab.edge(&upstream(
        &format!("https://{}", backend.address),
        &lab.ca,
        &lab.ca.client("edge"),
        "",
    ));
    for connection in [
        "Connection: keep-alive, Upgrade\r\n",
        "Connection: keep-alive\r\nConnection: Upgrade\r\n",
    ] {
        assert_eq!(upgrade_with(connection, port, "hello"), "hello");
    }
}

// Requirement: requests cannot pass the edge through a tunnel that a backend
// serves as HTTP/2.
#[test]
fn an_upgrade_to_http2_is_a_normal_request() {
    let lab = Lab::new();
    let backend = RawBackend::start(
        "127.0.0.1:0",
        &lab.ca,
        &lab.server,
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    );
    let (port, _edge) = lab.edge(&upstream(
        &format!("https://{}", backend.address),
        &lab.ca,
        &lab.ca.client("edge"),
        "",
    ));
    let request = "GET / HTTP/1.1\r\nHost: app.example\r\n\
                   Connection: close, Upgrade, HTTP2-Settings\r\nUpgrade: H2c\r\n\
                   HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n";
    let response = exchange(connect(port).unwrap(), request).unwrap();
    assert_eq!(response.status, 200, "{response:?}");
    let seen = backend.take_seen();
    assert_eq!(seen.len(), 1);
    let head = &seen[0].head;
    for name in ["upgrade", "h2c", "http2-settings"] {
        assert!(!head.contains(name), "{head}");
    }
}

#[test]
fn a_backend_learns_over_http2_that_the_client_takes_trailers() {
    let lab = Lab::new();
    let (backend_port, _backend) =
        lab.backend("status 200 {\nbody \"te=<{{request.header.te}}>\"\n}");
    let (port, _edge) = lab.edge(&format!(
        "http2_only true\n{}",
        upstream(
            &format!("https://localhost:{backend_port}"),
            &lab.ca,
            &lab.ca.client("edge"),
            "",
        )
    ));
    let response = get(port, "app.example", &[("TE", "gzip, trailers")]);
    assert_ok(&response, "te=<trailers>");
}

/// Opens a connection to `port` and resets it at once.
#[cfg(target_os = "linux")]
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn connect_and_reset(port: u16) {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap()
        .block_on(async {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.set_zero_linger().unwrap();
            let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            drop(socket.connect(address).await.unwrap());
        });
}

#[cfg(target_os = "linux")]
#[test]
fn connections_that_clients_reset_before_the_accept_are_closed() {
    for io_uring in [false, true] {
        let lab = Lab::new();
        let port = free_port();
        let config = format!(
            "{{\nruntime {{\nio_uring {io_uring}\n}}\ntcp {{\nlisten \"127.0.0.1\"\n}}\n}}\n\
             *:{port} {{\nconsole_log\nstatus 200\n}}\n"
        );
        let ferric = Ferric::start(lab.path(), "edge", port, &config);
        assert_eq!(get(port, "localhost", &[]).status, 200);

        let open_files = ferric.open_files();
        ferric.while_paused(|| {
            for _ in 0..100 {
                connect_and_reset(port);
            }
        });
        // The answer shows that Ferric accepts connections again.
        assert_eq!(get(port, "localhost", &[]).status, 200);
        wait_until("no reset connection stays open", || {
            ferric.open_files() <= open_files + 5
        });
        let log = ferric.log();
        assert!(!log.contains("Failed to"), "{log}");
    }
}
