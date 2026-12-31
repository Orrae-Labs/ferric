//! Reloads that turn HTTP/3 on or off for a port that runs, or try it again.

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

use crate::support::{
    Ferric, block_on, connect, exchange, free_port, get_tls, http3_client, tls_client, wait_until,
};
use crate::{GLOBAL, Lab};

const HTTP3: &str = "h1 h3";
const NO_HTTP3: &str = "h1";

fn config(lab: &Lab, port: u16, protocols: &str, page: &str, backend: u16) -> String {
    format!("{GLOBAL}\n{}", host(lab, port, protocols, page, backend))
}

/// A port with TLS and `protocols` that answers `/` with `page`, and forwards
/// other requests to `backend`.
fn host(lab: &Lab, port: u16, protocols: &str, page: &str, backend: u16) -> String {
    format!(
        "*:{port} {{\ntls \"{}\" \"{}\"\nhttp {{\nprotocols {protocols}\n}}\n\
         status 200 {{\nurl /\nbody \"<{page}>\"\n}}\n\
         proxy {{\nupstream \"http://127.0.0.1:{backend}\"\n}}\n}}\n",
        lab.server.cert.display(),
        lab.server.key.display(),
    )
}

/// Waits until `port` serves `page` to new connections over TCP, and responses
/// advertise HTTP/3 or not.
fn wait_for_page(lab: &Lab, port: u16, page: &str, advertises_http3: bool) {
    wait_until(
        &format!("{page} is served, HTTP/3: {advertises_http3}"),
        || {
            get_tls(port, &lab.ca.roots(), None, "localhost", &[]).is_ok_and(|response| {
                let headers = response.text.to_ascii_lowercase();
                response.text.contains(&format!("<{page}>"))
                    && headers.contains(&format!("alt-svc: h3=\":{port}\"")) == advertises_http3
            })
        },
    );
}

type Http3Stream = h3::client::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>;

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn send_http3(
    client: &mut crate::support::Http3Client,
    port: u16,
    path: &str,
) -> Http3Stream {
    let request = http::Request::get(format!("https://localhost:{port}{path}"))
        .body(())
        .unwrap();
    let mut stream = client.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    stream
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn receive_http3(mut stream: Http3Stream) -> String {
    use bytes::Buf as _;

    assert_eq!(stream.recv_response().await.unwrap().status(), 200);
    let mut body = Vec::new();
    while let Some(mut data) = stream.recv_data().await.unwrap() {
        body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
    }
    String::from_utf8(body).unwrap()
}

/// Requests `/` over a new HTTP/3 connection.
fn get_http3(lab: &Lab, port: u16) -> String {
    block_on(async {
        let mut client = http3_client(lab.ca.roots(), port).await;
        let stream = send_http3(&mut client, port, "/").await;
        let page = receive_http3(stream).await;
        // The connection closes when the client is dropped. Without time to send
        // this, Ferric would wait for the client to acknowledge the response.
        drop(client);
        tokio::time::sleep(Duration::from_millis(100)).await;
        page
    })
}

/// A request that the backend has and does not answer until [`Self::answer`].
struct HeldRequest(TcpStream);

impl HeldRequest {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn accept(backend: &TcpListener) -> Self {
        let (stream, _) = backend.accept().unwrap();
        let mut head = BufReader::new(&stream).lines();
        while !head.next().unwrap().unwrap().is_empty() {}
        Self(stream)
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn answer(mut self) {
        self.0
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nheld")
            .unwrap();
    }
}

// Requirement: a reload can turn on HTTP/3 for a port that runs, and responses
// advertise it from then on. Connections over TCP keep to the reload rules: one
// without a request gets its response.
#[test]
fn a_reload_turns_http3_on() {
    let lab = Lab::new();
    let port = free_port();
    let ferric = Ferric::start(
        lab.path(),
        "edge",
        port,
        &config(&lab, port, NO_HTTP3, "first", 1),
    );
    wait_for_page(&lab, port, "first", false);
    let mut waiting = tls_client(connect(port).unwrap(), &lab.ca.roots(), None);
    while waiting.conn.is_handshaking() {
        waiting.conn.complete_io(&mut waiting.sock).unwrap();
    }

    ferric.reload_with(&config(&lab, port, HTTP3, "second", 1));
    wait_for_page(&lab, port, "second", true);
    assert_eq!(get_http3(&lab, port), "<second>");
    let request = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let response = exchange(waiting, request).unwrap();
    assert!(response.text.contains("<first>"), "{response:?}");

    ferric.reload_with(&config(&lab, port, HTTP3, "third", 1));
    wait_for_page(&lab, port, "third", true);
    assert_eq!(get_http3(&lab, port), "<third>");
    let log = ferric.log();
    assert_eq!(log.matches("HTTP/3 server listening").count(), 1, "{log}");
}

// Requirement: a reload that turns HTTP/3 off ends it as soon as the requests
// in progress have ended. Until then, new connections are refused at once, and
// a reload that turns it on again does not break those requests.
#[test]
fn a_reload_turns_http3_off_after_the_requests_in_progress() {
    let lab = Lab::new();
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend_port = backend.local_addr().unwrap().port();
    let port = free_port();
    let config = |protocols, page| config(&lab, port, protocols, page, backend_port);
    let is_udp_port_free = || UdpSocket::bind(("0.0.0.0", port)).is_ok();
    let ferric = Ferric::start(lab.path(), "edge", port, &config(HTTP3, "first"));
    wait_for_page(&lab, port, "first", true);

    block_on(async {
        let mut client = http3_client(lab.ca.roots(), port).await;
        let stream = send_http3(&mut client, port, "/held").await;
        // The client needs this thread to send the request.
        let held = tokio::task::spawn_blocking(move || HeldRequest::accept(&backend));
        let held = held.await.unwrap();

        ferric.reload_with(&config(NO_HTTP3, "second"));
        wait_for_page(&lab, port, "second", false);
        assert!(!is_udp_port_free());
        // The client panics when it cannot connect.
        let refused = tokio::spawn(http3_client(lab.ca.roots(), port)).await;
        assert!(refused.is_err(), "HTTP/3 is off");

        ferric.reload_with(&config(HTTP3, "third"));
        wait_for_page(&lab, port, "third", true);
        let mut other_client = http3_client(lab.ca.roots(), port).await;
        let other = send_http3(&mut other_client, port, "/").await;
        assert_eq!(receive_http3(other).await, "<third>");

        ferric.reload_with(&config(NO_HTTP3, "fourth"));
        wait_for_page(&lab, port, "fourth", false);
        assert!(!is_udp_port_free());
        held.answer();
        assert_eq!(receive_http3(stream).await, "held");
        // The clients have to stay until Ferric has closed their connections.
        while !is_udp_port_free() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    ferric.reload_with(&config(HTTP3, "fifth"));
    wait_for_page(&lab, port, "fifth", true);
    assert_eq!(get_http3(&lab, port), "<fifth>");
    let log = ferric.log();
    assert_eq!(log.matches("HTTP/3 server listening").count(), 2, "{log}");
}

// Requirement: a reload applies a change of the `tcp` block to a port that runs,
// for HTTPS and HTTP/3 alike. It does not touch listeners that stay the same, and
// a request in progress on a removed one gets its response.
#[cfg(target_os = "linux")]
#[test]
fn a_reload_changes_the_listeners_of_a_port() {
    let lab = Lab::new();
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let backend_port = backend.local_addr().unwrap().port();
    let port = free_port();
    let config = |tcp: &str, page| {
        config(&lab, port, HTTP3, page, backend_port).replacen("listen \"0.0.0.0\"", tcp, 1)
    };
    let listens_on = |address| TcpStream::connect((address, port)).is_ok();
    let is_udp_free = |address| UdpSocket::bind((address, port)).is_ok();
    let first = "listen \"127.0.0.1\"";
    let ferric = Ferric::start(lab.path(), "edge", port, &config(first, "first"));
    let logged = |line: &str| ferric.log().matches(line).count();
    wait_for_page(&lab, port, "first", true);
    assert!(!listens_on("127.0.0.2"));

    // Another address, and nothing is new for the first one.
    ferric.reload_with(&config("listen \"127.0.0.1\" \"127.0.0.2\"", "second"));
    wait_for_page(&lab, port, "second", true);
    assert!(listens_on("127.0.0.2") && !is_udp_free("127.0.0.2"));
    assert_eq!(get_http3(&lab, port), "<second>");
    assert_eq!(logged("HTTPS server listening"), 2);
    assert_eq!(logged("HTTP/3 server listening"), 2);

    // The addresses that end are in the way of the new one.
    block_on(async {
        let mut client = http3_client(lab.ca.roots(), port).await;
        let stream = send_http3(&mut client, port, "/held").await;
        let held = tokio::task::spawn_blocking(move || HeldRequest::accept(&backend));
        let held = held.await.unwrap();
        ferric.reload_with(&config("listen \"0.0.0.0\"", "third"));
        wait_for_page(&lab, port, "third", false);
        held.answer();
        assert_eq!(receive_http3(stream).await, "held");
        // The client has to stay until Ferric has closed its connection.
        while logged("HTTP/3 server listening") < 3 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    wait_for_page(&lab, port, "third", true);
    assert!(listens_on("127.0.0.3"));
    assert_eq!(get_http3(&lab, port), "<third>");

    // The other options do not concern HTTP/3.
    ferric.reload_with(&config("listen \"0.0.0.0\"\nbacklog 128", "fourth"));
    wait_for_page(&lab, port, "fourth", true);
    assert_eq!(get_http3(&lab, port), "<fourth>");
    // The old listener can still accept what was waiting when the reload came.
    wait_until("the new listener runs", || {
        logged("HTTPS server listening") == 4
    });
    assert_eq!(logged("HTTP/3 server listening"), 3);

    // The address belongs to another program, so the reload changes nothing.
    ferric.reload_with(&config(first, "fifth"));
    wait_for_page(&lab, port, "fifth", true);
    wait_until("the old listeners are closed", || {
        !listens_on("127.0.0.2") && is_udp_free("127.0.0.2")
    });
    let _other_program = TcpListener::bind(("127.0.0.2", port)).unwrap();
    ferric.reload_with(&config("listen \"127.0.0.1\" \"127.0.0.2\"", "refused"));
    wait_until("the reload is refused", || {
        ferric.log().contains("reload was refused")
    });
    wait_for_page(&lab, port, "fifth", true);
    assert!(!ferric.log().contains("does not work"), "{}", ferric.log());
}

// Requirement: a UDP port that another program has refuses a reload that turns
// on HTTP/3, as for a new port. The port goes on without HTTP/3.
#[test]
fn http3_on_a_port_of_another_program_refuses_the_reload() {
    let lab = Lab::new();
    let port = free_port();
    let udp_owner = UdpSocket::bind(("0.0.0.0", port)).unwrap();
    let ferric = Ferric::start(
        lab.path(),
        "edge",
        port,
        &config(&lab, port, NO_HTTP3, "first", 1),
    );
    let with_http3 = config(&lab, port, HTTP3, "second", 1);
    ferric.reload_with(&with_http3);
    wait_until("the reload is refused", || {
        ferric.log().contains("reload was refused")
    });
    assert!(ferric.log().contains(&format!("port {port}")));
    wait_for_page(&lab, port, "first", false);

    drop(udp_owner);
    ferric.reload();
    wait_for_page(&lab, port, "second", true);
    assert_eq!(get_http3(&lab, port), "<second>");
}

// Requirement: when HTTP/3 cannot be set up on a new port, the port serves
// HTTPS and does not advertise HTTP/3, and the next reload tries it again.
//
// Too few file descriptors make the setup fail. How many are too few for it
// but enough for the rest is not known and varies, so this tries several numbers. On a
// busy machine, all twelve miss more than a third of the time.
#[cfg(target_os = "linux")]
#[test]
fn the_next_reload_tries_http3_again() {
    let failed = (1..=12).cycle().take(120).any(|spare_files| {
        let lab = Lab::new();
        let (first_port, port) = (free_port(), free_port());
        let first = config(&lab, first_port, NO_HTTP3, "first", 1);
        let ferric = Ferric::start(lab.path(), "edge", first_port, &first);
        wait_for_page(&lab, first_port, "first", false);

        ferric.limit_open_files(ferric.open_files() + spare_files);
        let with_new_port = |page| first.clone() + &host(&lab, port, HTTP3, page, 1);
        ferric.reload_with(&with_new_port("second"));
        wait_until("the reload has an outcome", || {
            let log = ferric.log();
            [
                "reload was refused",
                "does not work",
                "HTTP/3 server listening",
            ]
            .iter()
            .any(|outcome| log.contains(outcome))
        });
        if !ferric
            .log()
            .contains(&format!("Failed to start HTTP/3 server on port {port}"))
        {
            return false;
        }
        ferric.limit_open_files(1024);
        // The limit can also have ended the accept loop for TCP.
        if ferric.log().contains("Failed to clone listener")
            || ferric.log().contains("Failed to convert listener")
        {
            return false;
        }
        wait_for_page(&lab, port, "second", false);

        ferric.reload_with(&with_new_port("third"));
        wait_for_page(&lab, port, "third", true);
        assert_eq!(get_http3(&lab, port), "<third>");
        true
    });
    assert!(failed, "HTTP/3 could always be set up");
}
