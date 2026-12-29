//! What stays in use when a reload is refused, and requests during a load.

use std::io::{BufRead as _, BufReader, ErrorKind, Read as _, Write as _};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::mpsc::TryRecvError;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::support::{
    Ferric, connect, exchange, free_port, get, get_path, get_tls, get_unix, get_with_token,
    tls_client, validate, wait_until,
};
use crate::{GLOBAL, Lab, assert_ok, hosts_config};

/// A host that Ferric can only refuse, after it has set up all other hosts.
fn unusable_host(lab: &Lab) -> String {
    let absent = lab.path().join("absent");
    let (absent, port) = (absent.display(), free_port());
    format!("unusable.example:{port} {{\ntls \"{absent}\" \"{absent}\"\n}}\n")
}

/// Makes `ferric` load `config`, which it refuses for the `refusals`th time.
fn refuse_reload(ferric: &Ferric, config: &str, refusals: usize) {
    ferric.reload_with(config);
    wait_until("the log reports the refused reload", || {
        ferric.log().matches("reload was refused").count() == refusals
    });
}

#[test]
fn a_refused_reload_does_not_stop_the_metrics() {
    let lab = Lab::new();
    let (port, metrics_port) = (free_port(), free_port());
    let config = |page: &str| {
        let observability = format!(
            "observability {{\nprovider prometheus\nendpoint_listen \"127.0.0.1:{metrics_port}\"\n}}"
        );
        hosts_config(port, page, &[]).replacen(
            "status 200",
            &format!("{observability}\nstatus 200"),
            1,
        )
    };
    let ferric = Ferric::start(lab.path(), "edge", port, &config("first"));
    let served = || {
        for _ in 0..5 {
            assert_ok(&get(port, "load.example", &[]), "first");
        }
    };
    let wait_for_requests = |count: u32| {
        wait_until(&format!("the metrics show {count} requests"), || {
            requests_in_metrics(metrics_port) == Some(count)
        });
    };
    served();
    wait_for_requests(5);

    refuse_reload(&ferric, &(config("second") + &unusable_host(&lab)), 1);
    served();
    wait_for_requests(10);

    // A reload that succeeds starts the metrics again.
    ferric.reload_with(&config("third"));
    wait_until("the new configuration is loaded", || {
        get(port, "load.example", &[]).text.contains("third")
    });
    wait_until("the metrics start again", || {
        get(port, "load.example", &[]);
        requests_in_metrics(metrics_port).is_some_and(|count| count > 0)
    });
}

/// The number of requests that the Prometheus endpoint reports.
fn requests_in_metrics(port: u16) -> Option<u32> {
    let metrics = get_path(port, "/metrics").ok()?;
    metrics
        .text
        .lines()
        .filter(|line| line.starts_with("ferric_http_server_request_count_total"))
        .map(|line| line.rsplit(' ').next()?.parse::<u32>().ok())
        .sum()
}

#[test]
fn a_refused_reload_does_not_stop_the_certificate_polling() {
    let lab = Lab::new();
    let endpoint = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", endpoint.local_addr().unwrap());
    let polls = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&polls);
    std::thread::spawn(move || {
        for stream in endpoint.incoming() {
            let mut line = String::new();
            BufReader::new(stream.unwrap())
                .read_line(&mut line)
                .unwrap();
            log.lock().push(line);
        }
    });
    let polled = |path: &str| polls.lock().iter().any(|line| line.contains(path));

    let (port, tls_port) = (free_port(), free_port());
    let config = |path: &str| {
        format!(
            "{GLOBAL}\n*:{port} {{\nstatus 200\n}}\n\
             tls.example:{tls_port} {{\ntls {{\nprovider http\nurl \"{url}{path}\"\n\
             refresh_interval \"0.1s\"\n}}\n}}\n"
        )
    };
    let ferric = Ferric::start(lab.path(), "edge", port, &config("/first"));
    wait_until("the certificate is polled", || polled("/first"));

    refuse_reload(&ferric, &(config("/refused") + &unusable_host(&lab)), 1);
    std::thread::sleep(Duration::from_millis(300));
    polls.lock().clear();
    wait_until("the polling goes on", || polls.lock().len() > 5);
    assert!(!polled("/refused"), "{:?}", polls.lock());

    ferric.reload_with(&config("/second"));
    wait_until("the new certificate is polled", || polled("/second"));
    std::thread::sleep(Duration::from_millis(300));
    polls.lock().clear();
    wait_until("the polling goes on", || polls.lock().len() > 5);
    assert!(!polled("/first"), "{:?}", polls.lock());
}

/// A page on the Unix socket `socket`.
fn unix_config(socket: &Path, page: &str) -> String {
    format!(
        "{{\nunix \"{}\"\n}}\n{}",
        socket.display(),
        page_config(8080, page)
    )
}

/// A page on `port`.
fn tcp_config(port: u16, page: &str) -> String {
    format!("{GLOBAL}\n{}", page_config(port, page))
}

fn page_config(port: u16, page: &str) -> String {
    format!("*:{port} {{\nstatus 200 {{\nbody \"<{page}>\"\n}}\n}}\n")
}

#[test]
fn a_refused_reload_keeps_the_unix_listener() {
    let lab = Lab::new();
    let socket = lab.path().join("ferric.sock");
    let port = free_port();
    let unusable = unusable_host(&lab);
    let on_unix = |page| get_unix(&socket, "localhost").is_ok_and(|r| r.text.contains(page));
    let on_tcp = |page| get_path(port, "/").is_ok_and(|r| r.text.contains(page));

    let first = unix_config(&socket, "first");
    let ferric = Ferric::start_unix(lab.path(), "edge", &socket, &first);
    assert!(on_unix("first"));
    refuse_reload(&ferric, &(unix_config(&socket, "refused") + &unusable), 1);
    assert!(on_unix("first"));
    refuse_reload(&ferric, &(tcp_config(port, "refused") + &unusable), 2);
    assert!(on_unix("first"));

    ferric.reload_with(&tcp_config(port, "tcp"));
    wait_until("the TCP listener replaces the Unix one", || on_tcp("tcp"));
    wait_until("the socket file is removed", || !socket.exists());
    refuse_reload(&ferric, &(unix_config(&socket, "refused") + &unusable), 3);
    assert!(on_tcp("tcp"));

    ferric.reload_with(&unix_config(&socket, "unix"));
    wait_until("the Unix listener replaces the TCP one", || on_unix("unix"));
    wait_until("the port is closed", || get_path(port, "/").is_err());
}

#[test]
fn a_reload_replaces_a_unix_listener_only_if_it_has_to() {
    let lab = Lab::new();
    let socket = lab.path().join("ferric.sock");
    let page = || get_unix(&socket, "localhost").map(|response| response.text);
    let ferric = Ferric::start_unix(lab.path(), "edge", &socket, &unix_config(&socket, "start"));
    let reload = |config: &str, text: &str| {
        ferric.reload_with(config);
        wait_until(&format!("the reload to {text} is done"), || {
            page().is_ok_and(|page| page.contains(text))
        });
    };
    let inode = || std::fs::metadata(&socket).unwrap().ino();

    let first = inode();
    reload(&unix_config(&socket, "first"), "first");
    // The other threads take over the listener a little later than the first one that answers.
    #[cfg(target_os = "linux")]
    let open_files = {
        std::thread::sleep(Duration::from_millis(500));
        ferric.open_files()
    };
    for index in 0..10 {
        let page = format!("again-{index}");
        reload(&unix_config(&socket, &page), &page);
    }
    assert_eq!(inode(), first);
    #[cfg(target_os = "linux")]
    wait_until("no reload leaves files open", || {
        ferric.open_files() <= open_files
    });

    let private = |page| {
        let global = format!("unix \"{}\"", socket.display());
        unix_config(&socket, page).replacen(&global, &format!("{global} {{\nmode \"0600\"\n}}"), 1)
    };
    reload(&private("private"), "private");
    wait_until("the socket has the new mode", || {
        std::fs::metadata(&socket).is_ok_and(|file| file.mode() & 0o777 == 0o600)
    });
    reload(&private("still-private"), "still-private");
    assert!(page().is_ok());

    std::fs::remove_file(&socket).unwrap();
    reload(&private("restored"), "restored");

    // Both listeners change, and their paths differ only in the last character.
    let other = lab.path().join("ferric.soc2");
    let two = |mode: &str, page| {
        let first = format!("unix \"{}\"", socket.display());
        let both = format!(
            "{first} {{\n{mode}\n}}\nunix \"{}\" {{\n{mode}\n}}",
            other.display()
        );
        unix_config(&socket, page).replacen(&first, &both, 1)
    };
    reload(&two("", "two"), "two");
    reload(&two("mode \"0600\"", "two-private"), "two-private");
    let response = get_unix(&other, "localhost").unwrap();
    assert!(response.text.contains("<two-private>"));
}

// Requirement: a reload does not lose the first request of a connection that a
// client has just opened. It closes a connection whose client stays silent.
#[test]
fn a_reload_waits_for_the_first_request_of_a_connection() {
    fn check(
        [mut waiting, mut silent]: [impl std::io::Read + std::io::Write; 2],
        ferric: &Ferric,
        config: &str,
        is_loaded: impl FnMut() -> bool,
    ) {
        ferric.reload_with(config);
        wait_until("the new configuration is loaded", is_loaded);
        waiting
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        waiting.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 "), "{response:?}");
        assert_eq!(silent.read(&mut [0]).unwrap(), 0);
    }

    let lab = Lab::new();
    let port = free_port();
    let ferric = Ferric::start(lab.path(), "tcp", port, &tcp_config(port, "page-0"));
    let connections = [(); 2].map(|()| TcpStream::connect(("127.0.0.1", port)).unwrap());
    // The connections before this one are accepted once it has a response.
    assert_ok(&get(port, "localhost", &[]), "page-0");
    check(connections, &ferric, &tcp_config(port, "page-1"), || {
        get(port, "localhost", &[]).text.contains("page-1")
    });

    let socket = lab.path().join("edge.sock");
    let ferric = Ferric::start_unix(lab.path(), "unix", &socket, &unix_config(&socket, "page-0"));
    let connections = [(); 2].map(|()| UnixStream::connect(&socket).unwrap());
    assert_ok(&get_unix(&socket, "localhost").unwrap(), "page-0");
    check(
        connections,
        &ferric,
        &unix_config(&socket, "page-1"),
        || {
            get_unix(&socket, "localhost")
                .unwrap()
                .text
                .contains("page-1")
        },
    );
}

// Requirement: the connections of a port or socket that a reload removes end
// like those of one that stays: a client that has just connected gets a
// response, and one that stays silent is disconnected.
#[test]
fn a_removed_listener_waits_for_the_first_request_of_a_connection() {
    fn check([mut waiting, mut silent]: [impl std::io::Read + std::io::Write; 2]) {
        waiting
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        waiting.read_to_string(&mut response).unwrap();
        assert!(response.contains("<removed>"), "{response:?}");
        assert_eq!(silent.read(&mut [0]).unwrap(), 0);
    }

    let lab = Lab::new();
    let (port, removed_port) = (free_port(), free_port());
    let page = tcp_config(port, "stays");
    let both = page.clone() + &page_config(removed_port, "removed");
    let ferric = Ferric::start(lab.path(), "tcp", removed_port, &both);
    let connections = [(); 2].map(|()| connect(removed_port).unwrap());
    // The connections before this one are accepted once it has a response.
    assert_ok(&get(removed_port, "localhost", &[]), "removed");
    ferric.reload_with(&page);
    wait_until("the port is closed", || {
        TcpStream::connect(("127.0.0.1", removed_port)).is_err()
    });
    check(connections);

    let socket = lab.path().join("edge.sock");
    let config = unix_config(&socket, "removed");
    let ferric = Ferric::start_unix(lab.path(), "unix", &socket, &config);
    let connections = [(); 2].map(|()| UnixStream::connect(&socket).unwrap());
    assert_ok(&get_unix(&socket, "localhost").unwrap(), "removed");
    ferric.reload_with(&tcp_config(free_port(), "stays"));
    wait_until("the socket is removed", || !socket.exists());
    check(connections);
}

/// A TLS page on `port`, with `directives` in the host.
fn tls_config(lab: &Lab, port: u16, page: &str, directives: &str) -> String {
    format!(
        "{GLOBAL}\n*:{port} {{\ntls \"{}\" \"{}\" {{\n{directives}\n}}\nstatus 200 {{\nbody \"<{page}>\"\n}}\n}}\n",
        lab.server.cert.display(),
        lab.server.key.display(),
    )
}

// Requirement: the previous configuration, with its access rules, ends for a
// connection without a request 5 seconds after the reload, no matter how long
// the client takes for the TLS handshake.
#[test]
fn a_slow_handshake_does_not_keep_the_previous_access_rules() {
    let lab = Lab::new();
    let port = free_port();
    let roots = lab.ca.roots();
    let client = lab.ca.client("client");
    let ferric = Ferric::start(
        lab.path(),
        "edge",
        port,
        &tls_config(&lab, port, "open", ""),
    );
    let [mut late_handshake, mut late_request] =
        [(); 2].map(|()| tls_client(connect(port).unwrap(), &roots, None));
    // The connections before this one are accepted once it has a response.
    assert_ok(
        &get_tls(port, &roots, None, "localhost", &[]).unwrap(),
        "open",
    );

    let client_auth = format!("client_auth\nclient_auth_ca \"{}\"", lab.ca.cert.display());
    ferric.reload_with(&tls_config(&lab, port, "private", &client_auth));
    wait_until("the new configuration is loaded", || {
        get_tls(port, &roots, Some(&client), "localhost", &[])
            .is_ok_and(|response| response.text.contains("private"))
    });
    let is_loaded = Instant::now();
    std::thread::sleep(Duration::from_secs(3));
    // Another reload does not start the time again.
    ferric.reload_with(&tls_config(&lab, port, "private-2", &client_auth));
    while late_request.conn.is_handshaking() {
        late_request
            .conn
            .complete_io(&mut late_request.sock)
            .unwrap();
    }
    std::thread::sleep(Duration::from_millis(5_500).saturating_sub(is_loaded.elapsed()));

    let request = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    for stream in [&mut late_request, &mut late_handshake] {
        // A timeout would mean that the connection is still open.
        std::assert_matches!(
            exchange(stream, request).unwrap_err().kind(),
            // `Other` is an end without a response.
            ErrorKind::Other
                | ErrorKind::BrokenPipe
                | ErrorKind::ConnectionReset
                | ErrorKind::UnexpectedEof
        );
    }
}

// Requirement: after a reload, the previous configuration answers one request
// of a connection, not all that the client has sent.
#[test]
fn a_reload_ends_a_connection_after_its_first_pipelined_request() {
    let lab = Lab::new();
    let port = free_port();
    let ferric = Ferric::start(lab.path(), "edge", port, &tcp_config(port, "page-0"));
    let mut client = connect(port).unwrap();
    // The connection before this one is accepted once it has a response.
    assert_ok(&get(port, "localhost", &[]), "page-0");
    ferric.reload_with(&tcp_config(port, "page-1"));
    wait_until("the new configuration is loaded", || {
        get(port, "localhost", &[]).text.contains("page-1")
    });
    client
        .write_all(&b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".repeat(100))
        .unwrap();
    let mut responses = String::new();
    client.read_to_string(&mut responses).unwrap();
    assert_eq!(responses.matches("page-0").count(), 1, "{responses}");
}

/// Sends `start` and then `message` without a pause, until the connection ends.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn keep_sending(
    mut client: TcpStream,
    start: &'static [u8],
    message: &'static [u8],
) -> std::thread::JoinHandle<()> {
    let mut responses = client.try_clone().unwrap();
    // Ferric waits for a client that does not read its responses.
    std::thread::spawn(move || std::io::copy(&mut responses, &mut std::io::sink()));
    std::thread::spawn(move || {
        let messages = message.repeat(4096);
        let _ended = client.write_all(start);
        while client.write_all(&messages).is_ok() {}
    })
}

// Requirement: a client that sends without a pause does not take the only
// thread from the other clients, and a reload ends its connection.
#[test]
fn a_client_that_never_pauses_leaves_time_for_others() {
    // The preface and SETTINGS, and a PING frame, which is always answered.
    const HTTP2_START: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0";
    const HTTP2_FRAME: &[u8] = b"\0\0\x08\x06\0\0\0\0\0\0\0\0\0\0\0\0\0";
    const HTTP1_REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let lab = Lab::new();
    // Without `io_uring` support, Ferric uses `epoll` twice.
    for runtime in ["cpu_affinity 0", "cpu_affinity 0\nio_uring true"] {
        let (port, http2_port) = (free_port(), free_port());
        let config = |page: &str| {
            let http2 = page_config(http2_port, page);
            tcp_config(port, page).replacen("cpu_affinity 0", runtime, 1)
                + &http2.replacen("status", "http {\nprotocols h2c\n}\nstatus", 1)
        };
        let ferric = Ferric::start(lab.path(), "edge", port, &config("page-0"));
        let is_served = |page: &str| get(port, "localhost", &[]).text.contains(page);

        let busy = keep_sending(connect(port).unwrap(), b"", HTTP1_REQUEST);
        std::thread::sleep(Duration::from_millis(500));
        assert!(is_served("page-0"));
        assert!(!busy.is_finished());
        ferric.reload_with(&config("page-1"));
        wait_until("the HTTP/1 connection ends", || busy.is_finished());
        wait_until("the reload is done", || is_served("page-1"));

        let busy = keep_sending(connect(http2_port).unwrap(), HTTP2_START, HTTP2_FRAME);
        std::thread::sleep(Duration::from_millis(500));
        assert!(is_served("page-1"));
        assert!(!busy.is_finished());
        ferric.reload_with(&config("page-2"));
        wait_until("the HTTP/2 connection ends", || busy.is_finished());
        wait_until("the reload is done", || is_served("page-2"));
    }
}

#[test]
fn a_port_that_cannot_be_bound_refuses_the_reload() {
    let lab = Lab::new();
    let identity = lab.ca.server();
    let port = free_port();
    let new_port = free_port();
    let page = |page: &str| get_path(port, "/").is_ok_and(|r| r.text.contains(page));
    let with_https = |page| {
        tcp_config(port, page)
            + &format!(
                "secure.example:{new_port} {{\ntls \"{}\" \"{}\"\n}}\n",
                identity.cert.display(),
                identity.key.display()
            )
    };

    let tcp_owner = TcpListener::bind(("0.0.0.0", new_port)).unwrap();
    let log = Ferric::refused(lab.path(), "first-start", &with_https("never"));
    assert!(log.contains(&new_port.to_string()), "{log}");

    let ferric = Ferric::start(lab.path(), "edge", port, &tcp_config(port, "first"));
    refuse_reload(&ferric, &with_https("refused"), 1);
    assert!(page("first"));
    drop(tcp_owner);

    // HTTP/3 needs the UDP port with the same number.
    let udp_owner = UdpSocket::bind(("0.0.0.0", new_port)).unwrap();
    refuse_reload(&ferric, &with_https("refused"), 2);
    assert!(page("first"));
    assert!(TcpStream::connect(("127.0.0.1", new_port)).is_err());
    drop(udp_owner);

    let not_a_socket = lab.path().join("file");
    std::fs::write(&not_a_socket, "").unwrap();
    refuse_reload(&ferric, &unix_config(&not_a_socket, "refused"), 3);
    assert!(page("first"));

    ferric.reload_with(&with_https("second"));
    wait_until("the free port is used", || page("second"));
    assert!(TcpStream::connect(("127.0.0.1", new_port)).is_ok());
}

#[test]
fn a_port_can_move_between_modules() {
    let lab = Lab::new();
    let [port, first, second, third] = [(); 4].map(|()| free_port());
    let config = |page: &str, http: u16, admin: u16, metrics: u16| {
        format!(
            "{}\n{}\n{}",
            GLOBAL.replacen(
                "tcp {",
                &format!("admin {{\nlisten \"127.0.0.1:{admin}\"\n}}\ntcp {{"),
                1
            ),
            page_config(port, page).replacen(
                "status",
                &format!(
                    "observability {{\nprovider prometheus\nendpoint_listen \"127.0.0.1:{metrics}\"\n}}\nstatus"
                ),
                1
            ),
            page_config(http, page)
        )
    };
    let status = |port, path| get_path(port, path).map(|response| response.status).ok();
    let ferric = Ferric::start(
        lab.path(),
        "edge",
        port,
        &config("page-0", first, second, third),
    );
    for (index, [http, admin, metrics]) in [
        [second, third, first],
        [third, first, second],
        [third, second, first],
    ]
    .into_iter()
    .enumerate()
    {
        let page = format!("page-{}", index + 1);
        ferric.reload_with(&config(&page, http, admin, metrics));
        wait_until(&format!("every module has its port of {page}"), || {
            let is_new = |port| get_path(port, "/").is_ok_and(|r| r.text.contains(&page));
            is_new(port)
                && is_new(http)
                && status(admin, "/health") == Some(200)
                && status(metrics, "/metrics") == Some(200)
        });
    }
    assert!(!ferric.log().contains("ERROR"), "{}", ferric.log());
}

#[test]
fn a_reload_replaces_the_prometheus_endpoint() {
    let lab = Lab::new();
    let [port, first, second] = [(); 3].map(|()| free_port());
    let config = |page, metrics: u16, token| {
        let observability = format!(
            "observability {{\nprovider prometheus\n\
             endpoint_listen \"127.0.0.1:{metrics}\"\nendpoint_auth_token {token}\n}}\ntcp {{"
        );
        GLOBAL.replacen("tcp {", &observability, 1) + &page_config(port, page)
    };
    // The collector of process metrics runs on after a reload.
    let has_process_metrics = |port, token| {
        get_with_token(port, "/metrics", token).is_ok_and(|r| r.text.contains("process_cpu_time"))
    };
    let ferric = Ferric::start(
        lab.path(),
        "edge",
        port,
        &config("page-0", first, "old-token"),
    );
    wait_until("the endpoint has process metrics", || {
        has_process_metrics(first, "old-token")
    });

    ferric.reload_with(&config("page-1", first, "new-token"));
    wait_until("the new token gives access to process metrics", || {
        has_process_metrics(first, "new-token")
    });
    assert_eq!(
        get_with_token(first, "/metrics", "old-token")
            .unwrap()
            .status,
        401
    );

    ferric.reload_with(&config("page-2", second, "new-token"));
    wait_until("the new address has process metrics", || {
        has_process_metrics(second, "new-token")
    });
    assert!(TcpStream::connect(("127.0.0.1", first)).is_err());
}

/// An OTLP collector that keeps the `Authorization` header of each request.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn otlp_collector() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let credentials = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&credentials);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = BufReader::new(stream.unwrap());
            let (mut authorization, mut length) = (String::new(), 0);
            loop {
                let mut line = String::new();
                stream.read_line(&mut line).unwrap();
                let Some((name, value)) = line.trim_end().split_once(": ") else {
                    if line.trim_end().is_empty() {
                        break;
                    }
                    continue;
                };
                match name.to_ascii_lowercase().as_str() {
                    "authorization" => value.clone_into(&mut authorization),
                    "content-length" => length = value.parse().unwrap(),
                    _ => {}
                }
            }
            stream.read_exact(&mut vec![0; length]).unwrap();
            seen.lock().push(authorization);
            stream
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
        }
    });
    (port, credentials)
}

#[test]
fn a_reload_ends_the_exports_to_the_previous_otlp_endpoint() {
    let lab = Lab::new();
    let port = free_port();
    let (first_port, first) = otlp_collector();
    let (second_port, second) = otlp_collector();
    let config = |page, metrics: u16, token| {
        let observability = format!(
            "observability {{\nprovider otlp\n\
             metrics \"http://127.0.0.1:{metrics}/v1/metrics\" {{\n\
             protocol \"http/protobuf\"\nauthorization \"Bearer {token}\"\n\
             read_interval \"1s\"\n}}\n}}\ntcp {{"
        );
        GLOBAL.replacen("tcp {", &observability, 1) + &page_config(port, page)
    };
    let ferric = Ferric::start(
        lab.path(),
        "edge",
        port,
        &config("page-0", first_port, "old"),
    );
    wait_until("the first collector gets metrics", || {
        !first.lock().is_empty()
    });

    ferric.reload_with(&config("page-1", second_port, "new"));
    // The collector of process metrics runs on after a reload.
    wait_until("the second collector gets metrics", || {
        second.lock().len() > 1
    });
    // The first one got the last metrics of its configuration at the reload.
    first.lock().clear();
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(*first.lock(), [""; 0]);
    assert!(second.lock().iter().all(|token| token == "Bearer new"));
}

#[test]
fn a_port_that_is_lost_after_the_check_does_not_stop_the_server() {
    let lab = Lab::new();
    let identity = lab.ca.server();
    let [port, moved, admin] = [(); 3].map(|()| free_port());
    let config = |page, admin| {
        tcp_config(port, page).replacen(
            "tcp {",
            &format!("admin {{\nlisten \"127.0.0.1:{admin}\"\n}}\ntcp {{"),
            1,
        )
    };
    let ferric = Ferric::start(lab.path(), "edge", port, &config("first", moved));
    wait_until("the admin API listens", || {
        get_path(moved, "/health").is_ok()
    });

    // The collector of reload metrics misses reloads in its first 100 ms.
    std::thread::sleep(Duration::from_millis(300));

    // The admin API has the TCP port, so the UDP port is not checked before the
    // new configuration is in use.
    let udp_owner = UdpSocket::bind(("0.0.0.0", moved)).unwrap();
    let with_https = |page| {
        config(page, admin)
            + &format!(
                "secure.example:{moved} {{\ntls \"{}\" \"{}\"\n}}\n",
                identity.cert.display(),
                identity.key.display()
            )
    };
    ferric.reload_with(&with_https("second"));
    wait_until("the failure is logged", || {
        ferric
            .log()
            .contains("A part of the new configuration does not work")
    });
    assert!(get_path(port, "/").unwrap().text.contains("second"));
    wait_until("the admin API moved", || get_path(admin, "/reload").is_ok());
    assert!(ferric.log().contains(&format!("port {moved}")));
    wait_until(
        "the collector of reload metrics logs the failure too",
        || {
            ferric.log().contains(&format!(
                "WARN] The reload reported an error: Failed to start HTTP server on port {moved}"
            ))
        },
    );
    assert!(!ferric.log().contains("previous configuration"));

    drop(udp_owner);
    ferric.reload_with(&with_https("third"));
    wait_until("the next reload uses the port", || {
        TcpStream::connect(("127.0.0.1", moved)).is_ok()
    });
}

/// A load that waits for the end of a pipe that its configuration includes.
struct HeldLoad {
    path: std::path::PathBuf,
    pipe: std::fs::File,
}

impl HeldLoad {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn start(ferric: &Ferric, lab: &Lab, config: &str) -> Self {
        let path = lab.path().join("held.conf");
        let made = Command::new("mkfifo").arg(&path).status().unwrap();
        assert!(made.success());
        ferric.reload_with(&format!("include \"{}\"\n{config}", path.display()));
        // Blocks until Ferric reads the pipe.
        let pipe = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        Self { path, pipe }
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn finish(self) {
        // Ferric reads an included file more than once.
        std::fs::remove_file(&self.path).unwrap();
        std::fs::write(&self.path, "").unwrap();
        drop(self.pipe);
    }
}

#[test]
fn a_reload_requested_during_a_load_is_not_lost() {
    let lab = Lab::new();
    let port = free_port();
    let ferric = Ferric::start(lab.path(), "edge", port, &tcp_config(port, "first"));
    let load = HeldLoad::start(&ferric, &lab, &tcp_config(port, "second"));

    ferric.reload_with(&tcp_config(port, "third"));
    // Without this, the signal could arrive after the load.
    std::thread::sleep(Duration::from_millis(300));
    load.finish();
    wait_until("the last configuration is in use", || {
        get_path(port, "/").is_ok_and(|response| response.text.contains("third"))
    });
}

#[test]
fn a_shutdown_requested_during_a_load_is_not_lost() {
    let lab = Lab::new();
    let port = free_port();
    let mut ferric = Ferric::start(lab.path(), "edge", port, &tcp_config(port, "first"));
    let load = HeldLoad::start(&ferric, &lab, &tcp_config(port, "second"));

    ferric.stop();
    // Without this, the signal could arrive after the load.
    std::thread::sleep(Duration::from_millis(300));
    load.finish();
    wait_until("the process ends", || ferric.has_ended());
}

#[test]
fn a_reload_finds_its_unix_socket_under_every_name() {
    let lab = Lab::new();
    let (directory, other_name) = (lab.path().join("run"), lab.path().join("var-run"));
    std::fs::create_dir(&directory).unwrap();
    std::os::unix::fs::symlink(&directory, &other_name).unwrap();
    let socket = directory.join("ferric.sock");
    let served = |page: &str| get_unix(&socket, "localhost").is_ok_and(|r| r.text.contains(page));
    let unusable = unusable_host(&lab);

    let relative = Path::new("run/ferric.sock");
    let ferric = Ferric::start_unix(lab.path(), "edge", &socket, &unix_config(relative, "start"));
    let names = [
        relative.to_owned(),
        relative.to_owned(),
        socket.clone(),
        other_name.join("ferric.sock"),
        "var-run/ferric.sock".into(),
        relative.to_owned(),
    ];
    let mut page = "start".to_owned();
    for (index, name) in names.iter().enumerate() {
        refuse_reload(
            &ferric,
            &(unix_config(name, "refused") + &unusable),
            index + 1,
        );
        assert!(served(&page), "{}", name.display());

        page = format!("page-{index}");
        let socket = &socket;
        std::thread::scope(|scope| {
            // The clients also stop if this side panics and drops `_running`.
            let (_running, stopped) = std::sync::mpsc::channel::<()>();
            let clients = scope.spawn(move || {
                while stopped.try_recv() == Err(TryRecvError::Empty) {
                    UnixStream::connect(socket).unwrap();
                }
            });
            ferric.reload_with(&unix_config(name, &page));
            wait_until(&format!("{} serves {page}", name.display()), || {
                served(&page) || clients.is_finished()
            });
        });
    }

    // Two names of one socket would leave one of the directives without effect.
    let twice = unix_config(relative, "twice").replacen(
        "unix",
        &format!("unix \"{}/ferric.sock\"\nunix", other_name.display()),
        1,
    );
    refuse_reload(&ferric, &twice, names.len() + 1);
    assert!(ferric.log().contains("another `unix` directive"));
    assert!(served(&page));

    let new = directory.join("new.sock");
    ferric.reload_with(&unix_config(&new, "new"));
    wait_until("the old socket file is removed", || !socket.exists());
    assert!(get_unix(&new, "localhost").unwrap().text.contains("new"));
}

#[test]
fn a_unix_socket_of_another_program_is_left_alone() {
    let lab = Lab::new();
    let port = free_port();
    let taken = lab.path().join("taken.sock");
    let other_program = UnixListener::bind(&taken).unwrap();
    let answers = || {
        let _client = UnixStream::connect(&taken).unwrap();
        other_program.accept().is_ok()
    };

    let log = Ferric::refused(lab.path(), "first-start", &unix_config(&taken, "never"));
    assert!(log.contains("taken.sock"), "{log}");
    assert!(answers());

    let ferric = Ferric::start(lab.path(), "edge", port, &tcp_config(port, "first"));
    refuse_reload(&ferric, &unix_config(&taken, "refused"), 1);
    assert!(answers());
    assert!(get_path(port, "/").unwrap().text.contains("first"));

    // Without its program, the file is a leftover.
    drop(other_program);
    // A process that another test starts holds a copy of the socket until `exec`.
    wait_until("nothing listens on the socket", || {
        UnixStream::connect(&taken).is_err()
    });
    assert!(taken.exists());
    ferric.reload_with(&unix_config(&taken, "second"));
    wait_until("the leftover file is replaced", || {
        get_unix(&taken, "localhost").is_ok_and(|r| r.text.contains("second"))
    });
}

// Requirement: `ferric validate`, startup and reload check a host that only the
// default HTTPS port serves, as any other host.
#[test]
fn hosts_without_an_http_port_are_validated() {
    let lab = Lab::new();
    let port = free_port();
    let config = |tls: &str, directives: &str| {
        let ports = format!("{{\ndefault_http_port false\ndefault_https_port {port}");
        format!(
            "{}\nlocalhost {{\ntls {{\nprovider manual\ncert \"{}\"\nkey \"{}\"\n{tls}\n}}\n\
             status 200\n{directives}\n}}\n",
            GLOBAL.replacen('{', &ports, 1),
            lab.server.cert.display(),
            lab.server.key.display(),
        )
    };
    let good = config("", "");
    let (is_valid, output) = validate(lab.path(), &good);
    assert!(is_valid, "{output}");
    let ferric = Ferric::start(lab.path(), "https-only", port, &good);
    for (refusals, (tls, directives, message)) in (1..).zip([
        ("", "index /index.php", "`index`"),
        (
            "",
            "client_ip_from_header x-forwarded-for {\ntrusted_proxy 10.0.0.300\n}",
            "10.0.0.300",
        ),
        ("client_auth", "", "`client_auth_ca`"),
        (
            "",
            "basic_auth {\nusers {\nalice plaintext\n}\n}",
            "must be a hashed value",
        ),
        ("", "location /a {\nindex /index.php\n}", "`index`"),
    ]) {
        let config = config(tls, directives);
        let (is_valid, output) = validate(lab.path(), &config);
        assert!(!is_valid && output.contains(message), "{output}");
        let log = Ferric::refused(lab.path(), "refused", &config);
        assert!(log.contains(message), "{log}");
        refuse_reload(&ferric, &config, refusals);
        let roots = lab.ca.roots();
        assert_eq!(
            get_tls(port, &roots, None, "localhost", &[])
                .unwrap()
                .status,
            200
        );
    }
}

// Requirement: settings that protect something are not lost because their directive is there
// again, from the same block, a snippet, an included file or another block of the host.
#[test]
fn a_block_of_settings_does_not_replace_another() {
    let lab = Lab::new();
    let included = lab.path().join("included.conf");
    for (name, protection, other) in [
        ("tcp", "listen 127.0.0.1", "backlog 10"),
        ("http", "url_reject_backslash", "protocols h1"),
        ("forward_proxy", "deny_ips 127.0.0.0/8", "allow_domains *"),
        ("cors", "origins https://a.example", "origins *"),
        ("abuse_protection", "allowlist 127.0.0.1", "log_rejections"),
        ("admin", "auth_token secret", "listen 127.0.0.1:0"),
    ] {
        let (first, second) = (
            format!("{name} {{\n{protection}\n}}\n"),
            format!("{name} {{\n{other}\n}}\n"),
        );
        let snippet = format!("snippet other {{\n{second}}}\n");
        std::fs::write(&included, format!("{{\n{second}}}\n")).unwrap();
        for (config, is_valid) in [
            (format!("{{\n{first}}}\n"), true),
            (format!("{{\n{second}}}\n"), true),
            (format!("{{\n{first}{second}}}\n"), false),
            (format!("{snippet}{{\n{first}use other\n}}\n"), false),
            (format!("{{\n{first}}}\n{{\n{second}}}\n"), false),
            (format!("{{\n{first}}}\ninclude \"included.conf\"\n"), false),
        ] {
            let (accepted, output) = validate(lab.path(), &config);
            assert_eq!(accepted, is_valid, "{config}\n{output}");
            let message = format!("only one `{name}` block is allowed here");
            assert_eq!(output.contains(&message), !is_valid, "{output}");
        }
    }
    let host = "localhost {\nlocation /a {\ncors {\norigins *\n}\ncors false\n}\n}\n";
    let (is_valid, output) = validate(lab.path(), host);
    assert!(is_valid, "{output}");
}

/// A `ferric daemon` process, stopped on drop.
struct Daemon {
    pid: String,
}

impl Daemon {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn start(lab: &Lab, port: u16, config: &str) -> Self {
        let (config_path, pid_path) = (lab.path().join("d.conf"), lab.path().join("d.pid"));
        std::fs::write(&config_path, config).unwrap();
        let started = Command::new(env!("CARGO_BIN_EXE_ferric"))
            .args(["daemon", "--config"])
            .arg(&config_path)
            .arg("--pid-file")
            .arg(&pid_path)
            .status()
            .unwrap();
        assert!(started.success());
        let mut pid = String::new();
        wait_until("the daemon writes its process ID", || {
            pid = std::fs::read_to_string(&pid_path).unwrap_or_default();
            pid.ends_with('\n')
        });
        let daemon = Self {
            pid: pid.trim().to_owned(),
        };
        wait_until("the daemon listens", || get_path(port, "/").is_ok());
        daemon
    }

    fn signal(&self, name: &str) -> bool {
        let sent = Command::new("kill").args([name, &self.pid]).status();
        sent.is_ok_and(|status| status.success())
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.signal("-KILL");
    }
}

#[test]
fn a_daemon_reloads_once_for_each_signal() {
    const RELOADS: u64 = 60;
    let lab = Lab::new();
    let (port, admin) = (free_port(), free_port());
    let config = tcp_config(port, "page").replacen(
        "tcp {",
        &format!("admin {{\nlisten \"127.0.0.1:{admin}\"\n}}\ntcp {{"),
        1,
    );
    let daemon = Daemon::start(&lab, port, &config);
    let reloads = || {
        let status = get_path(admin, "/status").ok()?.text;
        let (_, count) = status.split_once("\"reloads\":")?;
        let end = count.find(|c: char| !c.is_ascii_digit())?;
        count[..end].parse::<u64>().ok()
    };
    for count in 1..=RELOADS {
        assert!(daemon.signal("-HUP"));
        wait_until(&format!("reload {count} is done"), || {
            reloads().is_some_and(|done| done >= count)
        });
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(reloads(), Some(RELOADS));

    assert!(daemon.signal("-TERM"));
    wait_until("the daemon ends", || get_path(port, "/").is_err());
}

#[test]
fn a_response_during_a_reload_announces_the_close() {
    let lab = Lab::new();
    let port = free_port();
    let ferric = Ferric::start(lab.path(), "edge", port, &hosts_config(port, "first", &[]));
    let mut stream = connect(port).unwrap();
    write!(
        stream,
        "POST / HTTP/1.1\r\nHost: load.example\r\nContent-Length: 2\r\n\r\na"
    )
    .unwrap();
    // Without this, the request could arrive after the reload.
    std::thread::sleep(Duration::from_millis(300));
    ferric.reload_with(&hosts_config(port, "second", &[]));
    wait_until("the new configuration is loaded", || {
        get(port, "load.example", &[]).text.contains("second")
    });

    // `exchange` reads until the server closes the connection.
    let response = exchange(&mut stream, "b").unwrap();
    assert_ok(&response, "first");
    assert!(
        response.text.to_lowercase().contains("connection: close"),
        "{}",
        response.text
    );
}

// Requirement: a client that uses its idle connection just after a reload gets a response, which
// announces the close. A connection that stays idle ends.
#[test]
fn a_reload_waits_for_the_next_request_of_an_idle_connection() {
    fn read_response(stream: &mut TcpStream, page: &str) -> String {
        let mut text = String::new();
        while !text.contains(page) {
            let mut part = [0; 1024];
            let read = stream.read(&mut part).unwrap();
            assert_ne!(read, 0, "the connection ended after {text:?}");
            text.push_str(std::str::from_utf8(&part[..read]).unwrap());
        }
        text
    }

    let lab = Lab::new();
    let port = free_port();
    let ferric = Ferric::start(lab.path(), "idle", port, &tcp_config(port, "page-0"));
    let [mut used, mut silent] = [(); 2].map(|()| {
        let mut stream = connect(port).unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let response = read_response(&mut stream, "page-0").to_lowercase();
        assert!(!response.contains("connection: close"), "{response}");
        stream
    });
    let start = Instant::now();
    ferric.reload_with(&tcp_config(port, "page-1"));
    wait_until("the new configuration is loaded", || {
        get(port, "localhost", &[]).text.contains("page-1")
    });
    let request = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let response = exchange(&mut used, request).unwrap();
    assert_ok(&response, "page-0");
    let text = response.text.to_lowercase();
    assert!(text.contains("connection: close"), "{text}");
    assert_eq!(silent.read(&mut [0]).unwrap(), 0);
    assert!(start.elapsed() < Duration::from_secs(10));
}
