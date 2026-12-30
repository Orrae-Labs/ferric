//! What a signal to stop does to the clients of a running server.

use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use h3_quinn::quinn;
use http::Request;

use crate::http3_tunnel::{Client as Http3, forward_proxy, host, http1_backend, target};
use crate::support::{
    Ferric, block_on, connect, exchange, free_port, get_path, read_head, wait_until,
};
use crate::websocket::open as open_http2_tunnel;
use crate::{GLOBAL, Lab};

/// The first half of a slow response, which has [`SECOND`] after it.
const FIRST: &str = "first ";
const SECOND: &str = "second";

/// A backend that keeps its responses open until they may go on.
#[derive(Clone)]
struct SlowBackend {
    address: SocketAddr,
    may_go_on: Arc<AtomicBool>,
}

impl SlowBackend {
    /// `/head` waits before the head of the response, `/body` in the middle of the body, and other
    /// paths wait for nothing.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn start() -> Self {
        let may_go_on = Arc::new(AtomicBool::new(false));
        let gate = Arc::clone(&may_go_on);
        let address = target(move |mut stream: TcpStream| {
            let wait = || {
                while !gate.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            };
            let head = String::from_utf8(read_head(&mut stream).unwrap()).unwrap();
            if head.contains(" /head ") {
                wait();
            }
            // Without a length, only the end of the connection ends the body.
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{FIRST}"
            )
            .unwrap();
            if head.contains(" /body ") {
                wait();
            }
            // The server may have ended without it.
            let _aborted = stream.write_all(SECOND.as_bytes());
        });
        Self { address, may_go_on }
    }

    fn go_on(&self) {
        self.may_go_on.store(true, Ordering::Relaxed);
    }
}

/// An edge in front of a slow backend that serves HTTP/1.1, HTTP/2 without TLS and HTTP/3, each on
/// a port of its own.
struct Edge {
    http1: u16,
    http2: u16,
    http3: u16,
    admin: u16,
    ferric: Ferric,
}

impl Edge {
    fn start(lab: &Lab, timeout: &str, backend: SocketAddr) -> Self {
        let [http1, http2, http3, admin] = std::array::from_fn(|_| free_port());
        let proxy = format!("proxy \"http://{backend}\"");
        let config = format!(
            "{GLOBAL}\n{{\nshutdown_timeout \"{timeout}\"\nadmin {{\nlisten \"127.0.0.1:{admin}\"\nhealth\n}}\n}}\n\
             *:{http1} {{\n{proxy}\n}}\n\
             *:{http2} {{\nhttp {{\nprotocols h2c\nh2_enable_connect_protocol\n}}\n{proxy}\n}}\n{}",
            host(lab, http3, "", &proxy),
        );
        let ferric = Ferric::start(lab.path(), "edge", http3, &config);
        Self {
            http1,
            http2,
            http3,
            admin,
            ferric,
        }
    }
}

/// Sends a request over HTTP/1, and reads up to the end of [`FIRST`].
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn begin_http1(port: u16, version: &str) -> TcpStream {
    let mut stream = connect(port).unwrap();
    write!(
        stream,
        "GET /body HTTP/{version}\r\nHost: localhost\r\n\r\n"
    )
    .unwrap();
    let mut received = Vec::new();
    while !String::from_utf8_lossy(&received).contains(FIRST) {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        received.extend(byte);
    }
    stream
}

/// Requests a slow response over HTTP/2, and waits for the first bytes of the body.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn begin_http2(
    port: u16,
) -> (
    h2::RecvStream,
    tokio::task::JoinHandle<Result<(), h2::Error>>,
) {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (client, connection) = h2::client::handshake(stream).await.unwrap();
    let connection = tokio::spawn(connection);
    let mut client = client.ready().await.unwrap();
    let request = Request::get("http://localhost/body").body(()).unwrap();
    let (response, _) = client.send_request(request, true).unwrap();
    let mut body = response.await.unwrap().into_body();
    assert_eq!(body.data().await.unwrap().unwrap(), FIRST);
    (body, connection)
}

/// The same over HTTP/3.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
async fn begin_http3(client: &Http3) -> crate::http3_tunnel::Tunnel {
    let mut request = client
        .send(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":path", "/body"),
        ])
        .await
        .unwrap();
    assert_eq!(
        request.from_edge.read_exact(FIRST.len()).await,
        FIRST.as_bytes()
    );
    request
}

fn is_refused(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_err_and(|e| e.kind() == ErrorKind::ConnectionRefused)
}

// Requirement: a server that was asked to stop lets no more clients in and closes idle connections
// at once, but completes what it has begun and tells these clients that their connections end. It
// says on the admin API that it is not ready any more. Then it exits with 0.
#[test]
fn a_stop_completes_what_is_in_progress() {
    for signal in ["-TERM", "-INT", "-QUIT"] {
        let lab = Lab::new();
        let backend = SlowBackend::start();
        let mut edge = Edge::start(&lab, "1h", backend.address);
        assert_eq!(get_path(edge.admin, "/health").unwrap().status, 200);

        let mut idle = connect(edge.http1).unwrap();
        idle.write_all(b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        read_head(&mut idle).unwrap();
        let mut body = begin_http1(edge.http1, "1.1");
        let mut late_head = connect(edge.http1).unwrap();
        late_head
            .write_all(b"GET /head HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        block_on(async {
            let (mut http2_body, http2) = begin_http2(edge.http2).await;
            let http3 = Http3::new(&lab, edge.http3).await;
            let mut http3_body = begin_http3(&http3).await;

            edge.ferric.signal(signal);
            assert_eq!(idle.read(&mut [0]).unwrap(), 0);
            for port in [edge.http1, edge.http2, edge.http3] {
                wait_until("the port is free", || is_refused(port));
            }
            assert_eq!(get_path(edge.admin, "/health").unwrap().status, 503);
            assert!(!edge.ferric.has_ended());
            // The server has announced the end of each connection by now.
            tokio::time::sleep(Duration::from_millis(100)).await;
            backend.go_on();

            let mut rest = Vec::new();
            while let Some(chunk) = http2_body.data().await {
                rest.extend(chunk.unwrap());
            }
            assert_eq!(rest, SECOND.as_bytes());
            http2.await.unwrap().unwrap();
            assert_eq!(
                http3_body.from_edge.read_to_end().await.as_deref(),
                Ok(SECOND.as_bytes())
            );
            let end = http3.connection.closed().await;
            let quinn::ConnectionError::ApplicationClosed(close) = &end else {
                panic!("{end:?}");
            };
            assert_eq!(close.error_code.into_inner(), 0x100);
        });
        let mut rest = String::new();
        body.read_to_string(&mut rest).unwrap();
        assert!(rest.contains(SECOND), "{rest}");
        assert!(rest.ends_with("\r\n0\r\n\r\n"), "{rest}");
        let response = exchange(late_head, "").unwrap().text.to_lowercase();
        assert!(response.contains("connection: close"), "{response}");
        assert!(response.ends_with("\r\n0\r\n\r\n"), "{response}");

        let status = edge.ferric.exit_status();
        assert_eq!(status.code(), Some(0), "{signal} {}", edge.ferric.log());
    }
}

// Requirement: what changes in the cache while a stop waits for its clients is on disk too.
// Otherwise a page that was purged then would be back after the next start.
#[test]
fn a_stop_keeps_what_changes_in_the_cache_until_its_end() {
    let lab = Lab::new();
    let requests = Arc::new(AtomicUsize::new(0));
    let may_go_on = Arc::new(AtomicBool::new(false));
    let (count, gate) = (Arc::clone(&requests), Arc::clone(&may_go_on));
    let backend = target(move |mut stream: TcpStream| {
        let head = String::from_utf8(read_head(&mut stream).unwrap()).unwrap();
        if head.contains(" /page ") {
            count.fetch_add(1, Ordering::Relaxed);
            wait_until("the server stops", || gate.load(Ordering::Relaxed));
        }
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nContent-Length: 4\r\n\r\npage",
            )
            .unwrap();
    });
    let port = free_port();
    let config = format!(
        "{GLOBAL}\n{{\nshutdown_timeout \"1h\"\ncache {{\nmax_entries 16\npersist \"{}\"\n}}\n}}\n\
         *:{port} {{\ncache\nproxy \"http://{backend}\"\n}}\n",
        lab.path().join("cache").display()
    );
    let mut ferric = Ferric::start(lab.path(), "first", port, &config);
    // The first change is written at once, and the next one after `persist_interval`.
    get_path(port, "/early").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let client = std::thread::spawn(move || get_path(port, "/page").unwrap());
    wait_until("the backend is asked", || {
        requests.load(Ordering::Relaxed) == 1
    });
    ferric.signal("-TERM");
    wait_until("the port is free", || is_refused(port));
    // Longer than the task that writes the cache waits between two looks.
    std::thread::sleep(Duration::from_millis(300));
    may_go_on.store(true, Ordering::Relaxed);
    assert!(client.join().unwrap().text.ends_with("page"));
    assert_eq!(ferric.exit_status().code(), Some(0));

    let _ferric = Ferric::start(lab.path(), "second", port, &config);
    let response = get_path(port, "/page").unwrap();
    assert!(response.text.ends_with("page"), "{}", response.text);
    assert_eq!(requests.load(Ordering::Relaxed), 1, "{}", response.text);
}

/// How a client saw the end of its connection.
fn end_of(mut stream: TcpStream) -> std::io::Result<usize> {
    stream.read_to_end(&mut Vec::new())
}

// Requirement: what is not complete at the limit, or at a second signal, is broken off so that
// neither side takes it for complete: with a reset over TCP, and an error of the stream or the
// connection over HTTP/2 and HTTP/3. A response over HTTP/1.0 and a tunnel have no other mark of
// their end than that of the connection.
#[test]
fn a_stop_aborts_what_does_not_end() {
    for (timeout, is_second_signal_needed) in [("1s", false), ("1h", true)] {
        let lab = Lab::new();
        let backend = SlowBackend::start();
        let mut edge = Edge::start(&lab, timeout, backend.address);

        let (report, connect_end) = std::sync::mpsc::channel();
        let connect_target = target(move |stream| report.send(end_of(stream)).unwrap());
        let proxy_port = free_port();
        let websocket_backend = http1_backend(|stream| drop(end_of(stream)));
        let tunnel_port = free_port();
        let http2_tunnel_port = free_port();
        let mut proxy = Ferric::start(
            lab.path(),
            "tunnels",
            tunnel_port,
            &format!(
                "{GLOBAL}\n{{\nshutdown_timeout \"{timeout}\"\n}}\n*:{proxy_port} {{\n{}\n}}\n\
                 *:{http2_tunnel_port} {{\nhttp {{\nprotocols h2c\nh2_enable_connect_protocol\n}}\n\
                 proxy \"http://{websocket_backend}\"\n}}\n{}",
                forward_proxy(&connect_target.port().to_string(), ""),
                host(
                    &lab,
                    tunnel_port,
                    "",
                    &format!("proxy \"http://{websocket_backend}\"")
                ),
            ),
        );

        let body = begin_http1(edge.http1, "1.0");
        let mut connect_tunnel = connect(proxy_port).unwrap();
        write!(
            connect_tunnel,
            "CONNECT {connect_target} HTTP/1.1\r\nHost: {connect_target}\r\n\r\n"
        )
        .unwrap();
        assert!(
            read_head(&mut connect_tunnel)
                .unwrap()
                .starts_with(b"HTTP/1.1 200")
        );
        block_on(async {
            let (mut http2_body, _http2) = begin_http2(edge.http2).await;
            let http3 = Http3::new(&lab, edge.http3).await;
            let mut http3_body = begin_http3(&http3).await;
            let (http2_tunnel, _to_edge) =
                open_http2_tunnel(http2_tunnel_port, "websocket", "/").await;
            let mut http2_tunnel = http2_tunnel.into_body();
            let http3_tunnels = Http3::new(&lab, tunnel_port).await;
            let mut http3_tunnel = http3_tunnels.websocket("/").await;

            let start = Instant::now();
            for ferric in [&edge.ferric, &proxy] {
                ferric.signal("-TERM");
            }
            if is_second_signal_needed {
                tokio::time::sleep(Duration::from_millis(300)).await;
                assert!(!edge.ferric.has_ended() && !proxy.has_ended());
                for ferric in [&edge.ferric, &proxy] {
                    ferric.signal("-INT");
                }
            }
            assert!(http2_body.data().await.unwrap().is_err());
            assert!(http2_tunnel.data().await.unwrap().is_err());
            let error = http3_body.from_edge.stream.read(&mut [0]).await;
            assert!(error.is_err(), "{error:?}");
            let error = http3_tunnel.from_edge.stream.read(&mut [0]).await;
            assert!(error.is_err(), "{error:?}");
            let end = http3.connection.closed().await;
            assert!(
                matches!(end, quinn::ConnectionError::ApplicationClosed(_)),
                "{end:?}"
            );
            assert!(start.elapsed() < Duration::from_secs(4));
        });
        for stream in [body, connect_tunnel] {
            assert_eq!(
                end_of(stream).unwrap_err().kind(),
                ErrorKind::ConnectionReset
            );
        }
        let end = connect_end.recv().unwrap();
        assert_eq!(end.unwrap_err().kind(), ErrorKind::ConnectionReset);
        for ferric in [&mut edge.ferric, &mut proxy] {
            assert_eq!(ferric.exit_status().code(), Some(0), "{}", ferric.log());
        }
        backend.go_on();
    }
}

// Requirement: a client that has connected but sent nothing, and one in the middle of a TLS
// handshake, do not hold the stop up for as long as a request may.
#[test]
fn a_stop_does_not_wait_for_silent_clients() {
    let lab = Lab::new();
    let backend = SlowBackend::start();
    let mut edge = Edge::start(&lab, "1h", backend.address);
    let start = Instant::now();
    let silent = [edge.http1, edge.http2, edge.http3].map(|port| connect(port).unwrap());
    // The server has accepted the ones before.
    get_path(edge.http1, "/").unwrap();
    edge.ferric.stop();
    assert_eq!(edge.ferric.exit_status().code(), Some(0));
    assert!(start.elapsed() < Duration::from_secs(5));
    drop(silent);
}

/// Makes a named pipe, so that the test decides when a configuration is complete.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn make_pipe(path: &Path) {
    let made = std::process::Command::new("mkfifo").arg(path).status();
    assert!(made.unwrap().success());
}

/// Starts Ferric with a configuration that it waits for, once it handles signals.
#[cfg(target_os = "linux")]
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn start_without_configuration(lab: &Lab) -> (Ferric, std::path::PathBuf) {
    const SIGTERM: u32 = 15;
    let config = lab.path().join("starting.conf");
    make_pipe(&config);
    let ferric = Ferric::spawn_with(lab.path(), "starting", &config, None);
    let status = format!("/proc/{}/status", ferric.id());
    wait_until("the server handles signals", || {
        let status = std::fs::read_to_string(&status).unwrap();
        let caught = status
            .lines()
            .find_map(|line| line.strip_prefix("SigCgt:\t"));
        u64::from_str_radix(caught.unwrap(), 16).unwrap() & 1 << (SIGTERM - 1) != 0
    });
    (ferric, config)
}

// Requirement: a signal that comes while the server starts is not lost. The server ends without
// letting clients in.
#[cfg(target_os = "linux")]
#[test]
fn a_stop_during_the_start_is_not_lost() {
    let lab = Lab::new();
    let (mut ferric, config) = start_without_configuration(&lab);
    ferric.stop();
    wait_until("the signal has arrived", || {
        ferric.log().contains("SIGTERM")
    });
    let port = free_port();
    std::fs::write(&config, format!("{GLOBAL}\n*:{port} {{\nstatus 200\n}}\n")).unwrap();
    assert_eq!(ferric.exit_status().code(), Some(0), "{}", ferric.log());
    assert!(!ferric.log().contains("listening"), "{}", ferric.log());
}

// Requirement: a stop wins over reloads that are in progress or asked for, and the reloads before
// it end with the last configuration in use.
#[test]
fn a_stop_during_a_reload_is_not_lost() {
    let lab = Lab::new();
    let port = free_port();
    let config = |status| format!("{GLOBAL}\n*:{port} {{\nstatus {status}\n}}\n");
    let mut ferric = Ferric::start(lab.path(), "reloading", port, &config(200));
    let status = || get_path(port, "/").map(|response| response.status).ok();
    for _ in 0..20 {
        ferric.reload();
    }
    ferric.reload_with(&config(201));
    wait_until("the last configuration is in use", || status() == Some(201));

    let path = lab.path().join("reloading.conf");
    std::fs::remove_file(&path).unwrap();
    make_pipe(&path);
    ferric.reload();
    // This waits until the server reads the configuration.
    let mut pipe = std::fs::File::options().write(true).open(&path).unwrap();
    ferric.stop();
    wait_until("the signal has arrived", || {
        ferric.log().contains("SIGTERM")
    });
    for _ in 0..3 {
        ferric.reload();
    }
    pipe.write_all(config(202).as_bytes()).unwrap();
    drop(pipe);
    assert_eq!(ferric.exit_status().code(), Some(0), "{}", ferric.log());
}

// Requirement: a second signal also ends a server that is stuck. Nobody can take this for an
// orderly end.
#[cfg(target_os = "linux")]
#[test]
fn a_second_signal_ends_a_server_that_is_stuck() {
    let lab = Lab::new();
    let (mut ferric, _config) = start_without_configuration(&lab);
    ferric.stop();
    wait_until("the signal has arrived", || {
        ferric.log().contains("SIGTERM")
    });
    ferric.stop();
    assert_eq!(ferric.exit_status().code(), Some(1), "{}", ferric.log());
}

// Requirement: a daemon handles a signal to the process that its PID file names, and removes the
// file when it ends.
#[test]
fn a_daemon_stops_and_removes_its_pid_file() {
    let lab = Lab::new();
    let port = free_port();
    let config = lab.path().join("daemon.conf");
    std::fs::write(&config, format!("{GLOBAL}\n*:{port} {{\nstatus 200\n}}\n")).unwrap();
    let pid_file = lab.path().join("daemon.pid");
    let started = std::process::Command::new(env!("CARGO_BIN_EXE_ferric"))
        .args(["daemon", "--config"])
        .arg(&config)
        .arg("--pid-file")
        .arg(&pid_file)
        .stdin(std::process::Stdio::null())
        .status();
    assert!(started.unwrap().success());
    wait_until("the daemon serves clients", || {
        get_path(port, "/").is_ok_and(|response| response.status == 200)
    });
    let pid = std::fs::read_to_string(&pid_file).unwrap();
    let stopped = std::process::Command::new("kill")
        .args(["-TERM", pid.trim()])
        .status();
    assert!(stopped.unwrap().success());
    wait_until("the daemon has ended", || !pid_file.exists());
    assert!(is_refused(port));
}
