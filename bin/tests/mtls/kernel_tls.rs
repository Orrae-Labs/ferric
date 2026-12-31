//! TLS connections that the kernel encrypts. The tests that need such a kernel are ignored, and
//! `cargo xtask kernel-tls` runs them.

use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::time::Duration;

use rustls::{AlertDescription, ClientConnection, StreamOwned};

use super::Lab;
use super::support::{Ferric, connect, free_port, read_head, tls_client, wait_until};

/// Much more than the buffers of a socket.
const SIZE: usize = 8 << 20;

type Client = StreamOwned<ClientConnection, TcpStream>;

/// Every eight bytes differ from all others in the file.
fn content() -> Vec<u8> {
    (0..SIZE / 8)
        .flat_map(|index| (index as u64).to_le_bytes())
        .collect()
}

/// A number that the kernel counts for all TLS connections.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn kernel_count(name: &str) -> u64 {
    std::fs::read_to_string("/proc/net/tls_stat")
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix(name)?.trim().parse().ok())
        .unwrap()
}

/// A server for the file `file.bin` that has the kernel encrypt, if it can.
struct Site {
    lab: Lab,
    server: Ferric,
    port: u16,
    config: String,
}

impl Site {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn start(tcp: &str, runtime: &str, tls: &str, directives: &str) -> Self {
        let lab = Lab::new();
        std::fs::write(lab.path().join("file.bin"), content()).unwrap();
        let port = free_port();
        let config = format!(
            r#"
{{
    runtime {{
        cpu_affinity 0
        {runtime}
    }}
    shutdown_timeout "60s"
    tcp {{
        listen "0.0.0.0"
        {tcp}
    }}
}}
*:{port} {{
    tls {{
        provider manual
        cert "{}"
        key "{}"
        {tls}
    }}
    root "{}"
    {directives}
}}
"#,
            lab.server.cert.display(),
            lab.server.key.display(),
            lab.path().display()
        );
        let server = Ferric::start(lab.path(), "site", port, &config);
        // The port is open a little before Ferric knows what the kernel can do.
        wait_until("the server accepts connections", || {
            server.log().contains("HTTPS server listening on")
        });
        Self {
            lab,
            server,
            port,
            config,
        }
    }

    /// Like [`Self::start`] without `kernel_tls`, and the kernel must encrypt.
    fn encrypted_by_kernel(runtime: &str, tls: &str, directives: &str) -> Self {
        Self::start("", runtime, tls, directives)
    }

    fn log(&self) -> String {
        self.server.log()
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn connect(&self) -> Client {
        tls_client(connect(self.port).unwrap(), &self.lab.ca.roots(), None)
    }

    /// Sends a request on a connection that the kernel then must encrypt.
    fn request(&self, client: &mut Client, fields: &str) {
        let before = kernel_count("TlsTxSw ");
        request(client, fields);
        // The server switches before it answers.
        let head = head(client);
        assert!(head.starts_with("HTTP/1.1 20"), "{head}");
        assert_eq!(kernel_count("TlsTxSw "), before + 1, "{}", self.log());
    }
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn request(client: &mut Client, fields: &str) {
    client
        .write_all(format!("GET /file.bin HTTP/1.1\r\nHost: localhost\r\n{fields}\r\n").as_bytes())
        .unwrap();
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn head(client: &mut Client) -> String {
    String::from_utf8(read_head(client).unwrap()).unwrap()
}

/// Reads until the server ends the connection, which it must do in the way of TLS.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn rest(client: &mut Client) -> Vec<u8> {
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    rest
}

/// Compares without printing megabytes.
#[track_caller]
fn assert_same(got: &[u8], expected: &[u8]) {
    let wrong = got.iter().zip(expected).position(|(got, want)| got != want);
    assert_eq!((got.len(), wrong), (expected.len(), None));
}

const RUNTIMES: [&str; 2] = ["io_uring true", "io_uring false"];

// Requirement: a client gets the whole file and a proper end, with every algorithm.
#[test]
#[ignore = "needs a kernel with TLS, as `cargo xtask kernel-tls` has"]
fn files_are_whole_with_every_cipher() {
    let content = content();
    for runtime in RUNTIMES {
        for suite in [
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
        ] {
            let site = Site::encrypted_by_kernel(runtime, &format!("cipher_suite {suite}"), "");
            let mut client = site.connect();
            site.request(&mut client, "Connection: close\r\n");
            assert_same(&rest(&mut client), &content);

            let mut client = site.connect();
            site.request(
                &mut client,
                "Range: bytes=1000003-7000000\r\nConnection: close\r\n",
            );
            assert_same(&rest(&mut client), &content[1_000_003..=7_000_000]);
        }
    }
}

// Requirement: a client that reads slowly does not lose the end of the file, whatever the kernel
// still holds back when the server closes the connection.
#[test]
#[ignore = "needs a kernel with TLS, as `cargo xtask kernel-tls` has"]
fn slow_clients_get_the_end() {
    let content = content();
    for runtime in RUNTIMES {
        let site = Site::encrypted_by_kernel(runtime, "", "");
        for pause in [1, 20] {
            let mut client = site.connect();
            site.request(&mut client, "Connection: close\r\n");
            let mut body = Vec::new();
            let mut part = vec![0; 1 << 18];
            loop {
                let read = client.read(&mut part).unwrap();
                if read == 0 {
                    break;
                }
                body.extend_from_slice(&part[..read]);
                std::thread::sleep(Duration::from_millis(pause));
            }
            assert_same(&body, &content);
        }
    }
}

// Requirement: a client can ask for new keys at any time, also in the middle of a file, and the
// connection serves more requests after that.
#[test]
#[ignore = "needs a kernel with TLS, as `cargo xtask kernel-tls` has"]
fn clients_can_ask_for_new_keys() {
    let content = content();
    let site = Site::encrypted_by_kernel("", "", "");
    let mut client = site.connect();
    site.request(&mut client, "");
    let before = kernel_count("TlsTxRekeyOk");
    for round in 0..3 {
        if round > 0 {
            request(&mut client, "");
            head(&mut client);
        }
        let mut body = vec![0; SIZE];
        for part in body.chunks_mut(SIZE / 4) {
            client.conn.refresh_traffic_keys().unwrap();
            client.flush().unwrap();
            client.read_exact(part).unwrap();
        }
        assert_same(&body, &content);
    }
    let replaced = kernel_count("TlsTxRekeyOk") - before;
    assert!(replaced >= 3, "{replaced}");
    assert_eq!(kernel_count("TlsTxRekeyError"), 0);
}

// Requirement: the kernel does not send the alerts of the server as data.
#[test]
#[ignore = "needs a kernel with TLS, as `cargo xtask kernel-tls` has"]
fn clients_learn_why_the_server_gives_up() {
    let site = Site::encrypted_by_kernel("", "", "");
    let mut client = site.connect();
    site.request(&mut client, "Range: bytes=0-9\r\n");
    client.read_exact(&mut [0; 10]).unwrap();
    let mut forged = vec![23, 3, 3, 0, 40];
    forged.extend([7; 40]);
    client.sock.write_all(&forged).unwrap();
    let error = client.read(&mut [0; 10]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    let alert = rustls::Error::AlertReceived(AlertDescription::BadRecordMac);
    assert_eq!(error.to_string(), alert.to_string());
}

// Requirement: data goes both ways at once after an upgrade, and each side can end on its own.
#[test]
#[ignore = "needs a kernel with TLS, as `cargo xtask kernel-tls` has"]
fn upgraded_connections_go_both_ways() {
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = backend.local_addr().unwrap();
    let echo = std::thread::spawn(move || {
        let (mut stream, _) = backend.accept().unwrap();
        read_head(&mut stream).unwrap();
        stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n",
            )
            .unwrap();
        std::io::copy(&mut stream.try_clone().unwrap(), &mut stream).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
    });
    let site = Site::encrypted_by_kernel("", "", &format!("proxy \"http://{address}\""));
    let before = kernel_count("TlsTxSw ");
    let mut client = site.connect();
    request(&mut client, "Connection: upgrade\r\nUpgrade: echo\r\n");
    let head = head(&mut client);
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert_eq!(kernel_count("TlsTxSw "), before + 1);
    for size in [1, 100, 16_384, 16_385, 60_000] {
        let message = &content()[..size];
        client.write_all(message).unwrap();
        let mut echoed = vec![0; size];
        client.read_exact(&mut echoed).unwrap();
        assert_same(&echoed, message);
    }
    client.conn.send_close_notify();
    client.flush().unwrap();
    assert_eq!(rest(&mut client), b"");
    echo.join().unwrap();
}

// Requirement: a reload and a stop let the downloads finish.
#[test]
#[ignore = "needs a kernel with TLS, as `cargo xtask kernel-tls` has"]
fn downloads_survive_a_reload_and_a_stop() {
    let content = content();
    let mut site = Site::encrypted_by_kernel("", "", "");
    let mut old = site.connect();
    site.request(&mut old, "");
    site.server.reload_with(&site.config);
    let mut new = site.connect();
    site.request(&mut new, "");
    site.server.stop();
    std::thread::sleep(Duration::from_millis(500));
    for client in [&mut old, &mut new] {
        assert_same(&rest(client), &content);
    }
    wait_until("the server has ended", || site.server.has_ended());
}

// Requirement: a connection that ends, however it does, leaves nothing behind.
#[test]
#[ignore = "needs a kernel with TLS, as `cargo xtask kernel-tls` has"]
fn ended_connections_are_closed() {
    let site = Site::encrypted_by_kernel("", "", "");
    for is_reading in [false, true] {
        let mut client = site.connect();
        site.request(&mut client, "");
        if is_reading {
            client.read_exact(&mut vec![0; 100_000]).unwrap();
        }
        assert!(kernel_count("TlsCurrTxSw") > 0);
        drop(client);
        wait_until("the kernel has no connection", || {
            kernel_count("TlsCurrTxSw") == 0
        });
    }
}

// Requirement: the kernel does not encrypt if the configuration says so, and a warning would be
// wrong if it can.
#[test]
#[ignore = "needs a kernel with TLS, as `cargo xtask kernel-tls` has"]
fn the_directive_decides() {
    for (tcp, connections) in [("kernel_tls", 1), ("kernel_tls false", 0)] {
        let site = Site::start(tcp, "", "", "");
        assert!(!site.log().contains("kernel_tls"), "{}", site.log());
        let before = kernel_count("TlsTxSw ");
        let mut client = site.connect();
        request(&mut client, "Connection: close\r\n");
        head(&mut client);
        assert_same(&rest(&mut client), &content());
        assert_eq!(kernel_count("TlsTxSw "), before + connections, "{tcp}");
    }
}

// Requirement: where the kernel cannot encrypt, the log says so, and clients see no difference.
#[test]
fn ferric_encrypts_if_the_kernel_cannot() {
    let site = Site::start("kernel_tls\nmultipath", "", "", "");
    let log = site.log();
    assert!(log.contains("`kernel_tls` has no effect on"), "{log}");
    let mut client = site.connect();
    request(&mut client, "Connection: close\r\n");
    head(&mut client);
    assert_same(&rest(&mut client), &content());

    // By default, it depends on the kernel, and nothing is wrong if it cannot.
    for tcp in ["", "multipath", "kernel_tls false"] {
        let site = Site::start(tcp, "", "", "");
        assert!(!site.log().contains("kernel_tls"), "{}", site.log());
        let mut client = site.connect();
        request(&mut client, "Connection: close\r\n");
        head(&mut client);
        assert_same(&rest(&mut client), &content());
    }
}
