//! Mutual TLS across `ferric` processes: Ferric as the load balancer (the
//! "edge") in front of Ferric or a raw TLS server as the backend.

#![cfg(unix)]

mod affinity;
#[cfg(target_os = "linux")]
mod cgi;
mod circuit_metrics;
mod connection;
mod cut_uploads;
mod downloads;
#[cfg(not(feature = "fips"))]
mod encrypted_hello;
mod framing;
mod http1;
mod http2;
mod http3_backend;
mod http3_mtls;
mod http3_reload;
mod http3_tunnel;
mod http3_upstream;
mod intercept;
#[cfg(target_os = "linux")]
mod kernel_tls;
mod late_uploads;
mod log_files;
mod multiplex;
mod reload;
mod reuse;
mod status_login;
mod stop;
mod support;
#[cfg(target_os = "linux")]
mod systemd;
mod upload;
mod websocket;
mod webtransport;

use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use rcgen::{
    PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519, PKCS_ML_DSA_65, PKCS_RSA_SHA256,
};
use rustls::AlertDescription;
use tempfile::TempDir;

use support::{
    Ca, Ferric, Identity, RawBackend, Response, SlowPost, Validity, free_port, get, get_tls,
    read_head, tls_refusal, upgrade_and_echo, wait_until,
};

/// What the backend reports about the request it got.
const ECHO: &str = r#"
    status 200 {
        body "cn=<{{mtls.cn}}> host=<{{request.header.host}}> ip=<{{remote.ip}}> version=<{{request.version}}> user=<{{request.header.x-client-cn}}>"
    }
"#;

/// One worker thread, so that every request finds the pooled connections of
/// the ones before it, and IPv4 only, since not every test host has IPv6.
const GLOBAL: &str = r#"
{
    runtime {
        cpu_affinity 0
    }
    tcp {
        listen "0.0.0.0"
    }
}
"#;

/// A Ferric backend on `port` that requires a client certificate from `ca`.
fn backend_config(port: u16, server: &Identity, ca: &Ca, directives: &str) -> String {
    format!(
        r#"
{GLOBAL}
*:{port} {{
    tls {{
        provider manual
        cert "{}"
        key "{}"
        client_auth
        client_auth_ca "{}"
    }}
    client_ip_from_header x-forwarded-for {{
        trusted_proxy "127.0.0.1"
    }}
    {directives}
}}
"#,
        server.cert.display(),
        server.key.display(),
        ca.cert.display(),
    )
}

/// An edge on `port` with cleartext clients.
fn edge_config(port: u16, proxy: &str) -> String {
    format!(
        r#"
{GLOBAL}
*:{port} {{
    console_log
    client_ip_from_header x-forwarded-for {{
        trusted_proxy "127.0.0.1"
    }}
    proxy {{
        {proxy}
    }}
}}
"#
    )
}

fn upstream(url: &str, ca: &Ca, identity: &Identity, directives: &str) -> String {
    format!(
        r#"
        ca "{}"
        upstream "{url}" {{
            cert "{}"
            key "{}"
            {directives}
        }}
"#,
        ca.cert.display(),
        identity.cert.display(),
        identity.key.display(),
    )
}

struct Lab {
    dir: TempDir,
    ca: Ca,
    server: Identity,
}

impl Lab {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::new(dir.path(), "backend-ca");
        let server = ca.server();
        Self { dir, ca, server }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Starts a backend that requires a certificate from this lab's CA.
    fn backend(&self, directives: &str) -> (u16, Ferric) {
        let port = free_port();
        let config = backend_config(port, &self.server, &self.ca, directives);
        (port, Ferric::start(self.path(), "backend", port, &config))
    }

    /// Starts an edge whose `proxy` block holds `proxy`.
    fn edge(&self, proxy: &str) -> (u16, Ferric) {
        let port = free_port();
        let config = edge_config(port, proxy);
        (port, Ferric::start(self.path(), "edge", port, &config))
    }
}

fn assert_ok(response: &Response, expected: &str) {
    assert_eq!(response.status, 200, "{response:?}");
    assert!(response.text.contains(expected), "{response:?}");
}

#[test]
fn the_edge_presents_its_certificate_and_keeps_host_and_client_ip() {
    let lab = Lab::new();
    let (backend_port, _backend) = lab.backend(ECHO);
    let (port, _edge) = lab.edge(&upstream(
        &format!("https://localhost:{backend_port}"),
        &lab.ca,
        &lab.ca.client("edge"),
        "",
    ));

    // Several hosts share the pooled connection; none gets another's answer.
    for host in ["a.example", "b.example", "c.example", "a.example"] {
        let response = get(port, host, &[("X-Forwarded-For", "203.0.113.9")]);
        assert_ok(
            &response,
            &format!("cn=<edge> host=<{host}> ip=<203.0.113.9> version=<HTTP/1.1>"),
        );
    }
}

#[test]
fn the_edge_presents_its_certificate_over_http2() {
    let lab = Lab::new();
    let (backend_port, _backend) = lab.backend(ECHO);
    let (port, _edge) = lab.edge(&format!(
        "http2 true\n{}",
        upstream(
            &format!("https://localhost:{backend_port}"),
            &lab.ca,
            &lab.ca.client("edge"),
            "",
        )
    ));
    for host in ["a.example", "b.example"] {
        assert_ok(
            &get(port, host, &[]),
            &format!("cn=<edge> host=<{host}> ip=<127.0.0.1> version=<HTTP/2.0>"),
        );
    }
}

// Requirement: the probes of a backend whose URL depends on the request use the
// client certificate of its requests. The scheme of a URL has no case (RFC 3986
// section 3.1).
#[test]
fn a_backend_that_requests_choose_is_probed_with_the_client_certificate() {
    let lab = Lab::new();
    let (backend_port, _backend) = lab.backend(ECHO);
    let start = |expected: &str| {
        let check =
            format!("active_check {{\ninterval \"0.1s\"\nbody_match \"cn=<{expected}>\"\n}}");
        lab.edge(&upstream(
            &format!("HTTPS://{{{{request.host}}}}:{backend_port}"),
            &lab.ca,
            &lab.ca.client("edge"),
            &check,
        ))
    };
    let (port, _edge) = start("other");
    assert_ok(&get(port, "localhost", &[]), "cn=<edge>");
    wait_until("the probes find another name", || {
        get(port, "localhost", &[]).status == 503
    });
    let (port, _edge) = start("edge");
    for _ in 0..10 {
        assert_ok(&get(port, "localhost", &[]), "cn=<edge>");
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[test]
fn a_backend_accepts_every_common_key_type() {
    let lab = Lab::new();
    let (backend_port, _backend) = lab.backend(ECHO);
    for (cn, algorithm) in [
        ("p256", &PKCS_ECDSA_P256_SHA256),
        ("p384", &PKCS_ECDSA_P384_SHA384),
        ("rsa2048", &PKCS_RSA_SHA256),
        ("ed25519", &PKCS_ED25519),
        ("mldsa65", &PKCS_ML_DSA_65),
    ] {
        let identity = lab.ca.issue(cn, algorithm, Validity::Current);
        let (port, _edge) = lab.edge(&upstream(
            &format!("https://localhost:{backend_port}"),
            &lab.ca,
            &identity,
            "",
        ));
        assert_ok(&get(port, "app.example", &[]), &format!("cn=<{cn}>"));
    }
}

#[test]
fn a_refused_client_certificate_is_a_502_that_names_the_alert() {
    let lab = Lab::new();
    let (backend_port, _backend) = lab.backend(ECHO);
    let url = format!("https://localhost:{backend_port}");
    let other_ca = Ca::new(lab.path(), "other-ca");
    let expired = lab
        .ca
        .issue("expired", &PKCS_ECDSA_P256_SHA256, Validity::Expired);
    for (proxy, alert) in [
        (
            format!("ca \"{}\"\nupstream \"{url}\"", lab.ca.cert.display()),
            "CertificateRequired",
        ),
        (
            upstream(&url, &lab.ca, &other_ca.client("edge"), ""),
            "UnknownCA",
        ),
        (upstream(&url, &lab.ca, &expired, ""), "CertificateExpired"),
    ] {
        for http2 in ["", "http2 true\n"] {
            let (port, edge) = lab.edge(&format!("{http2}circuit_breaker false\n{proxy}"));
            // Now and then the backend resets the connection before the edge
            // has read the alert, so one request may not be enough.
            wait_until(&format!("the log names {alert}"), || {
                let response = get(port, "app.example", &[]);
                assert_eq!(response.status, 502, "{response:?}");
                assert!(!response.text.contains("host=<"), "{response:?}");
                edge.log().contains(alert)
            });
            let log = edge.log();
            assert!(log.contains(&url), "no {url} in:\n{log}");
            assert!(!log.contains("PRIVATE KEY"), "{log}");
        }
    }
}

#[test]
fn a_server_certificate_is_checked_against_the_configured_ca_and_name() {
    let lab = Lab::new();
    let other_ca = Ca::new(lab.path(), "other-ca");
    let (backend_port, _backend) = lab.backend(ECHO);
    let identity = lab.ca.client("edge");

    // The name and the address are in the certificate.
    for host in ["localhost", "127.0.0.1"] {
        let url = format!("https://{host}:{backend_port}");
        let (port, _edge) = lab.edge(&upstream(&url, &lab.ca, &identity, ""));
        assert_ok(&get(port, "app.example", &[]), "cn=<edge>");
        let (port, _edge) = lab.edge(&upstream(&url, &other_ca, &identity, ""));
        assert_eq!(get(port, "app.example", &[]).status, 502, "{url}");
    }
    // 127.0.0.2 reaches the backend, but its certificate does not list it.
    let url = format!("https://127.0.0.2:{backend_port}");
    let (port, _edge) = lab.edge(&upstream(&url, &lab.ca, &identity, ""));
    assert_eq!(get(port, "app.example", &[]).status, 502);
}

#[test]
fn a_broken_system_certificate_does_not_drop_the_others() {
    let lab = Lab::new();
    let (backend_port, _backend) = lab.backend(ECHO);
    let identity = lab.ca.client("edge");
    let roots = lab.path().join("roots");
    std::fs::create_dir(&roots).unwrap();
    std::fs::copy(&lab.ca.cert, roots.join("backend-ca.crt")).unwrap();
    std::fs::write(
        roots.join("broken.crt"),
        "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let port = free_port();
    let config = edge_config(
        port,
        &format!(
            "upstream \"https://localhost:{backend_port}\" {{\ncert \"{}\"\nkey \"{}\"\n}}",
            identity.cert.display(),
            identity.key.display(),
        ),
    );
    let edge = Ferric::start_with_roots(lab.path(), "edge", port, &config, Some(&roots));
    for _ in 0..3 {
        assert_ok(&get(port, "app.example", &[]), "cn=<edge>");
    }
    let log = edge.log();
    let warnings = log
        .lines()
        .filter(|line| line.contains("Reverse proxy: skipped"));
    assert_eq!(warnings.count(), 1, "{log}");
}

// Requirement: the backend of `auth_to` can have a certificate from a CA of the
// operating system, and no other CA takes its place if there is none to use.
#[test]
fn forwarded_authentication_trusts_the_system_certificates() {
    let lab = Lab::new();
    let server = lab.ca.server();
    let backend_port = free_port();
    let backend = format!(
        "{GLOBAL}\n*:{backend_port} {{\ntls {{\nprovider manual\ncert \"{}\"\nkey \"{}\"\n}}\nstatus 200\n}}\n",
        server.cert.display(),
        server.key.display(),
    );
    let _backend = Ferric::start(lab.path(), "backend", backend_port, &backend);

    let site = lab.path().join("site");
    std::fs::create_dir(&site).unwrap();
    std::fs::write(site.join("index.html"), "page").unwrap();
    for trusted in [true, false] {
        let roots = lab.path().join(format!("roots-{trusted}"));
        std::fs::create_dir(&roots).unwrap();
        let root = roots.join("backend-ca.crt");
        let trust = |trusted: bool| {
            if trusted {
                std::fs::copy(&lab.ca.cert, &root).unwrap();
            } else if root.exists() {
                std::fs::remove_file(&root).unwrap();
            }
        };
        trust(trusted);
        let port = free_port();
        let config = format!(
            "{GLOBAL}\n*:{port} {{\nauth_to \"https://localhost:{backend_port}\"\nroot \"{}\"\n}}\n",
            site.display(),
        );
        let edge = Ferric::start_with_roots(lab.path(), "edge", port, &config, Some(&roots));
        let status = || get(port, "app.example", &[]).status;
        let (before, after) = if trusted { (200, 500) } else { (500, 200) };
        assert_eq!(status(), before, "{}", edge.log());
        // The certificates are read once for each configuration.
        trust(!trusted);
        assert_eq!(status(), before, "{}", edge.log());
        edge.reload();
        wait_until("the reload reads the certificates", || status() == after);
    }
}

// Requirement: the example of docs/use-cases/traffic/reverse-proxy.md sends the API
// requests to the backend with their path, and all others to the application.
#[test]
fn the_documented_single_page_application_keeps_its_api() {
    let lab = Lab::new();
    let docs = include_str!("../../../docs/use-cases/traffic/reverse-proxy.md");
    let section = docs
        .split_once("## Serve a single-page application")
        .unwrap()
        .1;
    let example = section.split_once("```ferric\n").unwrap().1;
    let example = example.split_once("```").unwrap().0;

    let site = lab.path().join("site");
    std::fs::create_dir(&site).unwrap();
    for name in ["index.html", "app.js", "users"] {
        std::fs::write(site.join(name), format!("file {name}")).unwrap();
    }
    let (port, backend_port) = (free_port(), free_port());
    let backend = format!(
        "{GLOBAL}\n*:{backend_port} {{\nstatus 200 {{\nbody \"api {{{{request.uri}}}}\"\n}}\n}}\n"
    );
    let _backend = Ferric::start(lab.path(), "backend", backend_port, &backend);
    let config = example
        .replace("example.com {", &format!("*:{port} {{"))
        .replace("localhost:3000", &format!("127.0.0.1:{backend_port}"))
        .replace("/var/www/html", &site.display().to_string());
    let _ferric = Ferric::start(lab.path(), "spa", port, &format!("{GLOBAL}\n{config}"));
    for (path, expected) in [
        ("/", "file index.html"),
        ("/app.js", "file app.js"),
        ("/some/page", "file index.html"),
        ("/api", "api /"),
        ("/api/users?a=b", "api /users?a=b"),
        ("/api/some/page", "api /some/page"),
        ("/%61pi/some/page", "api /some/page"),
    ] {
        assert_ok(&support::get_path(port, path).unwrap(), expected);
    }
}

// Requirement: a directive with one value can be repeated, for example to
// override that of a snippet. The last one counts.
#[test]
fn the_last_of_a_repeated_directive_counts() {
    let lab = Lab::new();
    let site = |name: &str| {
        let directory = lab.path().join(name);
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("index.html"), name).unwrap();
        directory.display().to_string()
    };
    let (first, second) = (site("first"), site("second"));
    let port = free_port();
    let config = format!(
        "{GLOBAL}\nsnippet common {{\nroot \"{first}\"\nforward_proxy {{\nallow_domains \"a.example\"\n}}\n}}\n\
         *:{port} {{\nuse common\nroot \"{second}\"\nforward_proxy false\n}}\n"
    );
    let _ferric = Ferric::start(lab.path(), "repeated", port, &config);
    assert_ok(&get(port, "app.example", &[]), "second");
    let request = "GET http://b.example/ HTTP/1.1\r\nHost: b.example\r\nConnection: close\r\n\r\n";
    let answer = support::exchange(support::connect(port).unwrap(), request).unwrap();
    assert_ok(&answer, "second");
}

#[test]
fn connections_are_not_shared_between_different_tls_settings() {
    let lab = Lab::new();
    let other_ca = Ca::new(lab.path(), "other-ca");
    let (backend_port, _backend) = lab.backend(ECHO);
    let url = format!("https://localhost:{backend_port}");
    let port = free_port();
    let one = lab.ca.client("one");
    let two = lab.ca.client("two");
    let hosts = [
        ("one.example", upstream(&url, &lab.ca, &one, "")),
        ("two.example", upstream(&url, &lab.ca, &two, "")),
        (
            "unverified.example",
            format!("no_verification\n{}", upstream(&url, &other_ca, &one, "")),
        ),
        ("wrong-ca.example", upstream(&url, &other_ca, &one, "")),
        (
            "http2.example",
            format!("http2\n{}", upstream(&url, &lab.ca, &one, "")),
        ),
    ];
    let mut config = String::from(GLOBAL);
    for (host, proxy) in &hosts {
        writeln!(config, "{host}:{port} {{\nproxy {{\n{proxy}\n}}\n}}").unwrap();
    }
    let _edge = Ferric::start(lab.path(), "edge", port, &config);

    for _ in 0..3 {
        assert_ok(&get(port, "one.example", &[]), "cn=<one>");
        assert_ok(&get(port, "two.example", &[]), "cn=<two>");
        assert_ok(&get(port, "unverified.example", &[]), "cn=<one>");
        assert_eq!(get(port, "wrong-ca.example", &[]).status, 502);
        assert_ok(&get(port, "http2.example", &[]), "version=<HTTP/2.0>");
        assert_ok(&get(port, "one.example", &[]), "version=<HTTP/1.1>");
    }
}

/// An edge on `port` with one host for each of the `proxy` blocks, and a page
/// that shows which `load` of the configuration is in use.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn hosts_config(port: u16, load: &str, hosts: &[(&str, String)]) -> String {
    let mut config =
        format!("{GLOBAL}\nload.example:{port} {{\nstatus 200 {{\nbody \"{load}\"\n}}\n}}\n");
    for (host, proxy) in hosts {
        writeln!(
            config,
            "{host}:{port} {{\nconsole_log\nproxy {{\n{proxy}\n}}\n}}"
        )
        .unwrap();
    }
    config
}

#[test]
fn hosts_share_the_health_of_a_backend_only_with_equal_settings() {
    let lab = Lab::new();
    let other_ca = Ca::new(lab.path(), "other-ca");
    let (backend_port, _backend) = lab.backend(ECHO);
    let url = format!("https://localhost:{backend_port}");
    let edge = lab.ca.client("edge");
    let port = free_port();
    let breaker = "circuit_breaker {\nopen_duration \"1h\"\n}\n";
    let right = format!("{breaker}{}", upstream(&url, &lab.ca, &edge, ""));
    let wrong = format!("{breaker}{}", upstream(&url, &other_ca, &edge, ""));
    let mut hosts = [
        ("right.example", right.clone()),
        ("wrong.example", wrong.clone()),
        ("also-wrong.example", wrong),
    ];
    let ferric = Ferric::start(
        lab.path(),
        "edge",
        port,
        &hosts_config(port, "first", &hosts),
    );

    wait_until("the circuit breaker is open", || {
        get(port, "wrong.example", &[]).status == 503
    });
    assert_ok(&get(port, "right.example", &[]), "cn=<edge>");
    assert_eq!(get(port, "also-wrong.example", &[]).status, 503);

    // A reload keeps the state of the settings that stay.
    let [_, (_, corrected), _] = &mut hosts;
    *corrected = right;
    ferric.reload_with(&hosts_config(port, "second", &hosts));
    wait_until("the second configuration is in use", || {
        get(port, "load.example", &[]).text.contains("second")
    });
    assert_eq!(get(port, "also-wrong.example", &[]).status, 503);
    assert_ok(&get(port, "wrong.example", &[]), "cn=<edge>");
}

#[test]
fn a_failing_probe_affects_only_the_hosts_that_configure_it() {
    let lab = Lab::new();
    let (backend_port, _backend) = lab
        .backend("location /healthy {\nstatus 200\n}\nlocation /sick {\nstatus 500\n}\nstatus 200");
    let url = format!("https://localhost:{backend_port}");
    let edge = lab.ca.client("edge");
    let checked = |uri: &str| {
        let probe = format!(
            "active_check {{\nuri \"{uri}\"\ninterval \"0.2s\"\nconsecutive_fails 1\n\
             consecutive_passes 1\n}}"
        );
        upstream(&url, &lab.ca, &edge, &probe)
    };
    let hosts = [
        ("healthy.example", checked("/healthy")),
        ("sick.example", checked("/sick")),
        ("unchecked.example", upstream(&url, &lab.ca, &edge, "")),
    ];
    let port = free_port();
    let _ferric = Ferric::start(
        lab.path(),
        "edge",
        port,
        &hosts_config(port, "first", &hosts),
    );

    wait_until("the probe has failed", || {
        get(port, "sick.example", &[]).status == 503
    });
    for _ in 0..10 {
        assert_eq!(get(port, "sick.example", &[]).status, 503);
        assert_eq!(get(port, "healthy.example", &[]).status, 200);
        assert_eq!(get(port, "unchecked.example", &[]).status, 200);
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Starts a cleartext backend that keeps connections open and answers with the
/// head of the request, including a PROXY protocol header before it.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn cleartext_backend() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            std::thread::spawn(move || answer_with_heads(stream.unwrap()));
        }
    });
    port
}

/// Answers requests on `stream` until the peer closes it.
fn answer_with_heads(mut stream: TcpStream) -> std::io::Result<()> {
    while stream.peek(&mut [0])? > 0 {
        let head = read_head(&mut stream)?;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            head.len()
        )?;
        stream.write_all(&head)?;
    }
    Ok(())
}

/// The value of `proxy_concurrent_conns` that allows each thread `per_thread`
/// connections.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn concurrent_conns(per_thread: usize) -> usize {
    per_thread * std::thread::available_parallelism().unwrap().get()
}

#[test]
fn idle_connections_make_room_for_other_clients() {
    let lab = Lab::new();
    let port = free_port();
    let proxy = format!(
        "upstream \"http://127.0.0.1:{}\"\nproxy_header v1",
        cleartext_backend()
    );
    let config = edge_config(port, &proxy).replace(
        "runtime {",
        &format!("proxy_concurrent_conns {}\nruntime {{", concurrent_conns(4)),
    );
    let _edge = Ferric::start(lab.path(), "edge", port, &config);
    for round in 0..2 {
        for client in 1..=20 {
            let address = format!("192.0.2.{client}");
            let response = get(port, "app.example", &[("X-Forwarded-For", &address)]);
            assert_ok(&response, &format!("PROXY TCP4 {address} "));
            assert_eq!(response.text.matches("PROXY").count(), 1, "round {round}");
        }
    }
}

#[test]
fn idle_connections_make_room_for_other_upstreams() {
    let lab = Lab::new();
    let port = free_port();
    let hosts = ["one.example", "two.example", "three.example"].map(|host| {
        let proxy = format!("upstream \"http://127.0.0.1:{}\"", cleartext_backend());
        (host, proxy)
    });
    let config = hosts_config(port, "first", &hosts).replacen(
        "runtime {",
        &format!("proxy_concurrent_conns {}\nruntime {{", concurrent_conns(1)),
        1,
    );
    let _edge = Ferric::start(lab.path(), "edge", port, &config);
    for _ in 0..3 {
        for (host, _) in &hosts {
            assert_ok(&get(port, host, &[]), &format!("host: {host}"));
        }
    }
}

/// Sends the first line of each of the `connections` to `lines`, and never
/// answers. Returns the connections, which stay open until then.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn report_first_lines<S: Read + Send + 'static>(
    connections: impl Iterator<Item = std::io::Result<S>>,
    lines: &mpsc::Sender<String>,
) -> Vec<BufReader<S>> {
    let mut open = Vec::new();
    for stream in connections {
        let mut stream = BufReader::new(stream.unwrap());
        let mut line = String::new();
        stream.read_line(&mut line).unwrap();
        open.push(stream);
        if lines.send(line).is_err() {
            break;
        }
    }
    open
}

#[test]
fn active_health_checks_connect_like_requests() {
    let lab = Lab::new();
    let http2 = "PRI * HTTP/2.0\r\n";
    let proxy = "PROXY TCP4 127.0.0.1 127.0.0.1 ";
    for (index, (setting, expected)) in [
        ("http2 false", "GET /"),
        ("proxy_header v1", proxy),
        ("http2", http2),
        ("http2_only", http2),
        ("proxy_header v1\nhttp2", proxy),
    ]
    .into_iter()
    .enumerate()
    {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = tcp.local_addr().unwrap();
        let socket = lab.path().join(format!("{index}.sock"));
        let unix = UnixListener::bind(&socket).unwrap();
        let (tcp_lines, tcp_received) = mpsc::channel();
        let (unix_lines, unix_received) = mpsc::channel();
        std::thread::spawn(move || report_first_lines(tcp.incoming(), &tcp_lines));
        std::thread::spawn(move || report_first_lines(unix.incoming(), &unix_lines));

        for (upstream, received) in [
            (String::new(), tcp_received),
            (format!("unix \"{}\"", socket.display()), unix_received),
        ] {
            let (port, _edge) = lab.edge(&format!(
                "upstream \"http://{address}\" {{\n{upstream}\n\
                 active_check {{\ninterval \"0.2s\"\n}}\n}}\n{setting}"
            ));
            let next_line = || {
                received
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap_or_else(|e| panic!("{setting} {upstream}: {e}"))
            };
            // Requests start the probes, but the first one can be too early for
            // that. Neither request ends, so the third connection comes from a
            // probe at the latest.
            let _first = SlowPost::start(port, "app.example");
            let line = next_line();
            let _second = SlowPost::start(port, "app.example");
            for line in [line, next_line(), next_line()] {
                assert!(
                    line.starts_with(expected) || line.starts_with("POST /"),
                    "{setting} {upstream}: {line}"
                );
            }
        }
    }
}

#[test]
fn active_health_checks_accept_what_answers_requests() {
    let lab = Lab::new();
    let http2 = free_port();
    let config = format!(
        "{GLOBAL}\n*:{http2} {{\nhttp {{\nprotocols h2c\n}}\n\
         status 200 {{\nbody \"version=<{{{{request.version}}}}>\"\n}}\n}}"
    );
    let _backend = Ferric::start(lab.path(), "backend", http2, &config);
    for (port, setting, probed, expected) in [
        (
            cleartext_backend(),
            "proxy_header v1",
            "PROXY TCP4",
            "GET /",
        ),
        (http2, "http2", "version=<HTTP/2", "version=<HTTP/2"),
    ] {
        let (port, _edge) = lab.edge(&format!(
            "upstream \"http://127.0.0.1:{port}\" {{\nactive_check {{\ninterval \"0.1s\"\n\
             consecutive_fails 1\nbody_match \"{probed}\"\n}}\n}}\n{setting}"
        ));
        for _ in 0..5 {
            assert_ok(&get(port, "app.example", &[]), expected);
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Starts a cleartext backend that answers each request after `finish` got a
/// message.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn slow_backend() -> (u16, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (arrive, arrived) = mpsc::channel();
    let (finish, finished) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let stream = stream.unwrap();
            stream.peek(&mut [0]).unwrap();
            arrive.send(()).unwrap();
            finished.recv().unwrap();
            answer_with_heads(stream).unwrap();
        }
    });
    (port, arrived, finish)
}

#[test]
fn a_request_waits_only_briefly_for_a_connection() {
    let lab = Lab::new();
    let port = free_port();
    let (busy, arrived, finish) = slow_backend();
    let busy = format!(
        "upstream \"http://127.0.0.1:{busy}\" {{\nlimit 1\nconnection_timeout \"0.3s\"\n}}\n\
         circuit_breaker {{\nmax_fails 1\n}}"
    );
    let spare = format!(
        "{busy}\nupstream \"http://127.0.0.1:{}\" {{\npriority 1\n}}",
        cleartext_backend()
    );
    let config = hosts_config(
        port,
        "first",
        &[("busy.example", busy), ("spare.example", spare)],
    );
    let edge = Ferric::start(lab.path(), "edge", port, &config);

    let first = std::thread::spawn(move || get(port, "busy.example", &[]));
    arrived.recv().unwrap();
    let start = Instant::now();
    assert_eq!(get(port, "busy.example", &[]).status, 503);
    assert!(start.elapsed() >= Duration::from_millis(300));
    wait_until("the reason is in the log", || {
        edge.log().contains("no free connection")
    });
    // Another backend takes over.
    assert_ok(&get(port, "spare.example", &[]), "host: spare.example");

    // A full pool is no failure of the backend.
    finish.send(()).unwrap();
    assert_ok(&first.join().unwrap(), "host: busy.example");
    assert_ok(&get(port, "busy.example", &[]), "host: busy.example");
}

/// Starts a backend that takes 20 ms for each request. Returns its port and the
/// most requests that it has had at once.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn counting_backend() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let most = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&most);
    std::thread::spawn(move || {
        let current = Arc::new(AtomicUsize::new(0));
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let (current, most) = (Arc::clone(&current), Arc::clone(&counted));
            std::thread::spawn(move || {
                while stream.read(&mut [0; 4096]).is_ok_and(|read| read > 0) {
                    let now = current.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(20));
                    current.fetch_sub(1, Ordering::SeqCst);
                    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                    if stream.write_all(answer).is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, most)
}

// Requirement: a backend never gets more requests at once than its `limit`
// allows, however many worker threads Ferric has, and no request is lost.
#[test]
fn worker_threads_share_the_limit_of_an_upstream() {
    const LIMIT: usize = 2;
    let lab = Lab::new();
    let port = free_port();
    let (backend, most) = counting_backend();
    let upstream = format!(
        "upstream \"http://127.0.0.1:{backend}\" {{\nlimit {LIMIT}\nconnection_timeout \"30s\"\n}}"
    );
    let config =
        hosts_config(port, "first", &[("app.example", upstream)]).replacen("cpu_affinity 0", "", 1);
    let _edge = Ferric::start(lab.path(), "edge", port, &config);
    std::thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| {
                for _ in 0..5 {
                    assert_eq!(get(port, "app.example", &[]).status, 200);
                }
            });
        }
    });
    assert_eq!(most.load(Ordering::SeqCst), LIMIT);
}

#[test]
fn an_upgraded_connection_uses_the_client_certificate() {
    let lab = Lab::new();
    let identity = lab.ca.client("edge");
    let backend = RawBackend::start(
        "127.0.0.1:0",
        &lab.ca,
        &lab.server,
        "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n",
    );
    let (port, _edge) = lab.edge(&upstream(
        &format!("https://{}", backend.address),
        &lab.ca,
        &identity,
        "",
    ));
    assert_eq!(upgrade_and_echo(port, "hello"), "hello");
    let seen = backend.take_seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].client_cert.as_ref(), identity.chain().first());
}

#[test]
fn a_421_from_the_backend_is_not_retried() {
    let lab = Lab::new();
    let backend = RawBackend::start(
        "127.0.0.1:0",
        &lab.ca,
        &lab.server,
        "HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\n\r\n",
    );
    let (port, _edge) = lab.edge(&upstream(
        &format!("https://{}", backend.address),
        &lab.ca,
        &lab.ca.client("edge"),
        "",
    ));
    assert_eq!(get(port, "app.example", &[]).status, 421);
    assert_eq!(backend.take_seen().len(), 1);
}

#[test]
fn active_health_checks_present_the_client_certificate() {
    let lab = Lab::new();
    let health = format!("status 503 {{\nurl \"/sick\"\n}}\n{ECHO}");
    let (backend_port, _backend) = lab.backend(&health);
    let url = format!("https://localhost:{backend_port}");
    let check = |uri: &str| {
        format!(
            "active_check {{\nuri \"{uri}\"\ninterval \"0.2s\"\nconsecutive_fails 1\n\
             body_match \"cn=<edge>\"\n}}"
        )
    };

    let good = lab.ca.client("edge");
    let (port, edge) = lab.edge(&upstream(&url, &lab.ca, &good, &check("/healthy")));
    for _ in 0..10 {
        assert_ok(&get(port, "app.example", &[]), "cn=<edge>");
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(!edge.log().contains("unhealthy"), "{}", edge.log());

    // A backend that answers its probes with 503, and one that refuses the
    // certificate of the probe, are taken out.
    let refused = Ca::new(lab.path(), "other-ca").client("edge");
    for (identity, uri) in [(&good, "/sick"), (&refused, "/healthy")] {
        let (port, edge) = lab.edge(&upstream(&url, &lab.ca, identity, &check(uri)));
        let _starts_the_checks = get(port, "app.example", &[]);
        wait_until("the backend is unhealthy", || {
            edge.log().contains("marked unhealthy")
        });
        assert_eq!(get(port, "app.example", &[]).status, 503);
    }
}

/// Answers every request on `socket` with a 200 and the requested path.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn serve_unix(socket: &Path) {
    let listener = UnixListener::bind(socket).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let head = String::from_utf8(read_head(&mut stream).unwrap()).unwrap();
            let path = head.split(' ').nth(1).unwrap();
            // The proxy may close a connection that it no longer needs.
            let _closed = write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{path}",
                path.len()
            );
        }
    });
}

#[test]
fn active_health_checks_use_the_unix_socket() {
    let lab = Lab::new();
    let socket = lab.path().join("backend.sock");
    serve_unix(&socket);
    // Nothing listens on the TCP address in the URL.
    let (port, edge) = lab.edge(&format!(
        "upstream \"http://localhost:{}\" {{\nunix \"{}\"\nactive_check {{\nuri \"/probe\"\n\
         interval \"0.2s\"\nconsecutive_fails 1\nbody_match \"/probe\"\n}}\n}}",
        free_port(),
        socket.display()
    ));
    for _ in 0..10 {
        assert_ok(&get(port, "app.example", &[]), "\r\n\r\n/");
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    // Without the socket, the probes fail.
    std::fs::remove_file(&socket).unwrap();
    wait_until("the backend is unhealthy", || {
        edge.log().contains("marked unhealthy")
    });
}

#[test]
fn a_reload_stops_the_probes_of_the_old_configuration() {
    let lab = Lab::new();
    let edge_identity = lab.ca.client("edge");
    let backend = RawBackend::start(
        "127.0.0.1:0",
        &lab.ca,
        &lab.server,
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    );
    let url = format!("https://localhost:{}", backend.address.port());
    let port = free_port();
    let config = |load: &str, probe: &str| {
        let check = format!("active_check {{\nuri \"{probe}\"\ninterval \"0.1s\"\n}}");
        let proxy = upstream(&url, &lab.ca, &edge_identity, &check);
        hosts_config(port, load, &[("app.example", proxy)])
            .replace("console_log\n", "console_log\nbuffer_request 1024\n")
    };
    let edge = Ferric::start(lab.path(), "edge", port, &config("first", "/old-probe"));

    // This request reaches the proxy after the reload, with the old configuration.
    let mut slow = SlowPost::start(port, "app.example");
    std::thread::sleep(std::time::Duration::from_millis(300));
    edge.reload_with(&config("second", "/new-probe"));
    wait_until("the second configuration is in use", || {
        get(port, "load.example", &[]).text.contains("second")
    });
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(slow.finish().status, 200);
    assert_eq!(get(port, "app.example", &[]).status, 200);

    std::thread::sleep(std::time::Duration::from_millis(500));
    backend.take_seen();
    std::thread::sleep(std::time::Duration::from_secs(1));
    let probes: Vec<_> = backend
        .take_seen()
        .into_iter()
        .map(|seen| seen.head)
        .collect();
    assert!(
        probes.iter().any(|head| head.contains("/new-probe")),
        "{probes:?}"
    );
    assert!(
        !probes.iter().any(|head| head.contains("/old-probe")),
        "{probes:?}"
    );
}

#[test]
fn a_reload_picks_up_replaced_certificate_files() {
    let lab = Lab::new();
    let identity = lab.ca.client("edge");
    let old_certificate = identity.chain().remove(0);
    let replacement = lab.ca.client("edge-renewed");
    let new_certificate = replacement.chain().remove(0);
    let backend = RawBackend::start(
        "127.0.0.1:0",
        &lab.ca,
        &lab.server,
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    );
    let (port, edge) = lab.edge(&upstream(
        &format!("https://localhost:{}", backend.address.port()),
        &lab.ca,
        &identity,
        "",
    ));
    let presented = || {
        assert_ok(&get(port, "app.example", &[]), "ok");
        let mut seen = backend.take_seen();
        assert_eq!(seen.len(), 1);
        let seen = seen.remove(0);
        (seen.client_cert.unwrap(), seen.connection)
    };

    let (certificate, first_connection) = presented();
    assert_eq!(certificate, old_certificate);
    identity.replace_with(&replacement);
    // Until the reload, the pooled connection and its certificate stay.
    assert_eq!(presented(), (old_certificate, first_connection));

    edge.reload();
    wait_until("the edge presents the new certificate", || {
        presented().0 == new_certificate
    });
    // The connection with the old certificate is not taken up again.
    for _ in 0..5 {
        assert_eq!(presented().0, new_certificate);
    }
    wait_until("the old connection is closed", || {
        backend.open_connections() == 1
    });
}

#[test]
fn an_unusable_credential_stops_the_load() {
    let lab = Lab::new();
    let one = lab.ca.client("one");
    let two = lab.ca.client("two");
    let mixed = Identity {
        cert: one.cert,
        key: two.key,
    };
    let port = free_port();
    let config = edge_config(port, &upstream("https://localhost:1", &lab.ca, &mixed, ""));
    let log = Ferric::refused(lab.path(), "edge", &config);
    assert!(log.contains("one.crt") && log.contains("two.key"), "{log}");
}

/// A client CA that is not named must not become the public CAs.
#[test]
fn a_client_ca_without_a_value_stops_the_load() {
    let lab = Lab::new();
    let config = backend_config(free_port(), &lab.server, &lab.ca, "status 200");
    let named = format!("client_auth_ca \"{}\"", lab.ca.cert.display());
    assert!(config.contains(&named), "{config}");
    for unusable in [
        "",
        "client_auth_ca",
        "client_auth_ca \"\"",
        "client_auth_ca true",
    ] {
        let log = Ferric::refused(lab.path(), "backend", &config.replace(&named, unusable));
        assert!(log.contains("`client_auth_ca`"), "{unusable}: {log}");
    }
}

/// Files that hold no usable CA certificate, and the error for each.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn unusable_ca_files(dir: &Path) -> Vec<(std::path::PathBuf, &'static str)> {
    let no_ca = "no PEM certificate";
    let mut files = vec![
        (dir.join("absent.pem"), "No such file"),
        (dir.to_path_buf(), "Is a directory"),
    ];
    for (name, content, error) in [
        ("empty.pem", "", no_ca),
        ("text.pem", "no certificate", no_ca),
        (
            "damaged.pem",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            "invalid peer certificate",
        ),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        files.push((path, error));
    }
    files
}

// Requirement: Ferric never runs without the client CA that it was told to use.
#[test]
fn a_client_ca_file_that_cannot_be_used_stops_the_load() {
    let lab = Lab::new();
    let config = backend_config(free_port(), &lab.server, &lab.ca, "status 200");
    let ca = lab.ca.cert.display().to_string();
    for required in ["", "client_auth_required false\n"] {
        let config = config.replace("client_auth\n", &format!("client_auth\n{required}"));
        for (unusable, error) in unusable_ca_files(lab.path()) {
            let unusable = unusable.display().to_string();
            let log = Ferric::refused(lab.path(), "backend", &config.replace(&ca, &unusable));
            let names_the_file = log.contains(&format!("`client_auth_ca` file {unusable:?}"));
            assert!(names_the_file && log.contains(error), "{unusable}: {log}");
        }
    }
}

#[test]
fn a_reload_with_an_unusable_client_ca_file_keeps_the_old_one() {
    let lab = Lab::new();
    let port = free_port();
    let config = backend_config(port, &lab.server, &lab.ca, ECHO);
    let backend = Ferric::start(lab.path(), "backend", port, &config);
    let identity = lab.ca.client("edge");
    let other = Ca::new(lab.path(), "other-ca").client("other");
    let ca = lab.ca.cert.display().to_string();
    for (index, (unusable, error)) in unusable_ca_files(lab.path()).iter().enumerate() {
        backend.reload_with(&config.replace(&ca, &unusable.display().to_string()));
        wait_until("the reload is refused", || {
            backend.log().matches("reload was refused").count() == index + 1
        });
        let log = backend.log();
        let names_the_file = |line: &str| line.contains(&format!("{unusable:?}"));
        assert!(
            log.lines()
                .any(|line| names_the_file(line) && line.contains(error)),
            "{log}"
        );
        let roots = lab.ca.roots();
        let response = get_tls(port, &roots, Some(&identity), "app.example", &[]);
        assert_ok(&response.unwrap(), "cn=<edge>");
        for (refused, alert) in [
            (None, AlertDescription::CertificateRequired),
            (Some(&other), AlertDescription::UnknownCA),
        ] {
            assert_eq!(tls_refusal(port, &roots, refused), alert);
        }
    }
}

#[test]
fn a_reload_with_an_unusable_credential_keeps_the_old_one() {
    let lab = Lab::new();
    let identity = lab.ca.client("edge");
    let (backend_port, _backend) = lab.backend(ECHO);
    let (port, edge) = lab.edge(&upstream(
        &format!("https://localhost:{backend_port}"),
        &lab.ca,
        &identity,
        "",
    ));
    assert_ok(&get(port, "app.example", &[]), "cn=<edge>");
    std::fs::write(&identity.key, "").unwrap();
    edge.reload();
    wait_until("the reload is refused", || {
        edge.log().contains("backend-ca-edge.key")
    });
    for _ in 0..3 {
        assert_ok(&get(port, "app.example", &[]), "cn=<edge>");
    }
}

#[test]
fn a_refused_reload_changes_nothing() {
    let lab = Lab::new();
    let identity = lab.ca.client("edge");
    let (backend_port, _backend) = lab.backend(ECHO);
    let url = format!("https://localhost:{backend_port}");
    let port = free_port();
    let good = upstream(&url, &lab.ca, &identity, "");
    let absent = lab.path().join("absent");
    let mistyped = Identity {
        cert: absent.clone(),
        key: identity.key.clone(),
    };
    let second_port = free_port();
    let refused = [
        hosts_config(
            port,
            "second",
            &[("app.example", upstream(&url, &lab.ca, &mistyped, ""))],
        ),
        format!(
            "{}\ndict.example:{port} {{\ncompression_dictionary \"{}\" \"/*\"\n}}\n",
            hosts_config(port, "second", &[("app.example", good.clone())]),
            absent.display(),
        ),
        format!(
            "{}\ntls.example:{second_port} {{\ntls {{\nprovider manual\ncert \"{}\"\nkey \"{}\"\n}}\n}}\n",
            hosts_config(port, "second", &[("app.example", good.clone())]),
            absent.display(),
            identity.key.display(),
        ),
    ];
    let first = hosts_config(port, "first", &[("app.example", good.clone())]);
    let edge = Ferric::start(lab.path(), "edge", port, &first);
    assert_ok(&get(port, "app.example", &[]), "cn=<edge>");

    for (refusals, config) in (1..).zip(&refused) {
        edge.reload_with(config);
        wait_until("the log reports the refused reload", || {
            edge.log().matches("reload was refused").count() == refusals
        });
        assert!(edge.log().contains("absent"), "{config}");
        assert_ok(&get(port, "load.example", &[]), "first");
        assert_ok(&get(port, "app.example", &[]), "cn=<edge>");
    }

    edge.reload_with(&hosts_config(port, "third", &[("app.example", good)]));
    wait_until("a correct configuration is loaded", || {
        get(port, "load.example", &[]).text.contains("third")
    });
}

/// A certificate chosen by the request can only be checked per request. When
/// it is unusable, no other handler of the host answers instead.
#[test]
fn a_credential_that_fails_for_a_request_does_not_fall_through() {
    let lab = Lab::new();
    let identity = lab.ca.client("edge");
    let (backend_port, _backend) = lab.backend(ECHO);
    std::fs::write(lab.path().join("index.html"), "static file").unwrap();
    let port = free_port();
    let dir = lab.path().display();
    let config = format!(
        r#"
{GLOBAL}
*:{port} {{
    root "{dir}"
    proxy {{
        ca "{}"
        upstream "https://localhost:{backend_port}" {{
            cert "{dir}/backend-ca-{{{{request.header.x-tenant}}}}.crt"
            key "{}"
        }}
    }}
}}
"#,
        lab.ca.cert.display(),
        identity.key.display(),
    );
    let _edge = Ferric::start(lab.path(), "edge", port, &config);
    assert_ok(
        &get(port, "app.example", &[("X-Tenant", "edge")]),
        "cn=<edge>",
    );
    let response = get(port, "app.example", &[("X-Tenant", "other")]);
    assert_eq!(response.status, 502, "{response:?}");
    assert!(!response.text.contains("static file"), "{response:?}");
}

#[test]
fn an_upstream_with_a_certificate_is_never_used_without_tls() {
    let lab = Lab::new();
    let edge = lab.ca.client("edge");
    let (tls_port, _backend) = lab.backend(ECHO);
    let plain_port = free_port();
    let _plain = Ferric::start(
        lab.path(),
        "plain",
        plain_port,
        &format!("{GLOBAL}\n*:{plain_port} {{\nstatus 200\n}}"),
    );
    let (port, _ferric) = lab.edge(&upstream(
        "{{request.header.x-backend}}",
        &lab.ca,
        &edge,
        "",
    ));
    for url in [
        format!("http://localhost:{plain_port}"),
        format!("HTTP://localhost:{plain_port}"),
        format!("localhost:{plain_port}"),
        format!("127.0.0.1:{plain_port}"),
    ] {
        let response = get(port, "app.example", &[("X-Backend", &url)]);
        assert_eq!(response.status, 502, "{url}");
    }
    let url = format!("https://localhost:{tls_port}");
    assert_ok(
        &get(port, "app.example", &[("X-Backend", &url)]),
        "cn=<edge>",
    );

    for (name, scheme, reason) in [
        (
            "cleartext",
            "http://",
            "needs an upstream with an `https://` URL",
        ),
        (
            "without-scheme",
            "",
            "has to start with `http://` or `https://`",
        ),
    ] {
        let url = format!("{scheme}127.0.0.1:{plain_port}");
        let config = edge_config(free_port(), &upstream(&url, &lab.ca, &edge, ""));
        let log = Ferric::refused(lab.path(), name, &config);
        assert!(log.contains(reason), "{log}");
    }
}

/// A visitor with a certificate from one CA, an edge that authenticates it,
/// and a backend that only knows the CA of the edge's own certificate.
#[test]
fn mtls_on_both_hops_keeps_the_identities_apart() {
    let lab = Lab::new();
    let visitor_ca = Ca::new(lab.path(), "visitor-ca");
    let edge_server = visitor_ca.server();
    let (backend_port, _backend) = lab.backend(ECHO);
    let url = format!("https://localhost:{backend_port}");

    let port = free_port();
    let config = backend_config(
        port,
        &edge_server,
        &visitor_ca,
        &format!(
            "proxy {{\nrequest_header X-Client-CN \"{{{{mtls.cn}}}}\"\n{}\n}}",
            upstream(&url, &lab.ca, &lab.ca.client("edge"), "")
        ),
    );
    let edge = Ferric::start(lab.path(), "edge", port, &config);

    let roots = visitor_ca.roots();
    let visit = |identity: Option<&Identity>, headers: &[(&str, &str)]| {
        get_tls(port, &roots, identity, "app.example", headers)
    };
    let alice = visitor_ca.client("alice");
    let bob = visitor_ca.client("bob");
    let expired = visitor_ca.issue("late", &PKCS_ECDSA_P256_SHA256, Validity::Expired);
    let edge_ca_visitor = lab.ca.client("intruder");

    // Without a certificate the edge accepts, it ends the handshake.
    for (refused, alert) in [
        (None, AlertDescription::CertificateRequired),
        (Some(&expired), AlertDescription::CertificateExpired),
        (Some(&edge_ca_visitor), AlertDescription::UnknownCA),
    ] {
        assert_eq!(tls_refusal(port, &roots, refused), alert);
    }

    // Visitors share pooled backend connections but not their identity, and
    // cannot claim another one, whatever the spelling of the header.
    for _ in 0..3 {
        for (visitor, cn) in [(&alice, "alice"), (&bob, "bob")] {
            for forged in ["X-Client-CN", "x-client-cn", "X_Client_CN", "X-Client_CN"] {
                let response =
                    visit(Some(visitor), &[(forged, "root"), (forged, "admin")]).unwrap();
                assert_ok(&response, &format!("user=<{cn}>"));
                assert_ok(&response, "cn=<edge>");
            }
        }
    }
    drop(edge);

    // The backend knows the CA of the edge only: a visitor certificate does
    // not open it, not even when the edge presents one.
    let server_roots = lab.ca.roots();
    for (refused, alert) in [
        (None, AlertDescription::CertificateRequired),
        (Some(&alice), AlertDescription::UnknownCA),
    ] {
        assert_eq!(tls_refusal(backend_port, &server_roots, refused), alert);
    }
    let (port, _edge) = lab.edge(&upstream(&url, &lab.ca, &alice, ""));
    assert_eq!(get(port, "app.example", &[]).status, 502);
}

/// CGI, WSGI and similar backends read `X_Client_CN` and `X-Client-CN` as the
/// same variable, so the edge must not pass on either spelling.
#[test]
fn a_visitor_cannot_send_another_spelling_of_a_header_the_edge_controls() {
    let lab = Lab::new();
    let backend = RawBackend::start(
        "127.0.0.1:0",
        &lab.ca,
        &lab.server,
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    );
    let (port, _edge) = lab.edge(&format!(
        "request_header X-Client-CN \"verified\"\nrequest_header -X-Internal-Role\n{}",
        upstream(
            &format!("https://{}", backend.address),
            &lab.ca,
            &lab.ca.client("edge"),
            "",
        )
    ));
    let response = get(
        port,
        "app.example",
        &[
            ("X_Client_CN", "forged"),
            ("X-Client_CN", "forged"),
            ("X.Client.CN", "forged"),
            ("X~Client~CN", "forged"),
            ("X_Internal-Role", "forged"),
            ("X_Forwarded_For", "forged"),
            ("X_Forwarded_Proto", "forged"),
            ("X_Real_IP", "forged"),
            ("X_App_Setting", "kept"),
        ],
    );
    assert_ok(&response, "ok");
    let seen = backend.take_seen();
    let head = &seen[0].head;
    assert!(!head.contains("forged"), "{head}");
    assert!(head.contains("x-client-cn: verified"), "{head}");
    assert!(head.contains("x_app_setting: kept"), "{head}");
}

#[test]
fn removing_an_underscore_spelling_keeps_the_header_itself() {
    let lab = Lab::new();
    let backend = RawBackend::start(
        "127.0.0.1:0",
        &lab.ca,
        &lab.server,
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    );
    let (port, _edge) = lab.edge(&format!(
        "request_header -X_Client_CN\n{}",
        upstream(
            &format!("https://{}", backend.address),
            &lab.ca,
            &lab.ca.client("edge"),
            "",
        )
    ));
    let headers = [("X-Client-CN", "verified"), ("X_Client_CN", "forged")];
    assert_ok(&get(port, "app.example", &headers), "ok");
    let seen = backend.take_seen();
    let head = &seen[0].head;
    assert!(head.contains("x-client-cn: verified"), "{head}");
    assert!(!head.contains("forged"), "{head}");
}
