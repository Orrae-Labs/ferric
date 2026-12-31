//! The training run for the profile: static files, the cache and the reverse proxy, over
//! HTTP/1.1, HTTP/2 and HTTP/3.

use std::fs;
use std::net::{Ipv4Addr, TcpStream};
use std::path::Path;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use crate::process::{command, output, run as run_program};

const CONNECTIONS: u32 = 100;
const THREADS: u32 = 4;
const CURL_REQUESTS: u32 = 4000;
const CURL_PROCESSES: u32 = 32;
const TLS_HINT: &str =
    "Ferric accepts only post-quantum TLS, which tools with OpenSSL support from version 3.5 on";
const START_TIME: Duration = Duration::from_secs(30);

pub(crate) struct Options<'a> {
    pub(crate) root: &'a Path,
    pub(crate) ferric: &'a Path,
    pub(crate) emulator: Option<&'a str>,
    pub(crate) sysroot: &'a Path,
    pub(crate) profiles: &'a Path,
    pub(crate) seconds: u32,
    pub(crate) port: u16,
}

/// A server that ends with this value.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _already_ended = self.0.kill();
        let _already_ended = self.0.wait();
    }
}

pub(crate) fn run(options: &Options<'_>) -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let files = directory.path().join("files");
    fs::create_dir(&files)?;
    fs::write(files.join("1k.txt"), "0123456789abcde\n".repeat(64))?;
    fs::write(files.join("1m.txt"), "0123456789abcde\n".repeat(64 * 1024))?;
    create_certificate(directory.path())?;

    let http = options.port;
    let backend = http.checked_add(1).context("the port is too high")?;
    let https = http.checked_add(2).context("the port is too high")?;
    let config = directory.path().join("ferric.conf");
    fs::write(
        &config,
        config_file(directory.path(), http, https, backend, options.emulator),
    )?;

    let mut ferric = options.emulator.map_or_else(
        || Command::new(options.ferric),
        |emulator| {
            let mut ferric = Command::new(emulator);
            ferric.arg("-L").arg(options.sysroot).arg(options.ferric);
            ferric
        },
    );
    let mut ferric = Server(
        ferric
            .args(["run", "-c"])
            .arg(&config)
            .env(
                "LLVM_PROFILE_FILE",
                options.profiles.join("ferric-%p-%m.profraw"),
            )
            .spawn()
            .context("cannot run Ferric")?,
    );
    wait_for(&mut ferric, https)?;

    let plain = format!("http://127.0.0.1:{http}");
    let secure = format!("https://127.0.0.1:{https}");
    if options.emulator.is_some() {
        // Many connections of `wrk` can crash a program in QEMU
        for path in ["/1k.txt", "/1m.txt", "/1k.txt?cache=1", "/proxy/1k.txt"] {
            curl("--http1.1", &format!("{plain}{path}"))?;
        }
        curl("--http2", &format!("{secure}/proxy/1k.txt"))?;
    } else {
        for scenario in ["static-small", "static-large", "cache-http1", "proxy-http1"] {
            wrk(options, scenario, &plain)?;
        }
        h2load(options, &format!("{secure}/proxy/1k.txt"))?;
    }
    if output(command("curl", options.root).arg("--version"))?.contains("HTTP3") {
        curl("--http3-only", &format!("{secure}/proxy/1k.txt"))?;
    } else {
        eprintln!("the training has no HTTP/3, because this curl does not support it");
    }

    // Ferric writes the profile when it ends by itself
    run_program(command("kill", options.root).args(["-INT", &ferric.0.id().to_string()]))?;
    let status = ferric.0.wait()?;
    if !status.success() {
        bail!("Ferric ended with {status}");
    }
    Ok(())
}

fn config_file(
    directory: &Path,
    http: u16,
    https: u16,
    backend: u16,
    emulator: Option<&str>,
) -> String {
    let directory = directory.display();
    // Many requests through io_uring can crash a program in QEMU
    let io_uring = emulator.is_none();
    let host = format!(
        "root {directory}/files
    location /proxy {{
        proxy http://127.0.0.1:{backend}
    }}
    if TO_CACHE {{
        file_cache_control \"public,max-age=3600\"
        cache
    }}"
    );
    format!(
        "{{
    log /dev/null
    error_log /dev/null
    runtime {{
        io_uring {io_uring}
    }}
    http {{
        protocols h1 h2 h3
    }}
}}

match TO_CACHE {{
    request.uri.query.cache == \"1\"
}}

*:{backend} {{
    root {directory}/files
}}

*:{http} {{
    {host}
}}

*:{https} {{
    tls {directory}/cert.pem {directory}/key.pem
    {host}
}}
"
    )
}

fn create_certificate(directory: &Path) -> anyhow::Result<()> {
    output(
        command("openssl", directory)
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes"])
            .args(["-days", "1", "-subj", "/CN=localhost"])
            .args(["-keyout", "key.pem", "-out", "cert.pem"]),
    )
    .map(|_progress| ())
}

fn wait_for(server: &mut Server, port: u16) -> anyhow::Result<()> {
    let start = Instant::now();
    while TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err() {
        if let Some(status) = server.0.try_wait()? {
            bail!("the server for port {port} ended with {status}");
        }
        if start.elapsed() > START_TIME {
            bail!("no server listens on port {port}");
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn wrk(options: &Options<'_>, scenario: &str, url: &str) -> anyhow::Result<()> {
    let script = format!("cross-build/scenarios/{scenario}.lua");
    let report = output(command("wrk", options.root).args([
        format!("--threads={THREADS}"),
        format!("--connections={CONNECTIONS}"),
        format!("--duration={}s", options.seconds),
        format!("--script={script}"),
        url.to_owned(),
    ]))?;
    eprintln!("{scenario}: {report}");
    if report.contains("Non-2xx or 3xx responses") {
        bail!("requests of {scenario} failed, so the profile would be of error responses");
    }
    Ok(())
}

fn h2load(options: &Options<'_>, url: &str) -> anyhow::Result<()> {
    let report = output(command("h2load", options.root).args([
        format!("--duration={}", options.seconds),
        format!("--clients={CONNECTIONS}"),
        format!("--threads={THREADS}"),
        "--max-concurrent-streams=10".to_owned(),
        // `h2load` does not offer post-quantum groups by default
        "--groups=X25519MLKEM768:SecP256r1MLKEM768".to_owned(),
        url.to_owned(),
    ]))
    .context(TLS_HINT)?;
    eprintln!("{report}");
    if report.contains(" 0 succeeded") {
        bail!("no request of h2load succeeded. {TLS_HINT}");
    }
    Ok(())
}

/// Requests a file many times, each time with a new connection.
fn curl(protocol: &str, url: &str) -> anyhow::Result<()> {
    let succeeded = AtomicU32::new(0);
    thread::scope(|scope| {
        for _ in 0..CURL_PROCESSES {
            scope.spawn(|| {
                for _ in 0..CURL_REQUESTS / CURL_PROCESSES {
                    let status = Command::new("curl")
                        .args([
                            "--silent",
                            "--noproxy",
                            "*",
                            "--insecure",
                            "--fail",
                            "--max-time",
                            "10",
                        ])
                        .args([protocol, "--output", "/dev/null", url])
                        .status();
                    if status.is_ok_and(|status| status.success()) {
                        succeeded.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    let succeeded = succeeded.into_inner();
    eprintln!("curl {protocol} {url}: {succeeded} of {CURL_REQUESTS} requests succeeded");
    if succeeded == 0 {
        bail!("no request with `curl {protocol}` succeeded. {TLS_HINT}");
    }
    Ok(())
}
