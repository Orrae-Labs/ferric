//! A certificate authority, `ferric` processes and small HTTP peers for the mTLS tests.

#![expect(
    unreachable_pub,
    reason = "`pub(crate)` in this private module trips `redundant_pub_crate`"
)]

use std::ffi::OsStr;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, PKCS_ECDSA_P256_SHA256,
    RevokedCertParams, SanType, SerialNumber, SignatureAlgorithm, date_time_ymd,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{AlertDescription, HandshakeKind, RootCertStore};

const DEADLINE: Duration = Duration::from_secs(20);

/// PEM files of a certificate and its private key.
pub struct Identity {
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl Identity {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn chain(&self) -> Vec<CertificateDer<'static>> {
        CertificateDer::pem_file_iter(&self.cert)
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::from_pem_file(&self.key).unwrap()
    }

    /// Replaces the files of `self` with those of `other`.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn replace_with(&self, other: &Self) {
        std::fs::copy(&other.cert, &self.cert).unwrap();
        std::fs::copy(&other.key, &self.key).unwrap();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Validity {
    Current,
    Expired,
}

/// A private CA whose files live in `dir`.
pub struct Ca {
    dir: PathBuf,
    name: &'static str,
    issuer: Issuer<'static, KeyPair>,
    pub cert: PathBuf,
}

impl Ca {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn new(dir: &Path, name: &'static str) -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        let key = KeyPair::generate().unwrap();
        let cert = dir.join(format!("{name}.crt"));
        std::fs::write(&cert, params.self_signed(&key).unwrap().pem()).unwrap();
        Self {
            dir: dir.to_owned(),
            name,
            issuer: Issuer::new(params, key),
            cert,
        }
    }

    /// A server certificate for `localhost` and the loopback addresses.
    pub fn server(&self) -> Identity {
        self.issue("server", &PKCS_ECDSA_P256_SHA256, Validity::Current)
    }

    /// A client certificate with `cn` as its common name.
    pub fn client(&self, cn: &str) -> Identity {
        self.issue(cn, &PKCS_ECDSA_P256_SHA256, Validity::Current)
    }

    /// A server certificate for the host `name` only.
    #[cfg(not(feature = "fips"))]
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn server_for(&self, name: &str) -> Identity {
        let names = [SanType::DnsName(name.try_into().unwrap())];
        self.issue_for(&names, name, &PKCS_ECDSA_P256_SHA256, Validity::Current)
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn issue(
        &self,
        cn: &str,
        algorithm: &'static SignatureAlgorithm,
        validity: Validity,
    ) -> Identity {
        let names = [
            SanType::DnsName("localhost".try_into().unwrap()),
            SanType::IpAddress("127.0.0.1".parse().unwrap()),
            SanType::IpAddress("::1".parse().unwrap()),
        ];
        self.issue_for(&names, cn, algorithm, validity)
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn issue_for(
        &self,
        names: &[SanType],
        cn: &str,
        algorithm: &'static SignatureAlgorithm,
        validity: Validity,
    ) -> Identity {
        let key = KeyPair::generate_for(algorithm).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.serial_number = Some(SerialNumber::from_slice(cn.as_bytes()));
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.subject_alt_names = names.to_vec();
        if validity == Validity::Expired {
            params.not_before = date_time_ymd(2020, 1, 1);
            params.not_after = date_time_ymd(2021, 1, 1);
        }
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        let identity = Identity {
            cert: self.dir.join(format!("{}-{cn}.crt", self.name)),
            key: self.dir.join(format!("{}-{cn}.key", self.name)),
        };
        std::fs::write(&identity.cert, cert.pem()).unwrap();
        std::fs::write(&identity.key, key.serialize_pem()).unwrap();
        identity
    }

    /// Writes a revocation list with the certificates that [`Self::issue`] made for `names`.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn write_crl(&self, file: &Path, names: &[&str]) {
        let date = date_time_ymd(2020, 1, 1);
        let revoked = names.iter().map(|name| RevokedCertParams {
            serial_number: SerialNumber::from_slice(name.as_bytes()),
            revocation_time: date,
            reason_code: None,
            invalidity_date: None,
        });
        let list = CertificateRevocationListParams {
            this_update: date,
            next_update: date_time_ymd(2100, 1, 1),
            crl_number: SerialNumber::from(1),
            issuing_distribution_point: None,
            revoked_certs: revoked.collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        };
        std::fs::write(file, list.signed_by(&self.issuer).unwrap().pem().unwrap()).unwrap();
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn roots(&self) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_file(&self.cert).unwrap())
            .unwrap();
        Arc::new(roots)
    }
}

/// A port that nothing listens on and that no other test gets. It is below the
/// ports that the system picks for outgoing connections.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
pub fn free_port() -> u16 {
    static USED: AtomicU16 = AtomicU16::new(0);
    // No two tests that run at the same time have the same slot in nextest. Without
    // nextest, they share this process and `USED`.
    let slot = std::env::var("NEXTEST_TEST_GLOBAL_SLOT")
        .ok()
        .and_then(|slot| slot.parse::<u16>().ok())
        .unwrap_or(0);
    let first = 20_000 + slot % 25 * 500;
    let start = u16::try_from(std::process::id() % 500).unwrap();
    loop {
        let port = first + (start + USED.fetch_add(1, Ordering::Relaxed)) % 500;
        // A TCP listener would do too, but a process that another test starts at that
        // moment inherits it, and then the port looks ready before it is.
        if TcpStream::connect(("127.0.0.1", port)).is_err()
            && UdpSocket::bind(("0.0.0.0", port)).is_ok()
        {
            return port;
        }
    }
}

/// A `ferric run` process, stopped on drop.
pub struct Ferric {
    child: Child,
    config: PathBuf,
    log: PathBuf,
}

impl Ferric {
    /// Starts Ferric with `config` and waits for it to listen on `port`.
    pub fn start(dir: &Path, name: &str, port: u16, config: &str) -> Self {
        Self::start_with_roots(dir, name, port, config, None)
    }

    /// Like [`Self::start`], with the certificates in `roots` as the ones of
    /// the operating system.
    pub fn start_with_roots(
        dir: &Path,
        name: &str,
        port: u16,
        config: &str,
        roots: Option<&Path>,
    ) -> Self {
        let ferric = Self::spawn(dir, name, config, roots);
        ferric.wait_for(&format!("{name} listens on {port}"), || {
            TcpStream::connect(("127.0.0.1", port)).is_ok()
        })
    }

    /// Starts Ferric with `config` and waits for it to listen on `socket`.
    pub fn start_unix(dir: &Path, name: &str, socket: &Path, config: &str) -> Self {
        let ferric = Self::spawn(dir, name, config, None);
        ferric.wait_for(&format!("{name} listens on {}", socket.display()), || {
            UnixStream::connect(socket).is_ok()
        })
    }

    /// Waits until the new process is `ready`.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn wait_for(mut self, what: &str, mut ready: impl FnMut() -> bool) -> Self {
        wait_until(what, || {
            let ended = self.child.try_wait().unwrap();
            assert_eq!(ended, None, "{}", self.log());
            ready()
        });
        self
    }

    /// Starts Ferric with a `config` it must refuse, and returns its log.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn refused(dir: &Path, name: &str, config: &str) -> String {
        let mut ferric = Self::spawn(dir, name, config, None);
        wait_until(&format!("{name} refuses its configuration"), || {
            ferric
                .child
                .try_wait()
                .unwrap()
                .is_some_and(|status| !status.success())
        });
        ferric.log()
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn spawn(dir: &Path, name: &str, config: &str, roots: Option<&Path>) -> Self {
        let config_path = dir.join(format!("{name}.conf"));
        std::fs::write(&config_path, config).unwrap();
        let variable = roots.map(|roots| ("SSL_CERT_DIR", roots.as_os_str()));
        Self::spawn_with(dir, name, &config_path, variable)
    }

    /// Starts Ferric with the configuration at `config_path` and `variable` in its environment,
    /// and waits for nothing.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn spawn_with(
        dir: &Path,
        name: &str,
        config_path: &Path,
        variable: Option<(&str, &OsStr)>,
    ) -> Self {
        let log_file = std::fs::File::create(dir.join(format!("{name}.log"))).unwrap();
        Self::spawn_logging_to(dir, name, config_path, variable, log_file.into())
    }

    /// The same with `output` as its standard streams, which [`log`](Self::log) does not see.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn spawn_logging_to(
        dir: &Path,
        name: &str,
        config_path: &Path,
        variable: Option<(&str, &OsStr)>,
        output: OwnedFd,
    ) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_ferric"))
            .env_remove("SSL_CERT_FILE")
            .envs(variable)
            .args(["run", "--config"])
            .arg(config_path)
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .unwrap();
        Self {
            child,
            config: config_path.to_owned(),
            log: dir.join(format!("{name}.log")),
        }
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn log(&self) -> String {
        match std::fs::read_to_string(&self.log) {
            Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
            log => log.unwrap(),
        }
    }

    /// The number of files and sockets that the process has open.
    #[cfg(target_os = "linux")]
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn open_files(&self) -> usize {
        std::fs::read_dir(format!("/proc/{}/fd", self.child.id()))
            .unwrap()
            .count()
    }

    /// Limits how many files and sockets the process can have open.
    #[cfg(target_os = "linux")]
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn limit_open_files(&self, count: usize) {
        let limited = Command::new("prlimit")
            .arg(format!("--pid={}", self.child.id()))
            .arg(format!("--nofile={count}:"))
            .status()
            .unwrap();
        assert!(limited.success());
    }

    /// Tells the process to load its configuration again.
    pub fn reload(&self) {
        self.signal("-HUP");
    }

    /// Asks the process to end.
    pub fn stop(&self) {
        self.signal("-TERM");
    }

    /// Runs `action` while the process is stopped, so that it sees nothing of it
    /// before the action is over.
    pub fn while_paused(&self, action: impl FnOnce()) {
        self.signal("-STOP");
        action();
        self.signal("-CONT");
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Waits for the end of the process.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn exit_status(&mut self) -> ExitStatus {
        let mut status = None;
        wait_until("the process has ended", || {
            status = self.child.try_wait().unwrap();
            status.is_some()
        });
        status.unwrap()
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn has_ended(&mut self) -> bool {
        self.child.try_wait().unwrap().is_some()
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn signal(&self, name: &str) {
        let sent = Command::new("kill")
            .args([name, &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
    }

    /// Tells the process to load `config`.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn reload_with(&self, config: &str) {
        std::fs::write(&self.config, config).unwrap();
        self.reload();
    }
}

impl Drop for Ferric {
    fn drop(&mut self) {
        let _already_ended = self.child.kill();
        let _status = self.child.wait();
        let log = self.log();
        // With io_uring, the system closes the ports of a killed process a little later. Until
        // then, they can take connections away from the next server.
        let ports = log
            .lines()
            .filter(|line| line.contains("server listening on") && !line.contains("HTTP/3"))
            .filter_map(|line| line.rsplit(':').next()?.trim().parse::<u16>().ok());
        for port in ports {
            let deadline = Instant::now() + DEADLINE;
            while connect(port).is_ok() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        if std::thread::panicking() {
            eprintln!("--- {} ---\n{log}", self.log.display());
        }
    }
}

/// The value at the end of a `line` of Prometheus metrics, if it is a whole number.
pub fn whole_value<T: std::str::FromStr>(line: &str) -> Option<T> {
    let (_, value) = line.rsplit_once(' ')?;
    value.strip_suffix(".0").unwrap_or(value).parse().ok()
}

/// Polls `condition` until it holds, and panics after [`DEADLINE`].
pub fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < DEADLINE, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub text: String,
}

fn request_text(host: &str, path: &str, headers: &[(&str, &str)]) -> String {
    let mut request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (name, value) in headers {
        request.extend([name, ": ", value, "\r\n"]);
    }
    request.push_str("\r\n");
    request
}

pub fn exchange(mut stream: impl Read + Write, request: &str) -> std::io::Result<Response> {
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    let mut bytes = Vec::new();
    match stream.read_to_end(&mut bytes) {
        Ok(_) => {}
        // A peer may close the socket without a `close_notify`.
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => {}
        Err(e) => return Err(e),
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let status = text
        .strip_prefix("HTTP/1.1 ")
        .and_then(|rest| rest.get(..3))
        .and_then(|status| status.parse().ok())
        .ok_or_else(|| {
            if text.is_empty() {
                std::io::Error::other("no response")
            } else {
                std::io::Error::other(format!("not a response: {text:?}"))
            }
        })?;
    Ok(Response { status, text })
}

/// Reads the head of an HTTP/1 message, and nothing of what follows it.
pub fn read_head(mut stream: impl Read) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        head.extend(byte);
    }
    Ok(head)
}

/// Reads until the peer ends the connection, also if it resets it or sends no
/// TLS closure alert. A connection that stays open is an error.
pub fn read_until_closed(mut stream: impl Read) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    match stream.read_to_end(&mut bytes) {
        Ok(_) => Ok(bytes),
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::ConnectionReset | ErrorKind::UnexpectedEof
            ) =>
        {
            Ok(bytes)
        }
        Err(e) => Err(e),
    }
}

/// Sends `bytes` and returns the status of each response, once the server has
/// ended the connection.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
pub fn statuses(port: u16, bytes: &str) -> Vec<String> {
    let mut stream = connect(port).unwrap();
    stream.write_all(bytes.as_bytes()).unwrap();
    // The server can reset the connection, because it does not read the rest.
    let answer = read_until_closed(stream).unwrap();
    String::from_utf8_lossy(&answer)
        .split("HTTP/1.")
        .filter_map(|response| {
            let status = response.strip_prefix(['0', '1'])?.strip_prefix(' ')?;
            Some(status.get(..3)?.to_owned())
        })
        .collect()
}

/// Whether `ferric validate` accepts `config`, and what it prints.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
pub fn validate(dir: &Path, config: &str) -> (bool, String) {
    let path = dir.join("validated.conf");
    std::fs::write(&path, config).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ferric"))
        .args(["validate", "--config"])
        .arg(&path)
        .output()
        .unwrap();
    let text = [output.stdout, output.stderr].concat();
    let text = String::from_utf8_lossy(&text).into_owned();
    (output.status.success(), text)
}

pub fn connect(port: u16) -> std::io::Result<TcpStream> {
    let stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(DEADLINE))?;
    Ok(stream)
}

/// Sends a request over cleartext HTTP.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
pub fn get(port: u16, host: &str, headers: &[(&str, &str)]) -> Response {
    let request = request_text(host, "/", headers);
    exchange(connect(port).unwrap(), &request).unwrap()
}

/// Requests `path` over cleartext HTTP.
pub fn get_path(port: u16, path: &str) -> std::io::Result<Response> {
    exchange(connect(port)?, &request_text("localhost", path, &[]))
}

/// Requests `path` over cleartext HTTP with a bearer token.
pub fn get_with_token(port: u16, path: &str, token: &str) -> std::io::Result<Response> {
    get_authorized(port, path, &format!("Bearer {token}"))
}

/// Requests `path` over cleartext HTTP with `authorization` as the credentials.
pub fn get_authorized(port: u16, path: &str, authorization: &str) -> std::io::Result<Response> {
    let headers = [("Authorization", authorization)];
    exchange(connect(port)?, &request_text("localhost", path, &headers))
}

/// Sends a request over cleartext HTTP on a Unix socket.
pub fn get_unix(socket: &Path, host: &str) -> std::io::Result<Response> {
    let stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(DEADLINE))?;
    exchange(stream, &request_text(host, "/", &[]))
}

/// A request whose body stays incomplete until [`Self::finish`].
pub struct SlowPost(TcpStream);

impl SlowPost {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn start(port: u16, host: &str) -> Self {
        let mut stream = connect(port).unwrap();
        write!(
            stream,
            "POST / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: 2\r\n\r\na"
        )
        .unwrap();
        Self(stream)
    }

    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn finish(&mut self) -> Response {
        exchange(&mut self.0, "b").unwrap()
    }
}

/// Sends a request over HTTPS, with a client certificate or without one.
pub fn get_tls(
    port: u16,
    roots: &Arc<RootCertStore>,
    identity: Option<&Identity>,
    host: &str,
    headers: &[(&str, &str)],
) -> std::io::Result<Response> {
    exchange(
        tls_client(connect(port)?, roots, identity),
        &request_text(host, "/", headers),
    )
}

/// The TLS alert with which the server on `port` refuses a client certificate,
/// or the lack of one.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
pub fn tls_refusal(
    port: u16,
    roots: &Arc<RootCertStore>,
    identity: Option<&Identity>,
) -> AlertDescription {
    let mut client = tls_client(connect(port).unwrap(), roots, identity);
    // This finishes the handshake of the client and waits for the server. Without
    // a request on its way, the server cannot reset the connection because of it,
    // which could hide the alert.
    let error = client.read(&mut [0]).unwrap_err();
    let alert = match error.get_ref().and_then(|e| e.downcast_ref()) {
        Some(rustls::Error::AlertReceived(alert)) => Some(*alert),
        _ => None,
    };
    alert.ok_or(error).unwrap()
}

/// A TLS client on `stream`. The handshake starts with the first read or write.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
pub fn tls_client(
    stream: TcpStream,
    roots: &Arc<RootCertStore>,
    identity: Option<&Identity>,
) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    let builder = ferric_tls::builder::client_config_builder()
        .unwrap()
        .with_root_certificates(Arc::clone(roots));
    let config = match identity {
        Some(identity) => builder
            .with_client_auth_cert(identity.chain(), identity.private_key())
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    let connection =
        rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
            .unwrap();
    rustls::StreamOwned::new(connection, stream)
}

/// What a [`RawBackend`] saw of one request.
pub struct Seen {
    /// The index of the connection that carried the request, from 0 in the order
    /// of accept.
    pub connection: usize,
    /// The request line and the header fields, in lowercase.
    pub head: String,
    /// Whether the connection resumed the TLS session of an earlier one.
    pub resumed: bool,
    /// The first certificate of the client.
    pub client_cert: Option<CertificateDer<'static>>,
}

/// An HTTPS backend that answers every request with fixed bytes and echoes
/// what follows a `101` response.
pub struct RawBackend {
    pub address: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    open: Arc<AtomicUsize>,
}

impl RawBackend {
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    pub fn start(bind: &str, ca: &Ca, server: &Identity, response: &'static str) -> Self {
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            ca.roots(),
            Arc::new(ferric_tls::builder::post_quantum_provider()),
        )
        .allow_unauthenticated()
        .build()
        .unwrap();
        let config = Arc::new(
            ferric_tls::builder::server_config_builder()
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(server.chain(), server.private_key())
                .unwrap(),
        );
        let listener = TcpListener::bind(bind).unwrap();
        let address = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let open = Arc::new(AtomicUsize::new(0));
        let open_connections = Arc::clone(&open);
        std::thread::spawn(move || {
            for (connection, stream) in listener.incoming().enumerate() {
                let config = Arc::clone(&config);
                let log = Arc::clone(&log);
                let open = Arc::clone(&open_connections);
                std::thread::spawn(move || {
                    let stream = stream?;
                    open.fetch_add(1, Ordering::SeqCst);
                    // The client side of the test reports a broken connection.
                    let _connection_error = serve(stream, config, connection, &log, response);
                    open.fetch_sub(1, Ordering::SeqCst);
                    std::io::Result::Ok(())
                });
            }
        });
        Self {
            address,
            seen,
            open,
        }
    }

    pub fn open_connections(&self) -> usize {
        self.open.load(Ordering::SeqCst)
    }

    pub fn take_seen(&self) -> Vec<Seen> {
        std::mem::take(&mut *self.seen.lock())
    }
}

fn serve(
    stream: TcpStream,
    config: Arc<rustls::ServerConfig>,
    connection: usize,
    log: &Mutex<Vec<Seen>>,
    response: &str,
) -> std::io::Result<()> {
    let tls = rustls::ServerConnection::new(config).map_err(std::io::Error::other)?;
    let mut stream = rustls::StreamOwned::new(tls, stream);
    loop {
        let head = read_head(&mut stream)?;
        log.lock().push(Seen {
            connection,
            head: String::from_utf8_lossy(&head).to_lowercase(),
            resumed: stream.conn.handshake_kind() == Some(HandshakeKind::Resumed),
            client_cert: stream
                .conn
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|cert| cert.clone().into_owned()),
        });
        stream.write_all(response.as_bytes())?;
        stream.flush()?;
        if response.starts_with("HTTP/1.1 101") {
            let mut byte = [0];
            while stream.read(&mut byte)? != 0 {
                stream.write_all(&byte)?;
                stream.flush()?;
            }
            return Ok(());
        }
    }
}

/// Upgrades a connection to `port` and returns what comes back for `message`.
pub fn upgrade_and_echo(port: u16, message: &str) -> String {
    upgrade_with("Connection: upgrade\r\n", port, message)
}

/// Like [`upgrade_and_echo`], with the `Connection` lines in `connection`.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
pub fn upgrade_with(connection: &str, port: u16, message: &str) -> String {
    let mut stream = connect(port).unwrap();
    stream
        .write_all(
            format!("GET / HTTP/1.1\r\nHost: app.example\r\n{connection}Upgrade: echo\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
    let head = read_head(&mut stream).unwrap();
    assert!(head.starts_with(b"HTTP/1.1 101"), "{head:?}");
    stream.write_all(message.as_bytes()).unwrap();
    let mut echo = vec![0; message.len()];
    stream.read_exact(&mut echo).unwrap();
    String::from_utf8(echo).unwrap()
}

/// The answer to a WebSocket key (RFC 6455 section 1.3).
pub fn websocket_accept(key: &str) -> String {
    let input = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let algorithm = &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY;
    base64::engine::general_purpose::STANDARD
        .encode(aws_lc_rs::digest::digest(algorithm, input.as_bytes()))
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
pub fn http2_frame(kind: u8, flags: u8, stream: u8, payload: &[u8]) -> Vec<u8> {
    let length = u8::try_from(payload.len()).unwrap();
    let mut frame = vec![0, 0, length, kind, flags, 0, 0, 0, stream];
    frame.extend(payload);
    frame
}

/// Runs a client that has [`DEADLINE`] to finish.
#[expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "a failed step must fail the test"
)]
pub fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async { tokio::time::timeout(DEADLINE, future).await })
        .expect("the client got no answer")
}

pub type Http3Client = h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>;

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
pub async fn http3_client(roots: Arc<RootCertStore>, port: u16) -> Http3Client {
    let mut tls = ferric_tls::builder::client_config_builder()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut endpoint = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(tls)));
    let connection = endpoint
        .connect(([127, 0, 0, 1], port).into(), "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, client) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    client
}
