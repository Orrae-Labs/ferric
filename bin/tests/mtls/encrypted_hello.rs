//! Encrypted Client Hello (RFC 9849) over TCP and HTTP/3.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use bytes::Buf as _;
use rustls::client::{EchConfig, EchGreaseConfig, EchMode, EchStatus};
use rustls::crypto::aws_lc_rs::hpke::{
    DH_KEM_X25519_HKDF_SHA256_AES_128, X_WING_HKDF_SHA256_AES_256,
};
use rustls::crypto::hpke::Hpke;
use rustls::pki_types::{EchConfigListBytes, ServerName};
use rustls::{AlertDescription, ClientConfig, ClientConnection, PeerIncompatible};

use super::support::{
    Ca, Ferric, Response, block_on, connect, exchange, free_port, get_path, validate,
};
use super::{GLOBAL, Lab};

const PUBLIC: &str = "public.test";
const SECRET: &str = "secret.test";
const METHODS: [&dyn Hpke; 2] = [
    X_WING_HKDF_SHA256_AES_256,
    DH_KEM_X25519_HKDF_SHA256_AES_128,
];

struct Server {
    lab: Lab,
    port: u16,
    ferric: Ferric,
}

fn key_file(lab: &Lab) -> PathBuf {
    lab.path().join("ech.pem")
}

/// Each host has a certificate for its own name, and answers with it.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn config(lab: &Lab, port: u16) -> String {
    let file = key_file(lab);
    let mut config = format!(
        "{GLOBAL}\n{{\nech {PUBLIC} {{\nfile \"{}\"\n}}\n}}\n",
        file.display()
    );
    for name in [PUBLIC, SECRET] {
        let identity = lab.ca.server_for(name);
        writeln!(
            config,
            "{name}:{port} {{\ntls {{\nprovider manual\ncert \"{}\"\nkey \"{}\"\n}}\n\
             status 200 {{\nbody \"this is {name}\"\n}}\n}}",
            identity.cert.display(),
            identity.key.display()
        )
        .unwrap();
    }
    config
}

impl Server {
    fn start() -> Self {
        let lab = Lab::new();
        let port = free_port();
        let ferric = Ferric::start(lab.path(), "server", port, &config(&lab, port));
        Self { lab, port, ferric }
    }

    /// The value for the DNS that the server logs.
    #[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
    fn dns_parameter(&self) -> Vec<u8> {
        let log = self.ferric.log();
        let (_, value) = log.rsplit_once("parameter ech=").unwrap();
        let value = value.split_whitespace().next().unwrap();
        BASE64_STANDARD.decode(value).unwrap()
    }
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn mode(configs: Vec<u8>, method: &'static dyn Hpke) -> EchMode {
    EchConfig::new(EchConfigListBytes::from(configs), &[method])
        .unwrap()
        .into()
}

#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn client_config(ca: &Ca, ech: EchMode) -> ClientConfig {
    let provider = ferric_tls::builder::post_quantum_provider();
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_ech(ech)
        .unwrap()
        .with_root_certificates(ca.roots())
        .with_no_client_auth()
}

/// The answer to a request over TCP, and what became of the encrypted names.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn get(
    server: &Server,
    ech: EchMode,
    name: &'static str,
) -> std::io::Result<(Response, EchStatus)> {
    let config = client_config(&server.lab.ca, ech);
    let server_name = ServerName::try_from(name).unwrap();
    let client = ClientConnection::new(Arc::new(config), server_name).unwrap();
    let mut stream = rustls::StreamOwned::new(client, connect(server.port)?);
    let request = format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n");
    let response = exchange(&mut stream, &request)?;
    Ok((response, stream.conn.ech_status()))
}

/// The answer to a request over HTTP/3, or the TLS alert that this client sent. It
/// sends one if the server did not decrypt the names.
#[expect(
    clippy::panic,
    clippy::unwrap_used,
    reason = "a failed step must fail the test"
)]
fn get_http3(server: &Server, ech: EchMode, name: &str) -> Result<String, AlertDescription> {
    let mut tls = client_config(&server.lab.ca, ech);
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let address = ([127, 0, 0, 1], server.port).into();
    block_on(async move {
        let endpoint = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
        let connecting = endpoint
            .connect_with(quinn::ClientConfig::new(Arc::new(tls)), address, name)
            .unwrap();
        let connection = match connecting.await {
            Ok(connection) => connection,
            Err(quinn::ConnectionError::TransportError(error)) => {
                // RFC 9001 section 4.8.
                let alert = u64::from(error.code).checked_sub(0x100).unwrap();
                return Err(u8::try_from(alert).unwrap().into());
            }
            Err(error) => panic!("{error}"),
        };
        let transport = h3_quinn::Connection::new(connection);
        let (mut driver, mut client) = h3::client::new(transport).await.unwrap();
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        let request = http::Request::get(format!("https://{name}/"))
            .body(())
            .unwrap();
        let mut stream = client.send_request(request).await.unwrap();
        stream.finish().await.unwrap();
        assert_eq!(stream.recv_response().await.unwrap().status(), 200);
        let mut body = Vec::new();
        while let Some(mut data) = stream.recv_data().await.unwrap() {
            body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
        }
        Ok(String::from_utf8(body).unwrap())
    })
}

// Requirement: the network sees the public name, and the client gets the certificate and
// the content of the host that it asked for.
#[test]
fn the_real_name_is_only_in_the_encrypted_part() {
    let server = Server::start();
    for method in METHODS {
        let ech = || mode(server.dns_parameter(), method);
        let config = client_config(&server.lab.ca, ech());
        let name = ServerName::try_from(SECRET).unwrap();
        let mut hello = Vec::new();
        ClientConnection::new(Arc::new(config), name)
            .unwrap()
            .write_tls(&mut hello)
            .unwrap();
        let has = |name: &str| {
            hello
                .windows(name.len())
                .any(|part| part == name.as_bytes())
        };
        assert!(has(PUBLIC) && !has(SECRET));

        let (response, status) = get(&server, ech(), SECRET).unwrap();
        assert!(
            response.text.ends_with("this is secret.test"),
            "{response:?}"
        );
        assert_eq!(status, EchStatus::Accepted);
        assert_eq!(
            get_http3(&server, ech(), SECRET).unwrap(),
            "this is secret.test"
        );
    }
}

// Requirement: clients without Encrypted Client Hello, and those that only pretend to use
// it, are served as before.
#[test]
fn other_clients_are_served() {
    let server = Server::start();
    for method in METHODS {
        let grease = || {
            let (public_key, _) = method.generate_key_pair().unwrap();
            EchMode::from(EchGreaseConfig::new(method, public_key).unwrap())
        };
        let (response, status) = get(&server, grease(), SECRET).unwrap();
        assert!(
            response.text.ends_with("this is secret.test"),
            "{response:?}"
        );
        assert_eq!(status, EchStatus::Grease);
        assert_eq!(
            get_http3(&server, grease(), SECRET).unwrap(),
            "this is secret.test"
        );
    }
    let tls = ferric_tls::builder::client_config_builder()
        .unwrap()
        .with_root_certificates(server.lab.ca.roots())
        .with_no_client_auth();
    let name = ServerName::try_from(SECRET).unwrap();
    let client = ClientConnection::new(Arc::new(tls), name).unwrap();
    let stream = rustls::StreamOwned::new(client, connect(server.port).unwrap());
    let request = format!("GET / HTTP/1.1\r\nHost: {SECRET}\r\nConnection: close\r\n\r\n");
    let response = exchange(stream, &request).unwrap();
    assert!(
        response.text.ends_with("this is secret.test"),
        "{response:?}"
    );
}

// Requirement: after a change of the keys, clients with the old ones get the new ones with
// the certificate of the public name. If the old keys are still in the file, they work.
#[test]
fn clients_with_old_keys_get_the_new_ones() {
    let server = Server::start();
    let file = key_file(&server.lab);
    let old = server.dns_parameter();
    let old_file = std::fs::read(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    server.ferric.reload();
    super::wait_until("the server has new keys", || server.dns_parameter() != old);

    for method in METHODS {
        let error = get(&server, mode(old.clone(), method), SECRET).unwrap_err();
        let error = error.get_ref().and_then(|error| error.downcast_ref());
        let Some(rustls::Error::PeerIncompatible(
            PeerIncompatible::ServerRejectedEncryptedClientHello(Some(configs)),
        )) = error
        else {
            panic!("{error:?}");
        };
        assert_eq!(configs.len(), METHODS.len());
        let new = mode(server.dns_parameter(), method);
        let (_, status) = get(&server, new, SECRET).unwrap();
        assert_eq!(status, EchStatus::Accepted);
        assert_eq!(
            get_http3(&server, mode(old.clone(), method), SECRET),
            Err(AlertDescription::EncryptedClientHelloRequired)
        );
    }

    let new = server.dns_parameter();
    std::fs::File::options()
        .append(true)
        .open(&file)
        .unwrap()
        .write_all(&old_file)
        .unwrap();
    server.ferric.reload();
    for method in METHODS {
        super::wait_until("the old keys work", || {
            get(&server, mode(old.clone(), method), SECRET).is_ok()
        });
        assert_eq!(
            get_http3(&server, mode(old.clone(), method), SECRET).unwrap(),
            "this is secret.test"
        );
    }
    assert_eq!(server.dns_parameter(), new);
}

// Requirement: the server does not go on without the keys, which would show the names.
#[test]
fn an_unusable_key_file_stops_the_start() {
    let lab = Lab::new();
    std::fs::write(key_file(&lab), "").unwrap();
    let log = Ferric::refused(lab.path(), "server", &config(&lab, free_port()));
    assert!(log.contains("of `ech`: the file has no keys"), "{log}");
}

#[test]
fn a_public_name_without_a_certificate_is_reported() {
    let lab = Lab::new();
    let config = config(&lab, 8443);
    let warning = "No host serves `public.test`, the public name of `ech`, over TLS";
    let (valid, output) = validate(lab.path(), &config);
    assert!(valid && !output.contains(warning), "{output}");
    let config = config.replace("public.test:8443", "other.test:8443");
    let (valid, output) = validate(lab.path(), &config);
    assert!(valid && output.contains(warning), "{output}");
}

// Requirement: an operator can see whether clients use it.
#[test]
fn the_outcome_is_counted() {
    let lab = Lab::new();
    let (port, metrics) = (free_port(), free_port());
    let config = config(&lab, port)
        + &format!(
            "{{\nobservability {{\nprovider prometheus\nendpoint_listen \"127.0.0.1:{metrics}\"\n}}\n}}\n"
        );
    let ferric = Ferric::start(lab.path(), "server", port, &config);
    let server = Server { lab, port, ferric };
    get(&server, mode(server.dns_parameter(), METHODS[0]), SECRET).unwrap();
    super::wait_until("the handshake is counted", || {
        get_path(metrics, "/metrics").is_ok_and(|response| {
            response.text.lines().any(|line| {
                line.starts_with("ferric_tls_handshake_total")
                    && line.contains(SECRET)
                    && line.contains("ferric_tls_ech=\"accepted\"")
            })
        })
    });
}
