use e2e::common;

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::{io::Write, path::Path, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use cbc::Decryptor;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use h3::error::StreamError;

use parking_lot::Mutex;
use rustls::AlertDescription;
use rustls::DigitallySignedStruct;
use rustls::NamedGroup;
use rustls::SignatureScheme::{self, *};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Tls12ClientSessionValue, Tls13ClientSessionValue};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

/// A server certificate verifier that always returns a successful verification.
#[derive(Debug)]
pub struct NoServerVerifier;

impl ServerCertVerifier for NoServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            ECDSA_NISTP384_SHA384,
            ECDSA_NISTP256_SHA256,
            ED25519,
            RSA_PSS_SHA512,
            RSA_PSS_SHA384,
            RSA_PSS_SHA256,
            RSA_PKCS1_SHA512,
            RSA_PKCS1_SHA384,
            RSA_PKCS1_SHA256,
        ]
    }
}

async fn create_ferric_container(
    config_file: &Path,
    cert_file: &Path,
    key_file: &Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferric_image = common::build_ferric_image().await?;
    ferric_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_exposed_port(ContainerPort::Tcp(443))
        .with_exposed_port(ContainerPort::Udp(443)) // QUIC
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network("bridge")
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy(),
            "/etc/ferric.conf",
        ))
        .with_mount(Mount::bind_mount(
            cert_file.to_string_lossy(),
            "/etc/cert.pem",
        ))
        .with_mount(Mount::bind_mount(
            key_file.to_string_lossy(),
            "/etc/key.pem",
        ))
        .start()
        .await
}

#[tokio::test]
async fn test_tls_http_1() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();
    let mut cert_file = common::create_temp_file();
    let mut key_file = common::create_temp_file();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    cert_file
        .as_file_mut()
        .write_all(cert.cert.pem().as_bytes())
        .unwrap();
    key_file
        .as_file_mut()
        .write_all(cert.signing_key.serialize_pem().as_bytes())
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  root "/var/www/ferric" # Serve "Ferric is installed successfully" page
}

*:443 {
  tls {
    provider manual
    cert "/etc/cert.pem"
    key "/etc/key.pem"
  }
  root "/var/www/ferric" # Serve "Ferric is installed successfully" page
}
"#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(config_file.path(), cert_file.path(), key_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(443))
        .await
        .unwrap();
    let client = reqwest::ClientBuilder::new()
        .http1_only()
        .tls_danger_accept_invalid_certs(true)
        .tls_danger_accept_invalid_hostnames(true)
        .build()
        .unwrap();

    let response = client
        .get(format!("https://localhost:{port}/"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_tls_http_2() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();
    let mut cert_file = common::create_temp_file();
    let mut key_file = common::create_temp_file();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    cert_file
        .as_file_mut()
        .write_all(cert.cert.pem().as_bytes())
        .unwrap();
    key_file
        .as_file_mut()
        .write_all(cert.signing_key.serialize_pem().as_bytes())
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  root "/var/www/ferric" # Serve "Ferric is installed successfully" page
}

*:443 {
  tls {
    provider manual
    cert "/etc/cert.pem"
    key "/etc/key.pem"
  }
  root "/var/www/ferric" # Serve "Ferric is installed successfully" page
}
"#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(config_file.path(), cert_file.path(), key_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(443))
        .await
        .unwrap();
    let client = reqwest::ClientBuilder::new()
        .tls_danger_accept_invalid_certs(true)
        .tls_danger_accept_invalid_hostnames(true)
        .build()
        .unwrap();

    let response = client
        .get(format!("https://localhost:{port}/"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.version(), reqwest::Version::HTTP_2);

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_tls_http_3() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();
    let mut cert_file = common::create_temp_file();
    let mut key_file = common::create_temp_file();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    cert_file
        .as_file_mut()
        .write_all(cert.cert.pem().as_bytes())
        .unwrap();
    key_file
        .as_file_mut()
        .write_all(cert.signing_key.serialize_pem().as_bytes())
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  root "/var/www/ferric" # Serve "Ferric is installed successfully" page
}

*:443 {
  tls {
    provider manual
    cert "/etc/cert.pem"
    key "/etc/key.pem"
  }
  http {
    protocols "h1" "h2" "h3"
  }
  root "/var/www/ferric" # Serve "Ferric is installed successfully" page
}
"#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(config_file.path(), cert_file.path(), key_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Udp(443))
        .await
        .unwrap();

    let mut tls_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoServerVerifier))
        .with_no_client_auth();

    tls_config.enable_early_data = true;
    tls_config.alpn_protocols = vec![b"h3".into()];

    let mut client_endpoint =
        h3_quinn::quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();

    let client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_config).unwrap(),
    ));
    client_endpoint.set_default_client_config(client_config);

    let conn = client_endpoint
        .connect(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
            "localhost",
        )
        .unwrap()
        .await
        .unwrap();

    let quinn_conn = h3_quinn::Connection::new(conn);

    let (mut driver, mut send_request) = h3::client::new(quinn_conn).await.unwrap();

    let drive = async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await };

    let request = async move {
        let req = http::Request::builder()
            .uri(format!("https://localhost:{port}/"))
            .body(())
            .unwrap();
        let mut stream = send_request.send_request(req).await?;
        stream.finish().await?;

        let resp = stream.recv_response().await?;

        assert_eq!(resp.status(), http::StatusCode::OK);

        Ok::<_, StreamError>(())
    };

    let (req_res, close_reason) = tokio::join!(request, drive);
    req_res.unwrap();
    assert!(close_reason.is_h3_no_error(), "{close_reason}");

    client_endpoint.wait_idle().await;

    container.stop().await.unwrap();
}

/// The status of an HTTP/1.1 request for `host` on a new TLS connection that
/// names `sni`, or an error when the handshake or the connection fails.
async fn http_1_status(port: u16, sni: &str, host: &str) -> std::io::Result<u16> {
    let tls_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoServerVerifier))
        .with_no_client_auth();
    http_1_status_with(tls_config, port, sni, host).await
}

async fn http_1_status_with(
    tls_config: rustls::ClientConfig,
    port: u16,
    sni: &str,
    host: &str,
) -> std::io::Result<u16> {
    let tcp = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
    let mut stream = TlsConnector::from(Arc::new(tls_config))
        .connect(ServerName::try_from(sni.to_string()).unwrap(), tcp)
        .await?;
    stream
        .write_all(
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await?;
    let mut status_line = [0; 12];
    stream.read_exact(&mut status_line).await?;
    let status_line = String::from_utf8_lossy(&status_line);
    Ok(status_line
        .strip_prefix("HTTP/1.1 ")
        .unwrap()
        .parse()
        .unwrap())
}

/// The TLS error that ends a connection naming `sni` from a client without a
/// certificate.
///
/// A TLS 1.3 client finishes its handshake before the server checks the
/// certificate, so the alert can arrive on the first read. No request is sent:
/// unread bytes make the server reset the connection, which can lose the alert.
async fn refusal_without_certificate(port: u16, sni: &str) -> rustls::Error {
    let tls_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoServerVerifier))
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let connected = TlsConnector::from(Arc::new(tls_config))
        .connect(ServerName::try_from(sni.to_string()).unwrap(), tcp)
        .await;
    let error = match connected {
        Ok(mut stream) => stream.read_u8().await.unwrap_err(),
        Err(error) => error,
    };
    error.downcast::<rustls::Error>().unwrap()
}

/// Opens a QUIC connection that names `sni`, for a client without a certificate.
async fn http_3_connection(port: u16, sni: &str) -> quinn::Connection {
    let mut tls_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoServerVerifier))
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![b"h3".into()];
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_config).unwrap(),
    )));
    endpoint
        .connect((Ipv4Addr::LOCALHOST, port).into(), sni)
        .unwrap()
        .await
        .unwrap()
}

/// The statuses of HTTP/3 requests for `hosts`, all on one connection that
/// names `sni`.
async fn http_3_statuses(port: u16, sni: &str, hosts: &[&str]) -> Vec<u16> {
    let connection = http_3_connection(port, sni).await;
    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let driver = tokio::spawn(async move {
        std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let mut statuses = Vec::new();
    for host in hosts {
        let request = http::Request::get(format!("https://{host}/"))
            .body(())
            .unwrap();
        let mut stream = send_request.send_request(request).await.unwrap();
        stream.finish().await.unwrap();
        statuses.push(stream.recv_response().await.unwrap().status().as_u16());
    }
    driver.abort();
    statuses
}

// The TLS handshake uses the SNI hostname and routing uses the request's host.
// A client must not reach a `client_auth` host through the handshake of another.
#[tokio::test]
async fn test_client_auth_is_not_bypassed_with_another_sni() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();
    let mut cert_file = common::create_temp_file();
    let mut key_file = common::create_temp_file();

    let names = ["public.test", "public2.test", "mtls.test"];
    let cert = rcgen::generate_simple_self_signed(names.map(String::from)).unwrap();
    cert_file
        .as_file_mut()
        .write_all(cert.cert.pem().as_bytes())
        .unwrap();
    key_file
        .as_file_mut()
        .write_all(cert.signing_key.serialize_pem().as_bytes())
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  root "/var/www/ferric"
}

public.test:443 {
  tls "/etc/cert.pem" "/etc/key.pem"
  root "/var/www/ferric"
}

public2.test:443 {
  tls "/etc/cert.pem" "/etc/key.pem"
  root "/var/www/ferric"
}

mtls.test:443 {
  tls {
    provider manual
    cert "/etc/cert.pem"
    key "/etc/key.pem"
    client_auth
    client_auth_ca "/etc/cert.pem"
  }
  root "/var/www/ferric"
}
"#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(config_file.path(), cert_file.path(), key_file.path())
        .await
        .unwrap();
    let tcp_port = container
        .get_host_port_ipv4(ContainerPort::Tcp(443))
        .await
        .unwrap();
    let udp_port = container
        .get_host_port_ipv4(ContainerPort::Udp(443))
        .await
        .unwrap();

    for (sni, host, status) in [
        ("public.test", "public.test", 200),
        ("public.test", "public2.test", 200),
        ("public.test", "mtls.test", 421),
        ("public.test", "MTLS.test.:443", 421),
    ] {
        assert_eq!(
            http_1_status(tcp_port, sni, host).await.unwrap(),
            status,
            "{sni} {host}"
        );
    }
    assert_eq!(
        refusal_without_certificate(tcp_port, "mtls.test").await,
        rustls::Error::AlertReceived(AlertDescription::CertificateRequired)
    );

    let hosts = ["public.test", "mtls.test", "public2.test", "mtls.test"];
    assert_eq!(
        http_3_statuses(udp_port, "public.test", &hosts).await,
        [200, 421, 200, 421]
    );
    // As over TCP, the client finishes its handshake before the server refuses it.
    let refusal = http_3_connection(udp_port, "mtls.test")
        .await
        .closed()
        .await;
    let quinn::ConnectionError::ConnectionClosed(refusal) = refusal else {
        panic!("the connection was not refused: {refusal}");
    };
    assert_eq!(
        refusal.error_code,
        quinn::TransportErrorCode::crypto(AlertDescription::CertificateRequired.into())
    );

    container.stop().await.unwrap();
}

// A `client_auth` host without a port gets both default listeners. Without TLS
// it cannot check a certificate, so it must not answer with its content, and a
// client must not get it by claiming that a proxy handled TLS.
#[tokio::test]
async fn test_client_auth_host_is_not_served_over_http() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();
    let mut cert_file = common::create_temp_file();
    let mut key_file = common::create_temp_file();

    let names = ["mtls.test", "noredirect.test"];
    let cert = rcgen::generate_simple_self_signed(names.map(String::from)).unwrap();
    cert_file
        .as_file_mut()
        .write_all(cert.cert.pem().as_bytes())
        .unwrap();
    key_file
        .as_file_mut()
        .write_all(cert.signing_key.serialize_pem().as_bytes())
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"
{
  client_ip_from_header x-forwarded-for {
    trusted_proxy "10.0.0.0/8" "172.16.0.0/12" "192.168.0.0/16"
  }
}

*:80 {
  root "/var/www/ferric"
}

mtls.test {
  tls {
    provider manual
    cert "/etc/cert.pem"
    key "/etc/key.pem"
    client_auth
    client_auth_ca "/etc/cert.pem"
  }
  root "/var/www/ferric"
}

noredirect.test {
  tls {
    provider manual
    cert "/etc/cert.pem"
    key "/etc/key.pem"
    client_auth
    client_auth_ca "/etc/cert.pem"
  }
  https_redirect false
  root "/var/www/ferric"
}
"#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(config_file.path(), cert_file.path(), key_file.path())
        .await
        .unwrap();
    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::ClientBuilder::new()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    for (host, forwarded_proto, status) in [
        ("other.test", "https", 200),
        ("mtls.test", "http", 308),
        ("mtls.test", "https", 421),
        ("noredirect.test", "http", 421),
        ("noredirect.test", "https", 421),
    ] {
        let response = client
            .get(format!("http://localhost:{port}/"))
            .header("Host", host)
            .header("X-Forwarded-Proto", forwarded_proto)
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status().as_u16(),
            status,
            "{host}, X-Forwarded-Proto {forwarded_proto}"
        );
    }

    container.stop().await.unwrap();
}

// A load balancer connects with its client certificate and one server name, and
// sends requests for many hosts. The block for the port has `client_auth`, so
// hosts without `tls` need the certificate too, over plain HTTP as well.
#[tokio::test]
async fn test_client_auth_of_a_port_covers_hosts_behind_a_load_balancer() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();
    let mut cert_file = common::create_temp_file();
    let mut key_file = common::create_temp_file();

    let names = ["backend.internal", "public.test"];
    let cert = rcgen::generate_simple_self_signed(names.map(String::from)).unwrap();
    cert_file
        .as_file_mut()
        .write_all(cert.cert.pem().as_bytes())
        .unwrap();
    key_file
        .as_file_mut()
        .write_all(cert.signing_key.serialize_pem().as_bytes())
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  root "/var/www/ferric"
}

*:443 {
  tls {
    provider manual
    cert "/etc/cert.pem"
    key "/etc/key.pem"
    client_auth
    client_auth_ca "/etc/cert.pem"
  }
  root "/var/www/ferric"
}

app.test {
  https_redirect false
  root "/var/www/ferric"
}

public.test {
  tls "/etc/cert.pem" "/etc/key.pem"
  root "/var/www/ferric"
}
"#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(config_file.path(), cert_file.path(), key_file.path())
        .await
        .unwrap();
    let https_port = container
        .get_host_port_ipv4(ContainerPort::Tcp(443))
        .await
        .unwrap();
    let plain_port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    let load_balancer = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoServerVerifier))
        .with_client_auth_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
    assert_eq!(
        refusal_without_certificate(https_port, "backend.internal").await,
        rustls::Error::AlertReceived(AlertDescription::CertificateRequired)
    );
    for host in ["app.test", "backend.internal", "127.0.0.1"] {
        let status =
            http_1_status_with(load_balancer.clone(), https_port, "backend.internal", host);
        assert_eq!(status.await.unwrap(), 200, "{host}");
        let status = http_1_status(https_port, "public.test", host);
        assert_eq!(status.await.unwrap(), 421, "{host}");
    }
    // A host that needs no certificate is served on both kinds of connections.
    let status = http_1_status(https_port, "public.test", "public.test");
    assert_eq!(status.await.unwrap(), 200);
    let status = http_1_status_with(load_balancer, https_port, "backend.internal", "public.test");
    assert_eq!(status.await.unwrap(), 200);

    let response = reqwest::Client::new()
        .get(format!("http://localhost:{plain_port}/"))
        .header("Host", "app.test")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 421);

    container.stop().await.unwrap();
}

async fn create_ferric_container_with_ticket_keys(
    config_file: &Path,
    cert_file: &Path,
    key_file: &Path,
    ticket_key_file: &Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferric_image = common::build_ferric_image().await?;
    ferric_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_exposed_port(ContainerPort::Tcp(443))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network("bridge")
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy(),
            "/etc/ferric.conf",
        ))
        .with_mount(Mount::bind_mount(
            cert_file.to_string_lossy(),
            "/etc/cert.pem",
        ))
        .with_mount(Mount::bind_mount(
            key_file.to_string_lossy(),
            "/etc/key.pem",
        ))
        .with_mount(Mount::bind_mount(
            ticket_key_file.to_string_lossy(),
            "/etc/session_tickets.keys",
        ))
        .start()
        .await
}

#[derive(Debug)]
struct CapturingSessionStore {
    sessions: Arc<Mutex<std::collections::HashMap<ServerName<'static>, Tls13ClientSessionValue>>>,
}

impl rustls::client::ClientSessionStore for CapturingSessionStore {
    fn set_kx_hint(&self, _: ServerName<'static>, _: NamedGroup) {}
    fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
        None
    }

    fn set_tls12_session(&self, _: ServerName<'static>, _: Tls12ClientSessionValue) {}
    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }
    fn remove_tls12_session(&self, _: &ServerName<'static>) {}

    fn insert_tls13_ticket(&self, key: ServerName<'static>, value: Tls13ClientSessionValue) {
        self.sessions.lock().insert(key, value);
    }
    fn take_tls13_ticket(&self, key: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        self.sessions.lock().remove(key)
    }
}

type HmacSha256 = Hmac<Sha256>;

fn decrypt_ticket(ticket: &[u8], aes_key: &[u8; 32], hmac_key: &[u8; 32]) -> Option<Vec<u8>> {
    if ticket.len() < 16 + 32 {
        return None;
    }
    let iv: &[u8; 16] = &ticket[0..16].try_into().ok()?;
    let ciphertext = &ticket[16..ticket.len() - 32];
    let hmac_val = &ticket[ticket.len() - 32..];

    let mut mac = HmacSha256::new_from_slice(hmac_key).ok()?;
    mac.update(&ticket[..ticket.len() - 32]);
    mac.verify_slice(hmac_val).ok()?;

    let decryptor = Decryptor::<aes::Aes256>::new(aes_key.into(), iv.into());
    let mut buf = ciphertext.to_vec();
    let decrypted = decryptor.decrypt_padded::<Pkcs7>(&mut buf).ok()?;
    Some(decrypted.to_vec())
}

/// The ticket field is private, so the ticket is read from the `ticket: <hex>` part of the `Debug`
/// output.
fn session_ticket_decrypts(
    session: &impl std::fmt::Debug,
    aes_key: &[u8; 32],
    hmac_key: &[u8; 32],
) -> bool {
    let session_debug = format!("{session:?}");
    let Some((_, ticket_onwards)) = session_debug.split_once("ticket: ") else {
        return false;
    };
    let ticket_hex = ticket_onwards
        .split(|c: char| !c.is_ascii_hexdigit())
        .next()
        .unwrap_or(ticket_onwards);

    (0..ticket_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&ticket_hex[i..i + 2], 16).ok())
        .collect::<Option<Vec<u8>>>()
        .is_some_and(|ticket| decrypt_ticket(&ticket, aes_key, hmac_key).is_some())
}

#[tokio::test]
async fn test_tls_session_ticket_decryption_and_resumption() {
    common::ensure_crypto_provider();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();

    let cert_file = common::create_temp_file();
    let key_file = common::create_temp_file();
    let config_file = common::create_temp_file();
    let ticket_key_file = common::create_temp_file();

    let mut ticket_key_record = [0u8; 80];
    getrandom::fill(&mut ticket_key_record).unwrap();
    std::fs::write(ticket_key_file.path(), ticket_key_record).unwrap();

    let aes_key: [u8; 32] = ticket_key_record[16..48].try_into().unwrap();
    let hmac_key: [u8; 32] = ticket_key_record[48..80].try_into().unwrap();

    std::fs::write(cert_file.path(), cert.cert.pem().as_bytes()).unwrap();
    std::fs::write(key_file.path(), cert.signing_key.serialize_pem().as_bytes()).unwrap();

    std::fs::write(
        config_file.path(),
        r#"
*:80 {
  root "/var/www/ferric"
}

*:443 {
  tls {
    provider manual
    cert "/etc/cert.pem"
    key "/etc/key.pem"
    ticket_keys {
      file "/etc/session_tickets.keys"
    }
  }
  root "/var/www/ferric"
}
"#,
    )
    .unwrap();

    let container = create_ferric_container_with_ticket_keys(
        config_file.path(),
        cert_file.path(),
        key_file.path(),
        ticket_key_file.path(),
    )
    .await
    .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(443))
        .await
        .unwrap();

    let sessions = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let store = Arc::new(CapturingSessionStore {
        sessions: sessions.clone(),
    });

    let mut client_config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();

    client_config
        .dangerous()
        .set_certificate_verifier(Arc::new(NoServerVerifier));
    client_config.resumption = rustls::client::Resumption::store(store.clone());
    let client_config = Arc::new(client_config);

    // 1. First connection to get a ticket
    let connector = TlsConnector::from(client_config.clone());
    let stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
        .await
        .unwrap();
    let domain = ServerName::try_from("localhost").unwrap();
    let mut tls_stream = connector.connect(domain.clone(), stream).await.unwrap();

    tls_stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    // Only the tickets matter here, so a connection closed without close_notify is fine.
    let _read_result = tls_stream.read_to_end(&mut buf).await;
    drop(tls_stream);

    tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;

    assert!(!sessions.lock().is_empty(), "No session was captured");
    assert!(
        sessions
            .lock()
            .values()
            .any(|session| session_ticket_decrypts(session, &aes_key, &hmac_key)),
        "Could not decrypt any captured session ticket with the provided keys"
    );

    // 2. Second connection to verify resumption
    let stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
        .await
        .unwrap();
    let mut tls_stream = connector.connect(domain, stream).await.unwrap();

    let (_, conn) = tls_stream.get_mut();
    let is_resumed = conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
    assert!(is_resumed, "Handshake was not resumed");

    container.stop().await.unwrap();
}

/// Sends a request in a new TLS session and reads the answer to its end, so that the client stores
/// the session tickets that the server sent.
async fn request_handshake(connector: &TlsConnector, port: u16) -> rustls::HandshakeKind {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let mut tls_stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await
            .unwrap();
        tls_stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        // The response has a length, so a connection closed without close_notify is fine.
        if let Err(error) = tls_stream.read_to_end(&mut response).await {
            assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof, "{error}");
        }
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        tls_stream.get_ref().1.handshake_kind().unwrap()
    })
    .await
    .expect("no complete answer within 10 seconds")
}

#[tokio::test]
async fn test_tls_session_tickets_auto_rotate_enabled() {
    common::ensure_crypto_provider();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();

    let mut config_file = common::create_temp_file();
    let mut cert_file = common::create_temp_file();
    let mut key_file = common::create_temp_file();

    cert_file
        .as_file_mut()
        .write_all(cert.cert.pem().as_bytes())
        .unwrap();
    key_file
        .as_file_mut()
        .write_all(cert.signing_key.serialize_pem().as_bytes())
        .unwrap();

    // Create Ferric configuration with auto-rotation enabled (using short intervals for testing)
    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  root "/var/www/ferric"
}

*:443 {
  tls {
    provider manual
    cert "/etc/cert.pem"
    key "/etc/key.pem"
    ticket_keys {
      file "/tmp/session_tickets.keys"
      auto_rotate
      rotation_interval "1s"
      max_keys 2
    }
  }
  root "/var/www/ferric"
}
"#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(config_file.path(), cert_file.path(), key_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(443))
        .await
        .unwrap();

    let sessions = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let store = Arc::new(CapturingSessionStore {
        sessions: sessions.clone(),
    });

    let mut client_config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();

    client_config
        .dangerous()
        .set_certificate_verifier(Arc::new(NoServerVerifier));
    client_config.resumption = rustls::client::Resumption::store(store.clone());
    let client_config = Arc::new(client_config);

    let connector = TlsConnector::from(client_config);
    assert_ne!(
        request_handshake(&connector, port).await,
        rustls::HandshakeKind::Resumed
    );
    assert_eq!(
        request_handshake(&connector, port).await,
        rustls::HandshakeKind::Resumed
    );
    assert!(
        !sessions.lock().is_empty(),
        "no ticket to offer after the rotation"
    );

    // Two keys are kept, so the key of the stored ticket is gone after two rotations.
    tokio::time::sleep(tokio::time::Duration::from_secs(3)).await;

    assert_ne!(
        request_handshake(&connector, port).await,
        rustls::HandshakeKind::Resumed
    );

    container.stop().await.unwrap();
}

/// Connect to `port` with a TLS 1.3 client that offers only `groups`, and
/// return the negotiated key exchange group, or the handshake error.
async fn negotiated_group(
    port: u16,
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> Result<NamedGroup, std::io::Error> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoServerVerifier))
        .with_no_client_auth();
    let stream = tokio::net::TcpStream::connect(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::LOCALHOST,
        port,
    )))
    .await?;
    let tls = TlsConnector::from(Arc::new(client_config))
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await?;
    Ok(tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .unwrap()
        .name())
}

#[tokio::test]
async fn test_tls_uses_post_quantum_key_exchange_only() {
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};

    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();
    let mut cert_file = common::create_temp_file();
    let mut key_file = common::create_temp_file();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    cert_file
        .as_file_mut()
        .write_all(cert.cert.pem().as_bytes())
        .unwrap();
    key_file
        .as_file_mut()
        .write_all(cert.signing_key.serialize_pem().as_bytes())
        .unwrap();
    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  root "/var/www/ferric"
}

*:443 {
  tls {
    provider manual
    cert "/etc/cert.pem"
    key "/etc/key.pem"
  }
  root "/var/www/ferric"
}
"#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(config_file.path(), cert_file.path(), key_file.path())
        .await
        .unwrap();
    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(443))
        .await
        .unwrap();

    // A browser-like client that offers the hybrid group first.
    assert_eq!(
        negotiated_group(port, vec![X25519MLKEM768, X25519])
            .await
            .unwrap(),
        NamedGroup::X25519MLKEM768
    );
    // A client that offers the hybrid group last still gets it, after a
    // HelloRetryRequest.
    assert_eq!(
        negotiated_group(port, vec![X25519, SECP256R1, X25519MLKEM768])
            .await
            .unwrap(),
        NamedGroup::X25519MLKEM768
    );
    // A client without ML-KEM is refused.
    assert_eq!(
        negotiated_group(port, vec![X25519, SECP256R1, SECP384R1])
            .await
            .unwrap_err()
            .downcast::<rustls::Error>()
            .unwrap(),
        rustls::Error::AlertReceived(AlertDescription::HandshakeFailure)
    );

    container.stop().await.unwrap();
}
