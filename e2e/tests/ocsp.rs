use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::{io::Write, sync::Arc};

use http::StatusCode;
use parking_lot::Mutex;
use rustls::DigitallySignedStruct;
use rustls::SignatureScheme::{self, *};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use e2e::common::{self, build_ocsp_image};

use rasn::der;
use rasn_ocsp::{BasicOcspResponse, CertStatus, OcspResponse};
use sha1::Sha1;
use sha2::{Digest as Sha2Digest, Sha256};
use x509_parser::prelude::*;

/// A server certificate verifier that records the OCSP response passed by the server.
#[derive(Debug)]
pub struct OcspRecorder {
    pub recorded: Arc<Mutex<Option<Vec<u8>>>>,
}

impl OcspRecorder {
    pub fn new(buf: Arc<Mutex<Option<Vec<u8>>>>) -> Self {
        Self { recorded: buf }
    }
}

impl Default for OcspRecorder {
    fn default() -> Self {
        Self::new(Arc::new(Mutex::new(None)))
    }
}

impl ServerCertVerifier for OcspRecorder {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !ocsp_response.is_empty() {
            let mut lock = self.recorded.lock();
            *lock = Some(ocsp_response.to_vec());
        }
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

enum OcspSignature {
    Valid,
    Forged,
}

enum OcspSigner {
    Ca,
    Separate,
}

async fn create_ocsp_container(
    network: &str,
    cert_dir: &Path,
    signature: OcspSignature,
    signer: OcspSigner,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ocsp_image = build_ocsp_image().await?;
    let mut builder = ocsp_image
        .with_exposed_port(ContainerPort::Tcp(5000))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/ready")
                .with_port(ContainerPort::Tcp(5000))
                .with_expected_status_code(StatusCode::OK),
        )))
        .with_network(network)
        .with_hostname("ocsp")
        .with_mount(Mount::bind_mount(
            cert_dir.to_string_lossy().to_string(),
            "/certs",
        ));
    match signature {
        OcspSignature::Valid => {}
        OcspSignature::Forged => {
            builder = builder.with_env_var("FERRON_E2E_OCSP_FORGE_SIGNATURE", "1");
        }
    }
    match signer {
        OcspSigner::Ca => {}
        OcspSigner::Separate => {
            builder = builder.with_env_var("FERRON_E2E_OCSP_SEPARATE_SIGNER", "1");
        }
    }
    builder.start().await
}

async fn create_ferron_container(
    network: &str,
    config_file: &Path,
    cert_file: &Path,
    key_file: &Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferron_image = common::build_ferron_image().await?;
    ferron_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_exposed_port(ContainerPort::Tcp(443))
        .with_exposed_port(ContainerPort::Udp(443)) // QUIC
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy().to_string(),
            "/etc/ferron.conf",
        ))
        .with_mount(Mount::bind_mount(
            cert_file.to_string_lossy().to_string(),
            "/etc/cert.pem",
        ))
        .with_mount(Mount::bind_mount(
            key_file.to_string_lossy().to_string(),
            "/etc/key.pem",
        ))
        .start()
        .await
}

fn client_config_with_verifier(verifier: OcspRecorder) -> rustls::ClientConfig {
    rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth()
}

struct OcspTest {
    ferron: ContainerAsync<GenericImage>,
    responder: ContainerAsync<GenericImage>,
    cert_dir: tempfile::TempDir,
    _config_file: tempfile::NamedTempFile,
}

impl OcspTest {
    async fn start(
        test_name: &str,
        protocols: &str,
        signature: OcspSignature,
        signer: OcspSigner,
    ) -> Self {
        common::ensure_crypto_provider();

        let cert_dir = common::create_temp_dir();
        let mut config_file = common::create_temp_file();
        write!(
            config_file,
            r#"
{{
  observability {{
    provider console
  }}
}}

*:80 {{
  root "/var/www/ferron"
}}

*:443 {{
  tls {{
    provider manual
    cert "/etc/cert.pem"
    key "/etc/key.pem"
  }}
  http {{
    protocols {protocols}
  }}
  root "/var/www/ferron"
}}
"#
        )
        .unwrap();

        let network = format!("e2e-test-ocsp-{test_name}");
        let responder = create_ocsp_container(&network, cert_dir.path(), signature, signer)
            .await
            .unwrap();
        let ferron = create_ferron_container(
            &network,
            config_file.path(),
            &cert_dir.path().join("server.crt"),
            &cert_dir.path().join("server.key"),
        )
        .await
        .unwrap();

        Self {
            ferron,
            responder,
            cert_dir,
            _config_file: config_file,
        }
    }

    async fn https_port(&self) -> u16 {
        self.ferron
            .get_host_port_ipv4(ContainerPort::Tcp(443))
            .await
            .unwrap()
    }

    /// Requires that `staple` says that the server certificate is good, and that the key of the
    /// certificate in `signer_file` signed it.
    fn assert_good_staple(&self, staple: &[u8], signer_file: &str) {
        let response: OcspResponse = der::decode(staple).unwrap();
        let response_bytes = response.bytes.expect("no response bytes");
        assert_eq!(
            response_bytes.r#type,
            rasn::types::ObjectIdentifier::new(vec![1, 3, 6, 1, 5, 5, 7, 48, 1, 1]).unwrap(),
            "not a BasicOCSPResponse"
        );
        let basic: BasicOcspResponse = der::decode(&response_bytes.response).unwrap();

        let server_der = self.certificate("server.crt");
        let (_, server_cert) = parse_x509_certificate(&server_der).unwrap();
        let ca_der = self.certificate("ca.crt");
        let (_, ca_cert) = parse_x509_certificate(&ca_der).unwrap();
        let signer_der = self.certificate(signer_file);
        let (_, signer_cert) = parse_x509_certificate(&signer_der).unwrap();

        let [single] = basic.tbs_response_data.responses.as_slice() else {
            panic!("not exactly one certificate status");
        };
        assert_eq!(single.cert_status, CertStatus::Good);
        assert_eq!(
            single.cert_id.serial_number.to_string(),
            server_cert.tbs_certificate.serial.to_string()
        );
        let ca_key = &ca_cert.public_key().subject_public_key.data;
        let issuer_key_hash = &*single.cert_id.issuer_key_hash;
        assert!(
            issuer_key_hash == Sha256::digest(ca_key).as_slice()
                || issuer_key_hash == Sha1::digest(ca_key).as_slice(),
            "the issuer is not the test CA"
        );

        let algorithms =
            rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        let (_, rsa_sha256) = algorithms
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == RSA_PKCS1_SHA256)
            .unwrap();
        rsa_sha256[0]
            .verify_signature(
                &signer_cert.public_key().subject_public_key.data,
                &der::encode(&basic.tbs_response_data).unwrap(),
                basic.signature.as_raw_slice(),
            )
            .unwrap_or_else(|_| panic!("{signer_file} did not sign the OCSP response"));
    }

    fn certificate(&self, file_name: &str) -> Vec<u8> {
        let pem = std::fs::read(self.cert_dir.path().join(file_name)).unwrap();
        let (_, pem) = x509_parser::pem::parse_x509_pem(&pem).unwrap();
        pem.contents
    }
}

/// Requests `/` in a new TLS session and returns the OCSP response that the server stapled.
async fn request_staple(port: u16) -> Option<Vec<u8>> {
    let recorder = Arc::new(Mutex::new(None));
    let client_config = client_config_with_verifier(OcspRecorder::new(recorder.clone()));

    tokio::task::spawn_blocking(move || {
        use std::io::Read;

        let tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        tcp.set_write_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();

        let conn = rustls::ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        stream
            .write_all(b"GET / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut response = Vec::new();
        // The response has a length, so a connection closed without close_notify is fine.
        if let Err(error) = stream.read_to_end(&mut response) {
            assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof, "{error}");
        }
        let response = String::from_utf8_lossy(&response);
        assert!(
            response.starts_with("HTTP/1.") && response.contains(" 200 "),
            "{response}"
        );
    })
    .await
    .unwrap();

    recorder.lock().take()
}

async fn quic_handshake_staple(port: u16) -> Option<Vec<u8>> {
    let recorder = Arc::new(Mutex::new(None));
    let mut tls_config = client_config_with_verifier(OcspRecorder::new(recorder.clone()));
    tls_config.enable_early_data = true;
    tls_config.alpn_protocols = vec![b"h3".to_vec()];

    let mut client_endpoint =
        h3_quinn::quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    client_endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_config).unwrap(),
    )));

    let connection = client_endpoint
        .connect(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
            "localhost",
        )
        .unwrap()
        .await
        .expect("the QUIC handshake failed");
    connection.close(0u32.into(), b"");

    recorder.lock().take()
}

#[tokio::test]
async fn test_ocsp_stapling_quic() {
    let test = OcspTest::start(
        "quic",
        r#""h1" "h2" "h3""#,
        OcspSignature::Valid,
        OcspSigner::Ca,
    )
    .await;
    let port = test
        .ferron
        .get_host_port_ipv4(ContainerPort::Udp(443))
        .await
        .unwrap();

    let staple = common::poll_until(async || quic_handshake_staple(port).await)
        .await
        .expect("Ferron stapled no OCSP response");
    test.assert_good_staple(&staple, "ca.crt");

    test.ferron.stop().await.unwrap();
}

#[tokio::test]
async fn test_ocsp_stapling_tcp() {
    let test = OcspTest::start("tcp", r#""h1" "h2""#, OcspSignature::Valid, OcspSigner::Ca).await;
    let port = test.https_port().await;

    let staple = common::poll_until(async || request_staple(port).await)
        .await
        .expect("Ferron stapled no OCSP response");
    test.assert_good_staple(&staple, "ca.crt");

    test.ferron.stop().await.unwrap();
}

#[tokio::test]
async fn test_ocsp_stapling_down() {
    let test = OcspTest::start("down", r#""h1" "h2""#, OcspSignature::Valid, OcspSigner::Ca).await;
    let port = test.https_port().await;

    test.responder.stop_with_timeout(Some(0)).await.unwrap();

    // Requirement: HTTPS works without the responder. A response that Ferron fetched before the
    // responder stopped may still be stapled.
    request_staple(port).await;

    test.ferron.stop().await.unwrap();
}

#[tokio::test]
async fn test_ocsp_stapling_signature_forgery() {
    let test = OcspTest::start(
        "forgery",
        r#""h1" "h2""#,
        OcspSignature::Forged,
        OcspSigner::Ca,
    )
    .await;
    let port = test.https_port().await;

    // The first handshake may be what makes Ferron fetch the OCSP response.
    assert_eq!(request_staple(port).await, None);
    common::poll_until(async || {
        common::stdout_text(&test.ferron)
            .await
            .contains("Signature verification failed")
            .then_some(())
    })
    .await
    .expect("Ferron did not reject the forged OCSP response");
    assert_eq!(request_staple(port).await, None);

    test.ferron.stop().await.unwrap();
}

#[tokio::test]
async fn test_ocsp_stapling_intermediate_signer() {
    let test = OcspTest::start(
        "intermediate",
        r#""h1" "h2""#,
        OcspSignature::Valid,
        OcspSigner::Separate,
    )
    .await;
    let port = test.https_port().await;

    let staple = common::poll_until(async || request_staple(port).await)
        .await
        .expect("Ferron stapled no OCSP response");
    test.assert_good_staple(&staple, "ocsp.crt");

    test.ferron.stop().await.unwrap();
}
