use std::io::Write;
use std::path::Path;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use testcontainers::{
    GenericImage, ImageExt,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use e2e::common;

/// Starts Ferric on `network` with a limit of two requests in the backend `backend`, and
/// returns how many of four requests pass.
async fn allowed_requests(network: &str, backend: &str, certificates: &Path) -> usize {
    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();
    common::write_file(webroot_dir.path().join("test.txt"), b"test content").unwrap();

    config_file
        .as_file_mut()
        .write_all(
            format!(
                r#"
*:80 {{
    rate_limit_backend {{
        type valkey
        key_prefix "e2e:rl:basic:"
        timeout "2s"
        {backend}
    }}
    rate_limit {{
        rate 2
        burst 0
        key uri
    }}
    root "/var/www/ferric"
}}
"#
            )
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    let ferric_image = common::build_ferric_image().await.unwrap();
    let container = ferric_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_mount(Mount::bind_mount(
            webroot_dir.path().to_string_lossy(),
            "/var/www/ferric",
        ))
        .with_mount(Mount::bind_mount(
            certificates.to_string_lossy(),
            "/certificates",
        ))
        .with_mount(Mount::bind_mount(
            config_file.path().to_string_lossy(),
            "/etc/ferric.conf",
        ))
        .start()
        .await
        .expect("Failed to create ferric");

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let mut allowed = 0;
    for _ in 0..4 {
        let response = client
            .get(format!("http://localhost:{port}/test.txt"))
            .send()
            .await
            .expect("request failed");
        if response.status().is_success() {
            allowed += 1;
        } else {
            assert_eq!(response.status(), 429);
        }
    }
    container.stop().await.unwrap();
    allowed
}

fn valkey() -> GenericImage {
    GenericImage::new("valkey/valkey", "9-alpine")
        .with_exposed_port(ContainerPort::Tcp(6379))
        .with_wait_for(WaitFor::message_on_stdout("Ready to accept connections"))
}

#[tokio::test]
async fn test_rate_limiting_valkey_basic() {
    common::ensure_crypto_provider();

    let network = format!("e2e-ratelimit-valkey-{}", std::process::id());
    let _valkey = valkey()
        .with_network(&network)
        .with_hostname("valkey")
        .start()
        .await
        .expect("Failed to start valkey");
    let backend = r#"url "valkey://valkey:6379/0""#;
    let certificates = common::create_temp_dir();
    let allowed = allowed_requests(&network, backend, certificates.path()).await;
    assert_eq!(allowed, 2, "expected burst of 2 through Valkey");
}

/// Writes an authority, and a certificate of it for the server `valkey` that also works for
/// clients.
fn write_certificates(directory: &Path) {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    // With the default name, which the other certificate has too, that one looks self-signed.
    params
        .distinguished_name
        .push(DnType::CommonName, "Test authority");
    let key = KeyPair::generate().unwrap();
    let authority = params.self_signed(&key).unwrap();
    let issuer = Issuer::new(params, key);

    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec!["valkey".to_string()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    for (name, content) in [
        ("ca.pem", authority.pem()),
        ("cert.pem", certificate.pem()),
        ("key.pem", key.serialize_pem()),
    ] {
        common::write_file(directory.join(name), content.as_bytes()).unwrap();
    }
}

// Requirement: the limits work over TLS, with certificates on both sides and a password.
#[tokio::test]
async fn test_rate_limiting_valkey_tls() {
    common::ensure_crypto_provider();

    let certificates = common::create_temp_dir();
    write_certificates(certificates.path());
    let network = format!("e2e-ratelimit-valkey-tls-{}", std::process::id());
    let _valkey = valkey()
        .with_network(&network)
        .with_hostname("valkey")
        .with_mount(Mount::bind_mount(
            certificates.path().to_string_lossy(),
            "/certificates",
        ))
        .with_user("root")
        .with_cmd([
            "valkey-server",
            "--port",
            "0",
            "--tls-port",
            "6379",
            "--tls-ca-cert-file",
            "/certificates/ca.pem",
            "--tls-cert-file",
            "/certificates/cert.pem",
            "--tls-key-file",
            "/certificates/key.pem",
            "--requirepass",
            "p@ss",
        ])
        .start()
        .await
        .expect("Failed to start valkey");
    let backend = r#"
        url "valkeys://:p%40ss@valkey/1"
        fail_open false
        ca /certificates/ca.pem
        cert /certificates/cert.pem
        key /certificates/key.pem
    "#;
    let allowed = allowed_requests(&network, backend, certificates.path()).await;
    assert_eq!(allowed, 2, "expected burst of 2 through Valkey");
}

#[tokio::test]
async fn test_rate_limiting_valkey_fail_open() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();
    common::write_file(webroot_dir.path().join("test.txt"), b"test content").unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
    rate_limit_backend {
        type valkey
        url "valkey://127.0.0.1:6399/0"
        timeout "1s"
    }
    rate_limit {
        rate 1
        burst 0
    }
    root "/var/www/ferric"
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create ferric");

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    for _ in 0..3 {
        let response = client
            .get(format!("http://localhost:{port}/test.txt"))
            .send()
            .await
            .expect("request failed");
        assert!(
            response.status().is_success(),
            "fail-open should allow on Valkey error, got {}",
            response.status()
        );
    }

    container.stop().await.unwrap();
}
