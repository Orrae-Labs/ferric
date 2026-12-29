use std::io::Write;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use e2e::common;

use crate::{send_raw, status_code};

/// Ferric and a backend on an isolated Docker network, reached over raw TCP.
struct ForwardProxySecurityContext {
    _backend: ContainerAsync<GenericImage>,
    _ferric: ContainerAsync<GenericImage>,
    ferric_port: u16,
    // Dropped after the container that mounts it.
    _config_file: tempfile::NamedTempFile,
}

impl ForwardProxySecurityContext {
    async fn new(test_name: &str, ferric_config: &[u8]) -> Self {
        // Required by testcontainers' HTTP wait strategy (reqwest with
        // rustls-no-provider needs a process-wide crypto provider).
        common::ensure_crypto_provider();

        let network = format!("e2e-test-sec-fproxy-{test_name}");

        let backend_image = common::build_backend_image().await.unwrap();
        let backend = backend_image
            .with_exposed_port(ContainerPort::Tcp(3000))
            .with_wait_for(WaitFor::Http(Box::new(
                HttpWaitStrategy::new("/")
                    .with_port(ContainerPort::Tcp(3000))
                    .with_response_matcher(|_| true),
            )))
            .with_network(&network)
            .with_hostname("backend")
            .start()
            .await
            .unwrap();

        let mut config_file = common::create_temp_file();
        config_file.as_file_mut().write_all(ferric_config).unwrap();
        config_file.flush().unwrap();

        let ferric_image = common::build_ferric_image().await.unwrap();
        let ferric = ferric_image
            .with_exposed_port(ContainerPort::Tcp(80))
            .with_wait_for(WaitFor::Http(Box::new(
                HttpWaitStrategy::new("/__ready")
                    .with_port(ContainerPort::Tcp(80))
                    .with_response_matcher(|_| true),
            )))
            .with_network(&network)
            .with_hostname("ferric")
            .with_mount(Mount::bind_mount(
                config_file.path().to_string_lossy().to_string(),
                "/etc/ferric.conf",
            ))
            .start()
            .await
            .unwrap();

        let ferric_port = ferric
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap();

        Self {
            _backend: backend,
            _ferric: ferric,
            ferric_port,
            _config_file: config_file,
        }
    }

    async fn tcp(&self) -> tokio::net::TcpStream {
        tokio::net::TcpStream::connect(("127.0.0.1", self.ferric_port))
            .await
            .unwrap()
    }
}

/// DNS-rebinding / SSRF protection: a hostname (or literal IP) that resolves
/// to a denied IP must be rejected with 403 on both the CONNECT tunnel path
/// and the absolute-URI forwarding path.
#[tokio::test]
async fn test_forward_proxy_dns_rebinding_protection() {
    let config = br#"
*:80 {
    forward_proxy {
        allow_domains "*"
        allow_ports 3000
    }
    root "/var/www/ferric"
}
"#;

    let ctx = ForwardProxySecurityContext::new("rebind", config).await;

    // CONNECT to a hostname resolving to a denied (RFC 1918) IP must be 403.
    let mut stream = ctx.tcp().await;
    let response = send_raw(
        &mut stream,
        "CONNECT backend:3000 HTTP/1.1\r\nHost: backend:3000\r\n\r\n",
    )
    .await;
    assert_eq!(
        status_code(&response),
        403,
        "CONNECT to rebinding hostname should be denied with 403, got: {response}"
    );

    // Same enforcement on the absolute-URI (plain HTTP forwarding) path.
    let mut stream = ctx.tcp().await;
    let response = send_raw(
        &mut stream,
        "GET http://backend:3000/ HTTP/1.1\r\nHost: backend:3000\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        status_code(&response),
        403,
        "Forwarded request to rebinding hostname should be denied with 403, got: {response}"
    );

    // Literal loopback IP must be denied even though the domain allowlist is "*".
    let mut stream = ctx.tcp().await;
    let response = send_raw(
        &mut stream,
        "CONNECT 127.0.0.1:3000 HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n\r\n",
    )
    .await;
    assert_eq!(
        status_code(&response),
        403,
        "CONNECT to loopback IP literal should be denied with 403, got: {response}"
    );

    // Obfuscated loopback (hex form parsed by inet_aton) must be denied too.
    let mut stream = ctx.tcp().await;
    let response = send_raw(
        &mut stream,
        "CONNECT 0x7f.0.0.1:3000 HTTP/1.1\r\nHost: 0x7f.0.0.1:3000\r\n\r\n",
    )
    .await;
    assert_eq!(
        status_code(&response),
        403,
        "CONNECT to obfuscated loopback IP should be denied with 403, got: {response}"
    );
}

#[tokio::test]
async fn test_forward_proxy_allow_ports_not_additive() {
    let config = br#"
*:80 {
    forward_proxy {
        allow_domains "*"
        allow_ports 3000
        deny_ips "255.255.255.255"
    }
    root "/var/www/ferric"
}
"#;

    let ctx = ForwardProxySecurityContext::new("ports", config).await;

    // Explicitly allowed port: tunnel establishes and relays the backend.
    let mut stream = ctx.tcp().await;
    let response = send_raw(
        &mut stream,
        "CONNECT backend:3000 HTTP/1.1\r\nHost: backend:3000\r\n\r\n",
    )
    .await;
    assert_eq!(
        status_code(&response),
        200,
        "CONNECT to explicitly allowed port 3000 should return 200, got: {response}"
    );
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: backend:3000\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    stream.flush().await.unwrap();
    let mut tunneled = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.read_to_string(&mut tunneled),
    )
    .await
    .expect("timed out waiting for the tunneled response")
    .unwrap();
    assert_eq!(status_code(&tunneled), 200, "{tunneled}");
    let (_, body) = tunneled.split_once("\r\n\r\n").unwrap();
    assert_eq!(body, "Hello, World!", "{tunneled}");

    // Non-configured ports must NOT be implicitly allowed.
    for port in [80, 443] {
        let mut stream = ctx.tcp().await;
        let response = send_raw(
            &mut stream,
            &format!("CONNECT backend:{port} HTTP/1.1\r\nHost: backend:{port}\r\n\r\n"),
        )
        .await;
        assert_eq!(
            status_code(&response),
            403,
            "CONNECT to non-configured port {port} should be denied with 403, got: {response}"
        );
    }

    // Same port list applies to absolute-URI forwarding.
    let mut stream = ctx.tcp().await;
    let response = send_raw(
        &mut stream,
        "GET http://backend:3000/ HTTP/1.1\r\nHost: backend:3000\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        status_code(&response),
        200,
        "Forwarded request to allowed port 3000 should return 200, got: {response}"
    );

    let mut stream = ctx.tcp().await;
    let response = send_raw(
        &mut stream,
        "GET http://backend:80/ HTTP/1.1\r\nHost: backend:80\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        status_code(&response),
        403,
        "Forwarded request to non-configured port 80 should be denied with 403, got: {response}"
    );
}
