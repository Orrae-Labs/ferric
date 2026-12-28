use std::io::Write;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

mod common;

/// Set up a Ferron container with forward proxy configuration and a backend
/// container on the same Docker network.
struct ForwardProxyTestContext {
    _backend: ContainerAsync<GenericImage>,
    ferron: ContainerAsync<GenericImage>,
    ferron_port: u16,
    // Dropped after the container that mounts it.
    _config_file: tempfile::NamedTempFile,
}

impl ForwardProxyTestContext {
    async fn new(test_name: &str, ferron_config: &[u8]) -> Self {
        common::ensure_crypto_provider();

        let network = format!("e2e-test-fproxy-{test_name}");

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
        config_file.as_file_mut().write_all(ferron_config).unwrap();
        config_file.flush().unwrap();

        let ferron_image = common::build_ferron_image().await.unwrap();
        let ferron = ferron_image
            .with_exposed_port(ContainerPort::Tcp(80))
            .with_wait_for(WaitFor::Http(Box::new(
                HttpWaitStrategy::new("/__ready")
                    .with_port(ContainerPort::Tcp(80))
                    .with_response_matcher(|_| true),
            )))
            .with_network(&network)
            .with_hostname("ferron")
            .with_mount(Mount::bind_mount(
                config_file.path().to_string_lossy().to_string(),
                "/etc/ferron.conf",
            ))
            .start()
            .await
            .unwrap();

        let ferron_port = ferron
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        Self {
            _backend: backend,
            ferron,
            ferron_port,
            _config_file: config_file,
        }
    }
}

#[tokio::test]
async fn test_forward_proxy_connect_port_80() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let config = br#"
*:80 {
    forward_proxy {
        allow_domains "*"
        allow_ports 3000
        deny_ips "255.255.255.255"
    }
    root "/var/www/ferron"
}
"#;

    let ctx = ForwardProxyTestContext::new("connect-80", config).await;

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", ctx.ferron_port))
        .await
        .unwrap();

    let connect_request = "CONNECT backend:3000 HTTP/1.1\r\nHost: backend:3000\r\n\r\n".to_string();
    stream.write_all(connect_request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut buf = vec![0u8; 4096];
    let n = stream.read(&mut buf).await.unwrap();
    buf.truncate(n);
    let response = String::from_utf8_lossy(&buf);

    let stderr =
        String::from_utf8(ctx.ferron.stderr_to_vec().await.unwrap_or_default()).unwrap_or_default();
    let stdout =
        String::from_utf8(ctx.ferron.stdout_to_vec().await.unwrap_or_default()).unwrap_or_default();
    eprintln!(
        "--- Ferron stdout:\n{}\n--- Ferron stderr:\n{}\n--- END",
        stdout, stderr
    );

    assert!(
        response.contains("200") || response.contains("200 OK"),
        "CONNECT tunnel should return 200, got: {}",
        response
    );

    let http_request = "GET / HTTP/1.1\r\nHost: backend:3000\r\nConnection: close\r\n\r\n";
    stream.write_all(http_request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut tunnel_buf = vec![0u8; 4096];
    let n = stream.read(&mut tunnel_buf).await.unwrap();
    tunnel_buf.truncate(n);
    let tunnel_response = String::from_utf8_lossy(&tunnel_buf);

    assert!(
        tunnel_response.contains("200 OK") || tunnel_response.contains("Hello, World!"),
        "Should receive HTTP response from backend through tunnel, got: {}",
        tunnel_response
    );
}

#[tokio::test]
async fn test_forward_proxy_http_forwarding() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let config = br#"
*:80 {
    forward_proxy {
        allow_domains "*"
        allow_ports 3000
        deny_ips "255.255.255.255"
    }
    root "/var/www/ferron"
}
"#;

    let ctx = ForwardProxyTestContext::new("http-fwd", config).await;

    let request =
        "GET http://backend:3000/ HTTP/1.1\r\nHost: backend:3000\r\nConnection: close\r\n\r\n"
            .to_string();

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", ctx.ferron_port))
        .await
        .unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut buf = vec![0u8; 4096];
    let n = stream.read(&mut buf).await.unwrap();
    buf.truncate(n);
    let response = String::from_utf8_lossy(&buf);

    assert!(
        response.contains("200 OK") || response.contains("Hello, World!"),
        "Forward proxy should forward to backend and return response, got: {}",
        response
    );

    let status = response
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    assert_eq!(
        status, 200,
        "Expected 200 from forwarded request, got: {}\nFull response: {}",
        status, response
    );
}

// The origin gets the host that the ACLs checked, and not the credentials for the proxy.
#[tokio::test]
async fn test_forward_proxy_host_and_credentials() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let config = format!(
        r#"
*:80 {{
    basic_auth {{
        users {{
            test "{}"
        }}
    }}
    forward_proxy {{
        allow_domains "backend"
        allow_ports 3000
        deny_ips "255.255.255.255"
    }}
}}
"#,
        password_auth::generate_hash("test")
    );

    let ctx = ForwardProxyTestContext::new("http-creds", config.as_bytes()).await;

    for (header, received) in [("host", "backend:3000"), ("authorization", "")] {
        // The credentials are `test:test`.
        let request = format!(
            "GET http://backend:3000/echo-header?name={header} HTTP/1.1\r\n\
             Host: denied.example\r\n\
             Authorization: Basic dGVzdDp0ZXN0\r\n\
             Connection: close\r\n\r\n"
        );
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", ctx.ferron_port))
            .await
            .unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8(response).unwrap();

        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let body = response.split_once("\r\n\r\n").unwrap().1;
        assert_eq!(body, received, "{header}: {response}");
    }
}
