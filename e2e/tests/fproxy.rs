use std::io::Write;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use e2e::common;

struct ForwardProxyTestContext {
    _backend: ContainerAsync<GenericImage>,
    ferric: ContainerAsync<GenericImage>,
    ferric_port: u16,
    // Dropped after the container that mounts it.
    _config_file: tempfile::NamedTempFile,
}

impl ForwardProxyTestContext {
    async fn new(test_name: &str, ferric_config: &[u8]) -> Self {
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
            ferric,
            ferric_port,
            _config_file: config_file,
        }
    }
}

/// The backend answers `/` with a body that the web root of the Ferric image
/// does not have.
async fn assert_backend_response(stream: &mut tokio::net::TcpStream) {
    use tokio::io::AsyncReadExt;

    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let (_, body) = response.split_once("\r\n\r\n").unwrap();
    assert_eq!(body, "Hello, World!", "{response}");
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
    root "/var/www/ferric"
}
"#;

    let ctx = ForwardProxyTestContext::new("connect-80", config).await;

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", ctx.ferric_port))
        .await
        .unwrap();

    let connect_request = "CONNECT backend:3000 HTTP/1.1\r\nHost: backend:3000\r\n\r\n".to_string();
    stream.write_all(connect_request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let response = String::from_utf8(head).unwrap();

    let stderr = e2e::common::stderr_text(&ctx.ferric).await;
    let stdout = e2e::common::stdout_text(&ctx.ferric).await;
    eprintln!("--- Ferric stdout:\n{stdout}\n--- Ferric stderr:\n{stderr}\n--- END");

    assert!(
        response.starts_with("HTTP/1.1 200"),
        "CONNECT tunnel should return 200, got: {response}"
    );

    let http_request = "GET / HTTP/1.1\r\nHost: backend:3000\r\nConnection: close\r\n\r\n";
    stream.write_all(http_request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    assert_backend_response(&mut stream).await;
}

#[tokio::test]
async fn test_forward_proxy_http_forwarding() {
    use tokio::io::AsyncWriteExt;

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

    let ctx = ForwardProxyTestContext::new("http-fwd", config).await;

    let request =
        "GET http://backend:3000/ HTTP/1.1\r\nHost: backend:3000\r\nConnection: close\r\n\r\n"
            .to_string();

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", ctx.ferric_port))
        .await
        .unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    assert_backend_response(&mut stream).await;
}

// The origin gets the host that the ACLs checked and its own credentials, not those for the proxy.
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

    for (header, received) in [
        ("host", "backend:3000"),
        ("proxy-authorization", ""),
        ("authorization", "Bearer for-the-origin"),
    ] {
        // The credentials are `test:test`.
        let request = format!(
            "GET http://backend:3000/echo-header?name={header} HTTP/1.1\r\n\
             Host: denied.example\r\n\
             Proxy-Authorization: Basic dGVzdDp0ZXN0\r\n\
             Authorization: Bearer for-the-origin\r\n\
             Connection: close\r\n\r\n"
        );
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", ctx.ferric_port))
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
