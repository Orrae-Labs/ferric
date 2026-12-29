use std::{io::Write, path::Path, time::Duration};

use futures_util::{SinkExt, StreamExt};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};
use tokio_tungstenite::{connect_async, tungstenite::protocol::Message};

async fn create_backend_container(
    network: &str,
    cert_dir: &Path,
    hostname: &str,
    backend_name: &str,
    unstable_fails: u32,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let backend_image = e2e::common::build_backend_image().await?;
    backend_image
        .with_exposed_port(ContainerPort::Tcp(3000))
        .with_exposed_port(ContainerPort::Tcp(3001))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(3000))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname(hostname)
        .with_env_var("BACKEND_NAME", backend_name)
        .with_env_var("UNSTABLE_FAILS", unstable_fails.to_string())
        .with_mount(Mount::bind_mount(
            cert_dir.to_string_lossy().to_string(),
            "/etc/certs",
        ))
        .start()
        .await
}

async fn create_ferric_container(
    network: &str,
    config_file: &Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferric_image = e2e::common::build_ferric_image().await?;
    ferric_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_exposed_port(ContainerPort::Tcp(8889)) // Prometheus endpoint
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/%")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname("ferric")
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy().to_string(),
            "/etc/ferric.conf",
        ))
        .start()
        .await
}

async fn wait_for_ferric_tcp_ready(port: u16) {
    for _ in 0..20 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return;
        }

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    panic!("Ferric test container did not become reachable on port {port}");
}

async fn wait_for_ferric_ready_route(port: u16, ferric: &ContainerAsync<GenericImage>) {
    let client = reqwest::Client::new();
    let url = format!("http://localhost:{port}/__ready");

    for _ in 0..100 {
        if let Ok(response) = client.get(&url).send().await
            && response.status() == reqwest::StatusCode::NO_CONTENT
        {
            return;
        }

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    let stdout = e2e::common::stdout_text(ferric).await;
    let stderr = e2e::common::stderr_text(ferric).await;

    panic!(
        "Ferric test container did not become ready at {url}\nstdout:\n{stdout}\n\nstderr:\n{stderr}"
    );
}

struct RProxyTestContext {
    _backend: ContainerAsync<GenericImage>,
    ferric: ContainerAsync<GenericImage>,
    base_url: String,
    ws_url: String,
    client: reqwest::Client,
    // Keep these alive to prevent cleanup
    _cert_dir: tempfile::TempDir,
    _config_file: tempfile::NamedTempFile,
}

impl RProxyTestContext {
    async fn new(test_name: &str) -> Self {
        e2e::common::ensure_crypto_provider();

        let cert_dir = e2e::common::create_temp_dir();
        let mut config_file = e2e::common::create_temp_file();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(cert_dir.path().join("server.crt"), cert.cert.pem()).unwrap();
        std::fs::write(
            cert_dir.path().join("server.key"),
            cert.signing_key.serialize_pem(),
        )
        .unwrap();

        let network = format!("e2e-test-rproxy-{test_name}");

        let backend = create_backend_container(&network, cert_dir.path(), "backend", "backend", 0)
            .await
            .unwrap();

        config_file
            .as_file_mut()
            .write_all(
                br#"
*:80 {
  proxy "http://backend:3000"

  match HEADER {
    request.uri.path == "/header"
  }

  match TLS {
    request.uri.path == "/tls"
  }

  match CLIENT_IP {
    request.uri.path == "/client-ip"
  }

  if CLIENT_IP {
    status 200 {
      body "{{remote.ip}}"
    }
  }

  if HEADER {
    proxy "http://backend:3000" {
      request_header "X-Some-Header" "something"
    }
  }

  if TLS {
    proxy "https://backend:3001" {
      no_verification true
    }
  }
}
"#,
            )
            .unwrap();

        let ferric = create_ferric_container(&network, config_file.path())
            .await
            .unwrap();

        let port = ferric
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap();
        let client = reqwest::Client::new();
        let base_url = format!("http://localhost:{port}");
        let ws_url = format!("ws://localhost:{port}/echo");

        wait_for_ferric_tcp_ready(port).await;

        Self {
            _backend: backend,
            ferric,
            base_url,
            ws_url,
            client,
            _cert_dir: cert_dir,
            _config_file: config_file,
        }
    }
}

struct CircuitBreakerTestContext {
    _backends: Vec<ContainerAsync<GenericImage>>,
    ferric: ContainerAsync<GenericImage>,
    base_url: String,
    client: reqwest::Client,
    _cert_dir: tempfile::TempDir,
    _config_file: tempfile::NamedTempFile,
}

impl CircuitBreakerTestContext {
    async fn new(test_name: &str, config: &[u8], backends: &[(&str, &str, u32)]) -> Self {
        e2e::common::ensure_crypto_provider();

        let cert_dir = e2e::common::create_temp_dir();
        let mut config_file = e2e::common::create_temp_file();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(cert_dir.path().join("server.crt"), cert.cert.pem()).unwrap();
        std::fs::write(
            cert_dir.path().join("server.key"),
            cert.signing_key.serialize_pem(),
        )
        .unwrap();

        let network = format!("e2e-test-rproxy-cb-{test_name}");

        let mut backend_containers = Vec::new();
        for (hostname, backend_name, unstable_fails) in backends {
            backend_containers.push(
                create_backend_container(
                    &network,
                    cert_dir.path(),
                    hostname,
                    backend_name,
                    *unstable_fails,
                )
                .await
                .unwrap(),
            );
        }

        config_file.as_file_mut().write_all(config).unwrap();

        let ferric = create_ferric_container(&network, config_file.path())
            .await
            .unwrap();

        let port = ferric
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap();

        wait_for_ferric_ready_route(port, &ferric).await;

        Self {
            _backends: backend_containers,
            ferric,
            base_url: format!("http://localhost:{port}"),
            client: reqwest::Client::new(),
            _cert_dir: cert_dir,
            _config_file: config_file,
        }
    }

    async fn ferric_logs(&self) -> String {
        let stdout = e2e::common::stdout_text(&self.ferric).await;
        let stderr = e2e::common::stderr_text(&self.ferric).await;

        format!("stdout:\n{stdout}\n\nstderr:\n{stderr}")
    }

    async fn get(&self, path: &str) -> reqwest::Response {
        let url = format!("{}/{}", self.base_url, path.trim_start_matches('/'));

        match self.client.get(&url).send().await {
            Ok(response) => response,
            Err(error) => panic!(
                "GET {url} failed: {error:?}\nFerric logs:\n{}",
                self.ferric_logs().await
            ),
        }
    }

    async fn assert_response(
        &self,
        ordinal: &str,
        path: &str,
        expected_status: reqwest::StatusCode,
        expected_body: &str,
    ) {
        let response = self.get(path).await;
        let status = response.status();
        let body = response.text().await.unwrap();
        assert_eq!(
            status,
            expected_status,
            "Unexpected {ordinal} response body: {body}\nFerric logs:\n{}",
            self.ferric_logs().await
        );
        assert_eq!(
            body,
            expected_body,
            "Ferric logs:\n{}",
            self.ferric_logs().await
        );
    }
}

#[tokio::test]
async fn test_basic_reverse_proxy() {
    let ctx = RProxyTestContext::new("basic").await;
    let response = ctx
        .client
        .get(format!("{}/", ctx.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "Hello, World!");
}

#[tokio::test]
async fn test_websocket() {
    let ctx = RProxyTestContext::new("websocket").await;
    let (mut ws_stream, _) = connect_async(&ctx.ws_url).await.expect("Failed to connect");
    ws_stream
        .send(Message::Text("WEBSOCKET TEST".into()))
        .await
        .expect("Failed to send");
    let message = ws_stream
        .next()
        .await
        .expect("Stream ended")
        .expect("Failed to receive");
    let Message::Text(text) = message else {
        panic!("Received non-text message");
    };
    assert_eq!(text, "WEBSOCKET TEST");
}

#[tokio::test]
async fn test_x_forwarded_for() {
    let ctx = RProxyTestContext::new("xff").await;
    let get_ip = async |path: &str| {
        let response = ctx
            .client
            .get(format!("{}{path}", ctx.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let ip = response.text().await.unwrap();
        ip.parse::<std::net::IpAddr>()
            .unwrap_or_else(|error| panic!("{ip:?}: {error}"))
            .to_canonical()
    };

    let ip_seen_by_backend = get_ip("/ip").await;
    assert_eq!(ip_seen_by_backend, get_ip("/client-ip").await);
    assert_ne!(
        ip_seen_by_backend,
        ctx.ferric.get_bridge_ip_address().await.unwrap()
    );
}

#[tokio::test]
async fn test_hostname_forwarding() {
    let ctx = RProxyTestContext::new("hostname").await;
    // If we manually set Host header to "ferric", we should see "ferric".
    // This verifies that Ferric forwards the Host header it receives (when not using TLS for backend).
    let response = ctx
        .client
        .get(format!("{}/hostname", ctx.base_url))
        .header("Host", "ferric")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "ferric");
}

#[tokio::test]
async fn test_custom_header() {
    let ctx = RProxyTestContext::new("header").await;
    let response = ctx
        .client
        .get(format!("{}/header", ctx.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "something");
}

#[tokio::test]
async fn test_bad_gateway() {
    let ctx = RProxyTestContext::new("502").await;
    // /unsafe destroys socket immediately, causing a backend error which Ferric sees as network error -> 502
    let response = ctx
        .client
        .get(format!("{}/unsafe", ctx.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn test_tls_backend() {
    let ctx = RProxyTestContext::new("tls").await;
    let response = ctx
        .client
        .get(format!("{}/tls", ctx.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "Hello, World!");
}

#[tokio::test]
async fn test_circuit_breaker_skips_backend_after_transport_failure() {
    let ctx = CircuitBreakerTestContext::new(
        "transport",
        br#"
*:80 {
  match READY {
    request.uri.path == "/__ready"
  }

  if READY {
    status 204
  }

  proxy {
    upstream "http://backend-ok:3999"
    upstream "http://backend-ok:3000"

    algorithm round_robin
    retry_connection false

    circuit_breaker {
      max_fails 1
      window "30s"
      open_duration "30s"
      consecutive_passes 1
    }
  }
}
"#,
        &[("backend-ok", "backend-ok", 0)],
    )
    .await;

    let first = ctx.get("/whoami").await;
    assert_eq!(
        first.status(),
        reqwest::StatusCode::BAD_GATEWAY,
        "Ferric logs:\n{}",
        ctx.ferric_logs().await
    );

    ctx.assert_response("second", "/whoami", reqwest::StatusCode::OK, "backend-ok")
        .await;

    ctx.assert_response("third", "/whoami", reqwest::StatusCode::OK, "backend-ok")
        .await;
}

#[tokio::test]
async fn test_circuit_breaker_half_open_recovery() {
    let ctx = CircuitBreakerTestContext::new(
        "recovery",
        br#"
*:80 {
  match READY {
    request.uri.path == "/__ready"
  }

  if READY {
    status 204
  }

  proxy {
    upstream "http://backend-flaky:3000"
    upstream "http://backend-ok:3000"

    algorithm round_robin
    retry_connection false

    circuit_breaker {
      max_fails 1
      window "30s"
      open_duration "1s"
      consecutive_passes 1
      record_5xx true
    }
  }
}
"#,
        &[
            ("backend-flaky", "backend-flaky", 1),
            ("backend-ok", "backend-ok", 0),
        ],
    )
    .await;

    ctx.assert_response(
        "first",
        "/unstable",
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "unstable:backend-flaky",
    )
    .await;

    ctx.assert_response("second", "/unstable", reqwest::StatusCode::OK, "backend-ok")
        .await;

    ctx.assert_response("third", "/unstable", reqwest::StatusCode::OK, "backend-ok")
        .await;

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    ctx.assert_response("fourth", "/unstable", reqwest::StatusCode::OK, "backend-ok")
        .await;

    ctx.assert_response(
        "fifth",
        "/unstable",
        reqwest::StatusCode::OK,
        "backend-flaky",
    )
    .await;
}

#[tokio::test]
async fn test_proxy_http2_only() {
    e2e::common::ensure_crypto_provider();

    let cert_dir = e2e::common::create_temp_dir();
    let mut config_file = e2e::common::create_temp_file();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    std::fs::write(cert_dir.path().join("server.crt"), cert.cert.pem()).unwrap();
    std::fs::write(
        cert_dir.path().join("server.key"),
        cert.signing_key.serialize_pem(),
    )
    .unwrap();

    let network = "e2e-test-proxy-h2only";

    let _backend = create_backend_container(network, cert_dir.path(), "backend", "backend", 0)
        .await
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy "https://backend:3001" {
    no_verification
    http2_only true
  }
}
"#,
        )
        .unwrap();

    let ferric = create_ferric_container(network, config_file.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    let client = reqwest::Client::new();

    let response = client
        .get(format!("http://localhost:{port}/version"))
        .send()
        .await
        .unwrap();

    assert!(response.status().is_success());
    assert_eq!(response.text().await.unwrap(), "2.0");
}

/// # Errors
///
/// Returns the last metrics body read when no sample reports a reused connection in time.
async fn poll_for_reused_connection(
    client: &reqwest::Client,
    metrics_url: &str,
) -> Result<(), String> {
    let mut last_body = String::new();
    for _ in 0..60 {
        if let Ok(response) = client.get(metrics_url).send().await
            && response.status().is_success()
            && let Ok(body) = response.text().await
        {
            let reused = body.lines().any(|line| {
                line.starts_with("ferric_proxy_requests")
                    && line.contains("ferric_proxy_connection_reused=\"1\"")
                    && line
                        .rsplit_once(' ')
                        .and_then(|(_, value)| value.parse::<f64>().ok())
                        .is_some_and(|value| value > 0.0)
            });
            if reused {
                return Ok(());
            }
            last_body = body;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err(last_body)
}

#[tokio::test]
async fn test_proxy_keepalive_metrics() {
    e2e::common::ensure_crypto_provider();

    let cert_dir = e2e::common::create_temp_dir();
    let mut config_file = e2e::common::create_temp_file();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    std::fs::write(cert_dir.path().join("server.crt"), cert.cert.pem()).unwrap();
    std::fs::write(
        cert_dir.path().join("server.key"),
        cert.signing_key.serialize_pem(),
    )
    .unwrap();

    let network = "e2e-test-proxy-keepalive";

    let _backend = create_backend_container(network, cert_dir.path(), "backend", "backend", 0)
        .await
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  observability {
    provider prometheus
    endpoint_listen "0.0.0.0:8889"
  }
  proxy "http://backend:3000" {
    keepalive true
  }
  root "/var/www/ferric"
}
"#,
        )
        .unwrap();

    let ferric = create_ferric_container(network, config_file.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let metrics_port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(8889))
        .await
        .unwrap();

    let client = reqwest::Client::new();

    for _ in 0..10 {
        let _ = client
            .get(format!("http://localhost:{port}/"))
            .send()
            .await
            .unwrap();
    }

    let metrics_url = format!("http://localhost:{metrics_port}/metrics");
    if let Err(last_body) = poll_for_reused_connection(&client, &metrics_url).await {
        panic!("Connection was not reused according to metrics. Metrics body: {last_body}");
    }

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_hop_by_hop_headers_stripped() {
    let ctx = RProxyTestContext::new("hopbyhop").await;

    let response = ctx
        .client
        .get(format!("{}/echo-header?name=x-end-to-end", ctx.base_url))
        .header("X-End-To-End", "kept")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "kept");

    let response = ctx
        .client
        .get(format!("{}/echo-header?name=keep-alive", ctx.base_url))
        .header("Keep-Alive", "timeout=5")
        .header("Connection", "keep-alive")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = response.text().await.unwrap();
    assert!(
        body.is_empty(),
        "Keep-Alive header should have been stripped, got: {body}"
    );

    let response = ctx
        .client
        .get(format!("{}/echo-header?name=te", ctx.base_url))
        .header("TE", "trailers")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = response.text().await.unwrap();
    assert!(
        body.is_empty(),
        "TE header should have been stripped, got: {body}"
    );

    let response = ctx
        .client
        .get(format!(
            "{}/echo-header?name=transfer-encoding",
            ctx.base_url
        ))
        .header("Transfer-Encoding", "chunked")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = response.text().await.unwrap();
    assert!(
        body.is_empty(),
        "Transfer-Encoding header should have been stripped, got: {body}"
    );
}
