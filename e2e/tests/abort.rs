use e2e::common;

#[derive(Debug, PartialEq, Eq)]
enum RequestOutcome {
    ClosedWithoutResponse,
    Responded,
}

async fn send_raw_request(port: u16, request: &[u8]) -> RequestOutcome {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::Duration;

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("Docker refused the connection");
    stream
        .write_all(request)
        .await
        .expect("Failed to send the request");

    let mut first_byte = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut first_byte))
        .await
        .expect("Ferric neither answered nor closed the connection")
    {
        Ok(0) => RequestOutcome::ClosedWithoutResponse,
        Ok(_) => RequestOutcome::Responded,
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {
            RequestOutcome::ClosedWithoutResponse
        }
        Err(error) => panic!("Failed to read from the connection: {error}"),
    }
}

/// Docker's proxy accepts connections also when Ferric does not, so an aborted request counts only
/// when Ferric still serves the host without `abort`.
async fn assert_other_host_is_served(port: u16) {
    let response = reqwest::get(format!("http://127.0.0.1:{port}/index.html"))
        .await
        .expect("Ferric does not serve the host without `abort`");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "hello");
}

#[tokio::test]
async fn test_abort_true() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();

    common::write_file(webroot_dir.path().join("index.html"), b"hello").unwrap();

    let config_file = common::create_temp_file();

    common::write_file(
        config_file.path().to_path_buf(),
        br#"
*:80 {
    root "/var/www/ferric"
}

abort.example.com:80 {
    abort true
    root "/var/www/ferric"
}
"#,
    )
    .unwrap();

    let container = common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    // Request with the abort host header, the connection should be closed
    let request = format!(
        "GET /index.html HTTP/1.1\r\nHost: abort.example.com:{port}\r\nConnection: close\r\n\r\n"
    );

    let outcome = send_raw_request(port, request.as_bytes()).await;
    assert_eq!(
        outcome,
        RequestOutcome::ClosedWithoutResponse,
        "Connection should be aborted (no response) for abort.example.com"
    );
    assert_other_host_is_served(port).await;
}

#[tokio::test]
async fn test_abort_false_allows_requests() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();

    common::write_file(webroot_dir.path().join("index.html"), b"hello").unwrap();

    let config_file = common::create_temp_file();

    common::write_file(
        config_file.path().to_path_buf(),
        br#"
*:80 {
    root "/var/www/ferric"
}

normal.example.com:80 {
    abort false
    root "/var/www/ferric"
}
"#,
    )
    .unwrap();

    let container = common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    let client = reqwest::Client::new();
    let response = client
        .get(format!("http://127.0.0.1:{port}/index.html"))
        .header("Host", "normal.example.com")
        .send()
        .await
        .expect("Request should succeed");

    assert_eq!(response.status(), 200, "Expected 200 OK with abort false");
    let body = response.text().await.expect("Failed to read body");
    assert_eq!(body, "hello", "Response body should be normal");
}

#[tokio::test]
async fn test_abort_bare_directive() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();

    common::write_file(webroot_dir.path().join("index.html"), b"hello").unwrap();

    let config_file = common::create_temp_file();

    common::write_file(
        config_file.path().to_path_buf(),
        br#"
*:80 {
    root "/var/www/ferric"
}

abort.example.com:80 {
    abort
    root "/var/www/ferric"
}
"#,
    )
    .unwrap();

    let container = common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    let request = format!(
        "GET /index.html HTTP/1.1\r\nHost: abort.example.com:{port}\r\nConnection: close\r\n\r\n"
    );

    let outcome = send_raw_request(port, request.as_bytes()).await;
    assert_eq!(
        outcome,
        RequestOutcome::ClosedWithoutResponse,
        "Bare abort directive should also close the connection"
    );
    assert_other_host_is_served(port).await;
}
