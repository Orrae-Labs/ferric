use std::io::Write;

use e2e::common;

use crate::{raw_http_get, raw_http_send, status_code};

#[tokio::test]
async fn test_url_canonicalization_rejects_null_bytes() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
    root "/var/www/ferron"
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let client = reqwest::Client::new();
    let ferron_addr = format!(
        "http://127.0.0.1:{}",
        container
            .get_host_port_ipv4(80)
            .await
            .expect("Failed to get host port")
    );

    let response = client
        .get(format!("{ferron_addr}/path%00/file"))
        .send()
        .await
        .expect("Failed to send request");

    // Should reject with 400 Bad Request, not process the path
    assert_eq!(
        response.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "Request with null byte in path should fail with 400"
    );

    let response = client
        .get(format!("{ferron_addr}/path%2500/file"))
        .send()
        .await
        .expect("Failed to send request");

    assert_eq!(
        response.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "Double-encoded null byte in path should be rejected with 400"
    );
}

#[tokio::test]
async fn test_url_canonicalization_rejects_triple_encoding() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
    root "/var/www/ferron"
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let client = reqwest::Client::new();
    let ferron_addr = format!(
        "http://127.0.0.1:{}",
        container
            .get_host_port_ipv4(80)
            .await
            .expect("Failed to get host port")
    );

    // %25252F: triply-encoded "/" (%25 -> %, %25 -> %, %2F -> /)
    // Ferron should reject this as excessive encoding
    let response = client
        .get(format!("{ferron_addr}/path%25252Ftest"))
        .send()
        .await
        .expect("Failed to send request");

    assert_eq!(
        response.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "Triple-encoded path should be rejected with 400"
    );

    let response = client
        .get(format!("{ferron_addr}/path%252Ftest"))
        .send()
        .await
        .expect("Failed to send request");

    assert_eq!(
        response.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "Double-encoded path should be rejected with 400"
    );
}

#[tokio::test]
async fn test_url_canonicalization_rejects_literal_control_chars() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    common::write_file(webroot_dir.path().join("test.txt"), b"test content").unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
    root "/var/www/ferron"
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    // Send raw HTTP with literal tab (0x09) in path, which reqwest would encode as %09
    let status = raw_http_get(port, "/test\t.txt", &[]).await;

    assert_eq!(
        status, 400,
        "Literal tab in path should be rejected with 400, got: {status}"
    );

    // Send raw HTTP with literal null byte (0x00) in path
    let status = raw_http_get(port, "/test\0.txt", &[]).await;

    assert_eq!(
        status, 400,
        "Literal null byte in path should be rejected with 400, got: {status}"
    );
}

#[tokio::test]
async fn test_multiple_host_headers_rejected() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
    root "/var/www/ferron"
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    // Send raw HTTP with TWO Host headers (reqwest doesn't allow this)
    let request =
        "GET / HTTP/1.1\r\nHost: example.com\r\nHost: attacker.com\r\nConnection: close\r\n\r\n";
    let response = raw_http_send(port, request).await;

    let status = status_code(&response);

    assert_eq!(
        status, 400,
        "Multiple Host headers should be rejected with 400, got: {status}\nFull response: {response}"
    );
}

#[tokio::test]
async fn test_host_header_trailing_dot_normalized() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    common::write_file(webroot_dir.path().join("hello.txt"), b"Hello, World!").unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
    root "/var/www/ferron"
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    let request =
        format!("GET /hello.txt HTTP/1.1\r\nHost: localhost.:{port}\r\nConnection: close\r\n\r\n");
    let response = raw_http_send(port, &request).await;

    let status = status_code(&response);

    assert_eq!(
        status, 200,
        "Host with trailing dot should be normalized and served correctly, got: {status}\nFull response: {response}"
    );
}
