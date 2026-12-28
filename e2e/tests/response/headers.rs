use std::io::Write;

#[tokio::test]
async fn test_header_add_custom() {
    e2e::common::ensure_crypto_provider();

    let webroot_dir = e2e::common::create_temp_dir();

    std::fs::write(webroot_dir.path().join("index.html"), b"hello").unwrap();

    let mut config_file = e2e::common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
    header +X-Test "hello"
    root "/var/www/ferron"
}
"#,
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = e2e::common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let ferron_addr = format!(
        "http://127.0.0.1:{}",
        container
            .get_host_port_ipv4(80)
            .await
            .expect("Failed to get host port")
    );

    let client = reqwest::Client::new();
    let response = client
        .get(format!("{ferron_addr}/index.html"))
        .send()
        .await
        .expect("Failed to send request");

    assert_eq!(response.status(), 200, "Expected 200 OK");

    let headers = response.headers();
    let test_val = headers
        .get("x-test")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(
        test_val, "hello",
        "Expected X-Test: hello in response headers"
    );
}

#[tokio::test]
async fn test_header_add_then_remove() {
    e2e::common::ensure_crypto_provider();

    let webroot_dir = e2e::common::create_temp_dir();

    std::fs::write(webroot_dir.path().join("index.html"), b"hello").unwrap();

    let mut config_file = e2e::common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
    header +X-Temp "temp-value"
    header -X-Temp
    root "/var/www/ferron"
}
"#,
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = e2e::common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let ferron_addr = format!(
        "http://127.0.0.1:{}",
        container
            .get_host_port_ipv4(80)
            .await
            .expect("Failed to get host port")
    );

    let client = reqwest::Client::new();
    let response = client
        .get(format!("{ferron_addr}/index.html"))
        .send()
        .await
        .expect("Failed to send request");

    assert_eq!(response.status(), 200, "Expected 200 OK");

    // X-Temp should be removed by the subsequent -X-Temp directive
    assert!(
        !response.headers().contains_key("x-temp"),
        "X-Temp header should have been removed by header -X-Temp"
    );
}

#[tokio::test]
async fn test_header_replace() {
    e2e::common::ensure_crypto_provider();

    let webroot_dir = e2e::common::create_temp_dir();

    std::fs::write(webroot_dir.path().join("index.html"), b"hello").unwrap();

    let mut config_file = e2e::common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
    header X-Powered-By "Ferron Test"
    root "/var/www/ferron"
}
"#,
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = e2e::common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let ferron_addr = format!(
        "http://127.0.0.1:{}",
        container
            .get_host_port_ipv4(80)
            .await
            .expect("Failed to get host port")
    );

    let client = reqwest::Client::new();
    let response = client
        .get(format!("{ferron_addr}/index.html"))
        .send()
        .await
        .expect("Failed to send request");

    assert_eq!(response.status(), 200, "Expected 200 OK");

    let headers = response.headers();
    let powered_by = headers
        .get("x-powered-by")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(
        powered_by, "Ferron Test",
        "Expected X-Powered-By: Ferron Test in response headers"
    );
}
