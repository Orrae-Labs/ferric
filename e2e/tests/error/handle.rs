use e2e::common;

#[tokio::test]
async fn test_handle_error_redirect_on_404() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    std::fs::write(webroot_dir.path().join("basic.txt"), b"fallback page").unwrap();

    let config_file = common::create_temp_file();
    std::fs::write(
        config_file.path(),
        br#"
*:80 {
    root "/var/www/ferron"

    handle_error 404 {
        status 302 {
            location "/basic.txt"
        }
    }
}
"#,
    )
    .unwrap();

    let container = common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let ferron_addr = format!(
        "http://127.0.0.1:{}",
        container
            .get_host_port_ipv4(80)
            .await
            .expect("Failed to get host port")
    );

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let response = client
        .get(format!("{}/nonexistent.html", ferron_addr))
        .send()
        .await
        .expect("Failed to send request");

    assert_eq!(response.status(), 302, "Expected 302 redirect");
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(
        location, "/basic.txt",
        "Should redirect to /basic.txt, got: {location}"
    );
}

#[tokio::test]
async fn test_handle_error_catch_all() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    std::fs::write(webroot_dir.path().join("basic.txt"), b"catch-all fallback").unwrap();

    let config_file = common::create_temp_file();
    std::fs::write(
        config_file.path(),
        br#"
*:80 {
    root "/var/www/ferron"

    handle_error {
        status 302 {
            location "/basic.txt"
        }
    }
}
"#,
    )
    .unwrap();

    let container = common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let ferron_addr = format!(
        "http://127.0.0.1:{}",
        container
            .get_host_port_ipv4(80)
            .await
            .expect("Failed to get host port")
    );

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // A missing file is a 404. The web root has no index file, so `/` is a 403.
    for path in ["/nonexistent.html", "/"] {
        let response = client
            .get(format!("{ferron_addr}{path}"))
            .send()
            .await
            .expect("Failed to send request");

        assert_eq!(
            response.status(),
            302,
            "Expected 302 redirect from catch-all for {path}"
        );
        let location = response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(
            location, "/basic.txt",
            "{path} should redirect to /basic.txt, got: {location}"
        );
    }
}

#[tokio::test]
async fn test_handle_error_normal_requests_unaffected() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    std::fs::write(webroot_dir.path().join("index.html"), b"hello world").unwrap();
    std::fs::write(webroot_dir.path().join("basic.txt"), b"fallback").unwrap();

    let config_file = common::create_temp_file();
    std::fs::write(
        config_file.path(),
        br#"
*:80 {
    root "/var/www/ferron"

    handle_error 404 {
        status 302 {
            location "/basic.txt"
        }
    }
}
"#,
    )
    .unwrap();

    let container = common::create_ferron_container(webroot_dir.path(), config_file.path())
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
        .get(format!("{}/index.html", ferron_addr))
        .send()
        .await
        .expect("Failed to send request");

    assert_eq!(response.status(), 200, "Expected 200 OK");
    let body = response.text().await.expect("Failed to read body");
    assert_eq!(
        body, "hello world",
        "Normal requests should return the file"
    );
}
