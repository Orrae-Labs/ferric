use std::io::Write;

use testcontainers::core::ContainerPort;

#[tokio::test]
async fn test_redirecting() {
    e2e::common::ensure_crypto_provider();

    let webroot_dir = e2e::common::create_temp_dir();
    let mut config_file = e2e::common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  root "/var/www/ferron"
  status 301 {
    url "/"
    location "/basic.txt"
  }
}
"#
            .as_bytes(),
        )
        .unwrap();

    e2e::common::write_file(webroot_dir.path().join("basic.txt"), b"test content").unwrap();

    let container = e2e::common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let response = client
        .get(format!("http://localhost:{port}/"))
        .send()
        .await
        .unwrap();

    assert!(
        matches!(response.status(), reqwest::StatusCode::MOVED_PERMANENTLY),
        "expected 301 Moved Permanently, got {}",
        response.status()
    );

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_trailing_slash_redirect_disabled() {
    e2e::common::ensure_crypto_provider();

    let webroot_dir = e2e::common::create_temp_dir();
    let mut config_file = e2e::common::create_temp_file();

    e2e::common::create_dir(webroot_dir.path().join("subdir")).unwrap();
    e2e::common::write_file(
        webroot_dir.path().join("subdir/index.html"),
        b"index file content",
    )
    .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
    root "/var/www/ferron"
    trailing_slash_redirect false
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = e2e::common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let response = client
        .get(format!("http://localhost:{port}/subdir"))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();

    assert!(
        status != 301 && status != 308 && status != 302,
        "trailing_slash_redirect false should prevent redirect, got status: {status}"
    );

    assert!(
        status == 200 || status == 403,
        "Expected 200 (directory listing/index) or 403 (if disabled), got: {status}"
    );
}

#[tokio::test]
async fn test_trailing_slash_redirect_noindex() {
    e2e::common::ensure_crypto_provider();

    let webroot_dir = e2e::common::create_temp_dir();
    let mut config_file = e2e::common::create_temp_file();

    e2e::common::create_dir(webroot_dir.path().join("subdir")).unwrap();
    e2e::common::write_file(
        webroot_dir.path().join("subdir/index.html"),
        b"index file content",
    )
    .unwrap();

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

    let container = e2e::common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let response = client
        .get(format!("http://localhost:{port}/subdir"))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();

    assert!(
        status == 301 || status == 308 || status == 302 || status == 307,
        "Expected a redirect (301/308/302/307), got status: {status}"
    );
}

#[tokio::test]
async fn test_trailing_slash_redirect_index() {
    e2e::common::ensure_crypto_provider();

    let webroot_dir = e2e::common::create_temp_dir();
    let mut config_file = e2e::common::create_temp_file();

    e2e::common::create_dir(webroot_dir.path().join("subdir")).unwrap();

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

    let container = e2e::common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let response = client
        .get(format!("http://localhost:{port}/subdir"))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();

    assert!(
        status == 301 || status == 308 || status == 302 || status == 307,
        "Expected a redirect (301/308/302/307), got status: {status}",
    );
}
