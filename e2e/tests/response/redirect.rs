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

    assert_eq!(response.status(), reqwest::StatusCode::MOVED_PERMANENTLY);
    assert_eq!(response.headers().get("location").unwrap(), "/basic.txt");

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

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "index file content");
}

#[tokio::test]
async fn test_trailing_slash_redirect_noindex() {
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

    assert_eq!(response.status(), reqwest::StatusCode::MOVED_PERMANENTLY);
    assert_eq!(response.headers().get("location").unwrap(), "/subdir/");
}

#[tokio::test]
async fn test_trailing_slash_redirect_index() {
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

    assert_eq!(response.status(), reqwest::StatusCode::MOVED_PERMANENTLY);
    assert_eq!(response.headers().get("location").unwrap(), "/subdir/");
}

// Requirement: the redirect names the URL of the client, not the path below the
// `location`, and keeps its escapes.
#[tokio::test]
async fn test_trailing_slash_redirect_in_location() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let webroot_dir = crate::common::create_temp_dir();
    let mut config_file = crate::common::create_temp_file();
    for name in ["sub", "my dir"] {
        crate::common::create_dir(webroot_dir.path().join(name)).unwrap();
    }
    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
    location /docs {
        root "/var/www/ferron"
    }
}
"#,
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();
    let port = container.get_host_port_ipv4(80).await.unwrap();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    for (path, location) in [
        ("/docs/sub?a=b", "/docs/sub/?a=b"),
        ("/docs/my%20dir", "/docs/my%20dir/"),
    ] {
        let response = client
            .get(format!("http://localhost:{port}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 301, "{path}");
        assert_eq!(response.headers()["location"], location, "{path}");
    }
}
