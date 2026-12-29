use std::io::Write;

use testcontainers::core::ContainerPort;

use e2e::common;

#[tokio::test]
async fn test_rate_limiting_basic() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  root "/var/www/ferric"
  rate_limit {
    rate 2
    burst 2
  }
}
"#
            .as_bytes(),
        )
        .unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"test content").unwrap();
    common::write_file(webroot_dir.path().join("basic.txt"), b"basic content").unwrap();

    let container = common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    for _ in 0..5 {
        client
            .get(format!("http://localhost:{port}/test.txt"))
            .send()
            .await
            .unwrap();
        client
            .get(format!("http://localhost:{port}/test.txt"))
            .send()
            .await
            .unwrap();
    }

    let response = client
        .get(format!("http://localhost:{port}/basic.txt"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_rate_limiting_basic_throttle() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  root "/var/www/ferric"
  rate_limit {
    rate 2
    burst 2
    throttle
  }
}
"#
            .as_bytes(),
        )
        .unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"test content").unwrap();

    let container = common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    // The bucket holds 4 tokens (rate + burst) and gains 2 per second, so 4 of the
    // 8 requests wait for a refill. Host load can only add to that time.
    let start = std::time::Instant::now();
    for _ in 0..8 {
        let response = client
            .get(format!("http://localhost:{port}/test.txt"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed >= std::time::Duration::from_secs(2),
        "8 requests should take at least 2 s when throttled, took {elapsed:?}"
    );

    container.stop().await.unwrap();
}
