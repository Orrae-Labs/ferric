use std::io::Write;

use testcontainers::core::ContainerPort;

use crate::create_ferron_container;
use e2e::common;

async fn allowed_requests(client: &reqwest::Client, port: u16, host: &str, sent: usize) -> usize {
    let mut allowed = 0;
    for _ in 0..sent {
        let response = client
            .get(format!("http://localhost:{port}/test.txt"))
            .header("Host", host)
            .send()
            .await
            .unwrap();
        if response.status().is_success() {
            allowed += 1;
        }
    }
    allowed
}

#[tokio::test]
async fn test_ratelimit_zone_global_shared() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
{
    rate_limit {
        rate 10
        burst 0
        key remote_address
    }
}

*:80 {
    root "/var/www/ferron"
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"content").unwrap();

    let container = create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let allowed = allowed_requests(&client, port, "host-a.example.com", 5).await
        + allowed_requests(&client, port, "host-b.example.com", 15).await;

    // If zones are shared, total allowed should be ~10 (health check + 9 test)
    // If zones are separate, total allowed would be ~20
    assert!(
        allowed <= 15,
        "total allowed requests ({allowed}) should be limited by shared zone (expected ~10)"
    );

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_ratelimit_zone_per_host_opt_out() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
{
    rate_limit {
        rate 10
        burst 0
        key remote_address
    }
}

*:80 {
    root "/var/www/ferron"
}

host-b.example.com:80 {
    root "/var/www/ferron"
    rate_limit {
        rate 10
        burst 0
        key remote_address
    }
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"content").unwrap();

    let container = create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let first_host_allowed = allowed_requests(&client, port, "host-a.example.com", 15).await;

    // host-b has its own per-host zone, so it should still have tokens
    let second_host_allowed = allowed_requests(&client, port, "host-b.example.com", 10).await;

    // host-a should be rate-limited (global zone exhausted)
    assert!(
        first_host_allowed < 15,
        "host-a should be rate limited by global zone (allowed={first_host_allowed})"
    );
    // host-b should have requests allowed (separate per-host zone)
    assert!(
        second_host_allowed > 0,
        "host-b should have its own zone (allowed={second_host_allowed})"
    );

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_ratelimit_zone_named_shared() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
host-a.example.com:80 {
    rate_limit {
        zone "shared"
        rate 10
        burst 0
        key remote_address
    }
    root "/var/www/ferron"
}

host-b.example.com:80 {
    rate_limit {
        zone "shared"
        rate 10
        burst 0
        key remote_address
    }
    root "/var/www/ferron"
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"content").unwrap();

    let container = create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let allowed = allowed_requests(&client, port, "host-a.example.com", 5).await
        + allowed_requests(&client, port, "host-b.example.com", 15).await;

    // If zones are shared, total allowed should be ~10
    // If zones are separate, total allowed would be ~20
    assert!(
        allowed <= 15,
        "total allowed requests ({allowed}) should be limited by shared named zone (expected ~10)"
    );

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_ratelimit_zone_per_host_default() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
host-a.example.com:80 {
    rate_limit {
        rate 10
        burst 0
        key remote_address
    }
    root "/var/www/ferron"
}

host-b.example.com:80 {
    rate_limit {
        rate 10
        burst 0
        key remote_address
    }
    root "/var/www/ferron"
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"content").unwrap();

    let container = create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    // Send rapid requests from both hosts; each has its own zone
    let first_host_allowed = allowed_requests(&client, port, "host-a.example.com", 15).await;

    let second_host_allowed = allowed_requests(&client, port, "host-b.example.com", 15).await;

    // Both hosts should have their own buckets; each should get ~10 allowed
    assert!(
        first_host_allowed >= 5,
        "host-a should have its own zone (allowed={first_host_allowed})"
    );
    assert!(
        second_host_allowed >= 5,
        "host-b should have its own zone (allowed={second_host_allowed})"
    );

    container.stop().await.unwrap();
}
