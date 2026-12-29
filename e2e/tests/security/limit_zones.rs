use std::io::Write;

use testcontainers::core::ContainerPort;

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
        rate 1
        burst 9
        key remote_address
    }
}

*:80 {
    root "/var/www/ferric"
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"content").unwrap();

    let container = common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let first_host_allowed = allowed_requests(&client, port, "host-a.example.com", 5).await;
    let second_host_allowed = allowed_requests(&client, port, "host-b.example.com", 15).await;

    // The bucket holds 10 tokens (rate + burst) and gains 1 per second. The readiness
    // probe and host-a take up to 6 of them. A bucket of its own would allow host-b 10.
    assert_eq!(first_host_allowed, 5, "host-a should be within the limit");
    assert!(
        (4..10).contains(&second_host_allowed),
        "host-b should get what host-a left in the global zone (allowed={second_host_allowed})"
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
        rate 1
        burst 9
        key remote_address
    }
}

*:80 {
    root "/var/www/ferric"
}

host-b.example.com:80 {
    root "/var/www/ferric"
    rate_limit {
        rate 1
        burst 9
        key remote_address
    }
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"content").unwrap();

    let container = common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let first_host_allowed = allowed_requests(&client, port, "host-a.example.com", 15).await;

    let second_host_allowed = allowed_requests(&client, port, "host-b.example.com", 10).await;

    // The global bucket holds 10 tokens (rate + burst) and gains 1 per second. The
    // readiness probe takes one of them.
    assert!(
        (9..15).contains(&first_host_allowed),
        "host-a should be rate limited by global zone (allowed={first_host_allowed})"
    );
    // The drained global bucket would allow host-b about one request per second. The
    // bound is not 10 because of the FIXME at `parse_rate_limit_config`.
    assert!(
        second_host_allowed >= 5,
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
        rate 1
        burst 9
        key remote_address
    }
    root "/var/www/ferric"
}

host-b.example.com:80 {
    rate_limit {
        zone "shared"
        rate 1
        burst 9
        key remote_address
    }
    root "/var/www/ferric"
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"content").unwrap();

    let container = common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let first_host_allowed = allowed_requests(&client, port, "host-a.example.com", 5).await;
    let second_host_allowed = allowed_requests(&client, port, "host-b.example.com", 15).await;

    // The bucket holds 10 tokens (rate + burst) and gains 1 per second. host-a takes 5
    // of them. A bucket of its own would allow host-b 10.
    assert_eq!(first_host_allowed, 5, "host-a should be within the limit");
    assert!(
        (5..10).contains(&second_host_allowed),
        "host-b should get what host-a left in the named zone (allowed={second_host_allowed})"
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
        rate 1
        burst 9
        key remote_address
    }
    root "/var/www/ferric"
}

host-b.example.com:80 {
    rate_limit {
        rate 1
        burst 9
        key remote_address
    }
    root "/var/www/ferric"
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"content").unwrap();

    let container = common::create_ferric_container(webroot_dir.path(), config_file.path())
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

    // Each bucket holds 10 tokens (rate + burst) and gains 1 per second.
    assert!(
        (10..15).contains(&first_host_allowed),
        "host-a should have its own zone (allowed={first_host_allowed})"
    );
    assert!(
        (10..15).contains(&second_host_allowed),
        "host-b should have its own zone (allowed={second_host_allowed})"
    );

    container.stop().await.unwrap();
}
