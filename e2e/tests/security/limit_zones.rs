use std::io::Write;

use testcontainers::core::ContainerPort;

use crate::create_ferron_container;
use e2e::common;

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

    let mut allowed = 0;
    for _ in 0..5 {
        let resp = client
            .get(format!("http://localhost:{}/test.txt", port))
            .header("Host", "host-a.example.com")
            .send()
            .await
            .unwrap();
        if resp.status().is_success() {
            allowed += 1;
        }
    }
    for _ in 0..15 {
        let resp = client
            .get(format!("http://localhost:{}/test.txt", port))
            .header("Host", "host-b.example.com")
            .send()
            .await
            .unwrap();
        if resp.status().is_success() {
            allowed += 1;
        }
    }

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

    let mut host_a_allowed = 0;
    for _ in 0..15 {
        let resp = client
            .get(format!("http://localhost:{}/test.txt", port))
            .header("Host", "host-a.example.com")
            .send()
            .await
            .unwrap();
        if resp.status().is_success() {
            host_a_allowed += 1;
        }
    }

    // host-b has its own per-host zone, so it should still have tokens
    let mut host_b_allowed = 0;
    for _ in 0..10 {
        let resp = client
            .get(format!("http://localhost:{}/test.txt", port))
            .header("Host", "host-b.example.com")
            .send()
            .await
            .unwrap();
        if resp.status().is_success() {
            host_b_allowed += 1;
        }
    }

    // host-a should be rate-limited (global zone exhausted)
    assert!(
        host_a_allowed < 15,
        "host-a should be rate limited by global zone (allowed={host_a_allowed})"
    );
    // host-b should have requests allowed (separate per-host zone)
    assert!(
        host_b_allowed > 0,
        "host-b should have its own zone (allowed={host_b_allowed})"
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

    let mut allowed = 0;
    for _ in 0..5 {
        let resp = client
            .get(format!("http://localhost:{}/test.txt", port))
            .header("Host", "host-a.example.com")
            .send()
            .await
            .unwrap();
        if resp.status().is_success() {
            allowed += 1;
        }
    }
    for _ in 0..15 {
        let resp = client
            .get(format!("http://localhost:{}/test.txt", port))
            .header("Host", "host-b.example.com")
            .send()
            .await
            .unwrap();
        if resp.status().is_success() {
            allowed += 1;
        }
    }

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
    let mut host_a_allowed = 0;
    for _ in 0..15 {
        let resp = client
            .get(format!("http://localhost:{}/test.txt", port))
            .header("Host", "host-a.example.com")
            .send()
            .await
            .unwrap();
        if resp.status().is_success() {
            host_a_allowed += 1;
        }
    }

    let mut host_b_allowed = 0;
    for _ in 0..15 {
        let resp = client
            .get(format!("http://localhost:{}/test.txt", port))
            .header("Host", "host-b.example.com")
            .send()
            .await
            .unwrap();
        if resp.status().is_success() {
            host_b_allowed += 1;
        }
    }

    // Both hosts should have their own buckets; each should get ~10 allowed
    assert!(
        host_a_allowed >= 5,
        "host-a should have its own zone (allowed={host_a_allowed})"
    );
    assert!(
        host_b_allowed >= 5,
        "host-b should have its own zone (allowed={host_b_allowed})"
    );

    container.stop().await.unwrap();
}
