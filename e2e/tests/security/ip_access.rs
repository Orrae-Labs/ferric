use std::io::Write;

use e2e::common;

use crate::raw_http_get;

#[tokio::test]
async fn test_ip_block_all() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();

    std::fs::write(webroot_dir.path().join("index.html"), b"hello").unwrap();

    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            br#"*:80 {
    block "0.0.0.0/0"
    root "/var/www/ferric"
}
"#,
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let ferric_port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    let status = raw_http_get(ferric_port, "/index.html", &[]).await;
    assert_eq!(
        status, 403,
        "Expected 403 Forbidden when all IPs are blocked, got {status}"
    );
}

#[tokio::test]
async fn test_ip_allow_only_localhost() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();

    std::fs::write(webroot_dir.path().join("index.html"), b"hello").unwrap();

    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            br#"*:80 {
    allow "127.0.0.1"
    root "/var/www/ferric"
}
"#,
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let ferric_port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    // The Docker bridge connection comes from a non-localhost IP
    // (like 172.17.0.1), so it should be blocked.
    let status = raw_http_get(ferric_port, "/index.html", &[]).await;
    assert_eq!(
        status, 403,
        "Expected 403 when only 127.0.0.1 is allowed (Docker IP is not localhost), got {status}"
    );
}

#[tokio::test]
async fn test_ip_no_restrictions() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();

    std::fs::write(webroot_dir.path().join("index.html"), b"hello").unwrap();

    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            br#"*:80 {
    root "/var/www/ferric"
}
"#,
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let ferric_port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    let status = raw_http_get(ferric_port, "/index.html", &[]).await;
    assert_eq!(
        status, 200,
        "Expected 200 when no IP restrictions are configured, got {status}"
    );
}
