use std::io::Write;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor},
    runners::AsyncRunner,
};

use e2e::common;

const PROXY_V2_SIG: &[u8] = b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A";

async fn create_ferric_container(
    webroot_dir: &std::path::Path,
    config_file: &std::path::Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferric_image = common::build_ferric_image().await?;
    ferric_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::message_on_stdout("HTTP server listening on"))
        .with_mount(Mount::bind_mount(
            webroot_dir.to_string_lossy(),
            "/var/www/ferric",
        ))
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy(),
            "/etc/ferric.conf",
        ))
        .start()
        .await
}

fn make_v1_header(
    family: &str,
    src_ip: &str,
    dst_ip: &str,
    src_port: u16,
    dst_port: u16,
) -> Vec<u8> {
    format!("PROXY {family} {src_ip} {dst_ip} {src_port} {dst_port}\r\n").into_bytes()
}

fn make_v2_header_tcp4(src_ip: [u8; 4], dst_ip: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut header = Vec::with_capacity(28);
    header.extend_from_slice(PROXY_V2_SIG);
    header.extend_from_slice(&[0x21, 0x11]); // v2, PROXY, TCP4
    header.extend_from_slice(&12u16.to_be_bytes()); // addr len
    header.extend_from_slice(&src_ip);
    header.extend_from_slice(&dst_ip);
    header.extend_from_slice(&src_port.to_be_bytes());
    header.extend_from_slice(&dst_port.to_be_bytes());
    header
}

#[tokio::test]
async fn test_proxy_protocol_v1() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();

    std::fs::write(webroot_dir.path().join("index.html"), b"hello proxy").unwrap();

    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            br#"*:80 {
    http {
        protocol_proxy true
    }
    root "/var/www/ferric"
}
"#,
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let ferric_port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    let proxy_header = make_v1_header("TCP4", "10.0.0.1", "10.0.0.2", 54321, 80);
    let http_request = b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

    let response = common::raw_exchange(ferric_port, &[&proxy_header, &http_request[..]].concat())
        .await
        .unwrap();
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert!(response.ends_with("\r\n\r\nhello proxy"), "{response}");
}

#[tokio::test]
async fn test_proxy_protocol_v2() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();

    std::fs::write(webroot_dir.path().join("index.html"), b"hello proxy v2").unwrap();

    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            br#"*:80 {
    http {
        protocol_proxy true
    }
    root "/var/www/ferric"
}
"#,
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let ferric_port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    let proxy_header = make_v2_header_tcp4([10, 0, 0, 1], [10, 0, 0, 2], 54321, 80);
    let http_request = b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

    let response = common::raw_exchange(ferric_port, &[&proxy_header, &http_request[..]].concat())
        .await
        .unwrap();
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert!(response.ends_with("\r\n\r\nhello proxy v2"), "{response}");
}

#[tokio::test]
async fn test_proxy_protocol_malformed_rejected() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();

    std::fs::write(webroot_dir.path().join("index.html"), b"hello").unwrap();

    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            br#"*:80 {
    http {
        protocol_proxy true
    }
    root "/var/www/ferric"
}
"#,
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let ferric_port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    let http_request = b"GET /index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let proxy_header = make_v1_header("TCP4", "10.0.0.1", "10.0.0.2", 54321, 80);
    let accepted = common::raw_exchange(ferric_port, &[&proxy_header, &http_request[..]].concat())
        .await
        .unwrap();
    assert!(accepted.starts_with("HTTP/1.1 200 "), "{accepted}");

    // Requirement: a connection without a valid PROXY header is closed without a response.
    match common::raw_exchange(ferric_port, http_request).await {
        Ok(response) => assert_eq!(response, ""),
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset, "{error}"),
    }
}

#[tokio::test]
async fn test_proxy_protocol_global_block_without_wildcard_host() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();

    std::fs::write(webroot_dir.path().join("index.html"), b"hello proxy").unwrap();

    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            br#"{
    http {
        protocol_proxy true
    }
}

named.example.com:80 {
    root "/var/www/ferric"
}
"#,
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create container");

    let ferric_port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    let proxy_header = make_v1_header("TCP4", "10.0.0.1", "10.0.0.2", 54321, 80);
    let http_request =
        b"GET /index.html HTTP/1.1\r\nHost: named.example.com\r\nConnection: close\r\n\r\n";
    let response = common::raw_exchange(ferric_port, &[&proxy_header, &http_request[..]].concat())
        .await
        .unwrap();

    assert!(
        response.starts_with("HTTP/1.1 200 "),
        "expected the global `protocol_proxy` to be honored, got: {response}"
    );
    assert!(response.ends_with("\r\n\r\nhello proxy"), "{response}");

    container.stop().await.unwrap();
}
