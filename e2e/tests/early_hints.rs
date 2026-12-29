use std::io::Write;

use e2e::common;

#[tokio::test]
async fn test_early_hints_h1() {
    common::ensure_crypto_provider();

    let config_file = common::create_temp_file();
    let webroot_dir = common::create_temp_dir();

    std::fs::write(webroot_dir.path().join("index.html"), b"Main Response").unwrap();

    let mut config = std::fs::File::create(config_file.path()).unwrap();
    config
        .write_all(
            br#"
*:80 {
    http {
        h1_enable_early_hints true
    }
    early_hints {
        link "</style.css>; rel=preload; as=style"
    }
    root "/var/www/ferric"
}
"#,
        )
        .unwrap();
    drop(config);

    let ferric = common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(testcontainers::core::ContainerPort::Tcp(80))
        .await
        .unwrap();

    let response = common::raw_exchange(
        port,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();

    assert!(
        response.contains("HTTP/1.1 103 Early Hints"),
        "Should contain 103 Early Hints, got: {response}"
    );
    assert!(
        response
            .to_lowercase()
            .contains("link: </style.css>; rel=preload; as=style"),
        "Should contain Link header in 103 response"
    );
    assert!(
        response.contains("HTTP/1.1 200 OK"),
        "Should contain 200 OK after 103"
    );
    assert!(
        response.contains("Main Response"),
        "Should contain main response body"
    );

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_early_hints_host_block_inherits_global_http_settings() {
    common::ensure_crypto_provider();

    let config_file = common::create_temp_file();
    let webroot_dir = common::create_temp_dir();

    std::fs::write(webroot_dir.path().join("index.html"), b"Main Response").unwrap();

    let mut config = std::fs::File::create(config_file.path()).unwrap();
    config
        .write_all(
            br#"
{
    http {
        h1_enable_early_hints true
        timeout "30s"
    }
}

*:80 {
    # Only `timeout` is set here; `h1_enable_early_hints` must still come from
    # the global block.
    http {
        timeout "5s"
    }
    early_hints {
        link "</style.css>; rel=preload; as=style"
    }
    root "/var/www/ferric"
}
"#,
        )
        .unwrap();
    drop(config);

    let ferric = common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(testcontainers::core::ContainerPort::Tcp(80))
        .await
        .unwrap();

    let response = common::raw_exchange(
        port,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();

    assert!(
        response.contains("HTTP/1.1 103 Early Hints"),
        "host block must inherit `h1_enable_early_hints` from the global block, got: {response}"
    );
    assert!(
        response.contains("HTTP/1.1 200 OK"),
        "expected the main response, got: {response}"
    );

    ferric.stop().await.unwrap();
}
