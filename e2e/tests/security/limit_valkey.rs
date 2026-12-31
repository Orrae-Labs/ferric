use std::io::Write;

use testcontainers::{
    GenericImage, ImageExt,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use e2e::common;

#[tokio::test]
async fn test_rate_limiting_valkey_basic() {
    common::ensure_crypto_provider();

    let network = format!("e2e-ratelimit-valkey-{}", std::process::id());
    let _valkey = GenericImage::new("valkey/valkey", "9-alpine")
        .with_exposed_port(ContainerPort::Tcp(6379))
        .with_wait_for(WaitFor::message_on_stdout("Ready to accept connections"))
        .with_network(&network)
        .with_hostname("valkey")
        .start()
        .await
        .expect("Failed to start valkey");

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();
    common::write_file(webroot_dir.path().join("test.txt"), b"test content").unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
    rate_limit_backend {
        type valkey
        url "valkey://valkey:6379/0"
        key_prefix "e2e:rl:basic:"
        timeout "2s"
    }
    rate_limit {
        rate 2
        burst 0
        key uri
    }
    root "/var/www/ferric"
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    let ferric_image = common::build_ferric_image().await.unwrap();
    let container = ferric_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network(&network)
        .with_mount(Mount::bind_mount(
            webroot_dir.path().to_string_lossy(),
            "/var/www/ferric",
        ))
        .with_mount(Mount::bind_mount(
            config_file.path().to_string_lossy(),
            "/etc/ferric.conf",
        ))
        .start()
        .await
        .expect("Failed to create ferric");

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let mut allowed = 0;
    let mut rejected = 0;
    for _ in 0..4 {
        let response = client
            .get(format!("http://localhost:{port}/test.txt"))
            .send()
            .await
            .expect("request failed");
        if response.status().is_success() {
            allowed += 1;
        } else if response.status() == 429 {
            rejected += 1;
        }
    }

    assert_eq!(allowed, 2, "expected burst of 2 through Valkey");
    assert_eq!(rejected, 2, "expected 2 rejections through Valkey");

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_rate_limiting_valkey_fail_open() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();
    common::write_file(webroot_dir.path().join("test.txt"), b"test content").unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
    rate_limit_backend {
        type valkey
        url "valkey://127.0.0.1:6399/0"
        timeout "1s"
    }
    rate_limit {
        rate 1
        burst 0
    }
    root "/var/www/ferric"
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .expect("Failed to create ferric");

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    for _ in 0..3 {
        let response = client
            .get(format!("http://localhost:{port}/test.txt"))
            .send()
            .await
            .expect("request failed");
        assert!(
            response.status().is_success(),
            "fail-open should allow on Valkey error, got {}",
            response.status()
        );
    }

    container.stop().await.unwrap();
}
