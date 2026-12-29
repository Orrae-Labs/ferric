use std::io::Write;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use e2e::common;

async fn create_backend_container(
    network: &str,
    alias: &str,
    backend_name: &str,
    unstable_fails: u32,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let backend_image = common::build_backend_image().await?;
    backend_image
        .with_exposed_port(ContainerPort::Tcp(3000))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(3000))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname(alias)
        .with_env_var("BACKEND_NAME", backend_name)
        .with_env_var("UNSTABLE_FAILS", unstable_fails.to_string())
        .start()
        .await
}

async fn create_ferric_container(
    network: &str,
    config_file: &std::path::Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferric_image = common::build_ferric_image().await?;
    ferric_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/%")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname("ferric")
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy(),
            "/etc/ferric.conf",
        ))
        .start()
        .await
}

#[tokio::test]
async fn test_same_upstream_retry_default_succeeds() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-same-retry-default";

    // One backend that destroys the socket on the first request to /unstable?unsafe=true
    let _backend = create_backend_container(network, "backend", "backend", 1)
        .await
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy {
    upstream "http://backend:3000"
    algorithm round_robin
  }
}
"#,
        )
        .unwrap();

    let ferric = create_ferric_container(network, config_file.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    let client = reqwest::Client::new();
    let response = client
        .get(format!("http://localhost:{port}/unstable?unsafe=true"))
        .send()
        .await
        .unwrap();

    // With default max_retries_per_upstream 1, the second attempt succeeds.
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "backend");

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_same_upstream_retry_disabled_fails() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-same-retry-disabled";

    let _backend = create_backend_container(network, "backend", "backend", 1)
        .await
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy {
    upstream "http://backend:3000"
    algorithm round_robin
    max_retries_per_upstream 0
  }
}
"#,
        )
        .unwrap();

    let ferric = create_ferric_container(network, config_file.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    let client = reqwest::Client::new();
    let response = client
        .get(format!("http://localhost:{port}/unstable?unsafe=true"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::BAD_GATEWAY);

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_same_upstream_retry_two_recovers() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-same-retry-two";

    let _backend = create_backend_container(network, "backend", "backend", 2)
        .await
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy {
    upstream "http://backend:3000"
    algorithm round_robin
    max_retries_per_upstream 2
  }
}
"#,
        )
        .unwrap();

    let ferric = create_ferric_container(network, config_file.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    let client = reqwest::Client::new();
    let response = client
        .get(format!("http://localhost:{port}/unstable?unsafe=true"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "backend");

    ferric.stop().await.unwrap();
}

/// POST (non-idempotent) must not be retried on the same upstream.
#[tokio::test]
async fn test_same_upstream_retry_non_idempotent_no_retry() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-same-retry-post";

    let _backend = create_backend_container(network, "backend", "backend", 2)
        .await
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy {
    upstream "http://backend:3000"
    algorithm round_robin
    max_retries_per_upstream 2
  }
}
"#,
        )
        .unwrap();

    let ferric = create_ferric_container(network, config_file.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    let client = reqwest::Client::new();
    // The backend fails two requests. If the POST was retried, it would use up both failures and
    // succeed.
    let response = client
        .post(format!("http://localhost:{port}/unstable?unsafe=true"))
        .body("hello")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::BAD_GATEWAY);

    let response = client
        .get(format!("http://localhost:{port}/unstable?unsafe=true"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "backend");

    ferric.stop().await.unwrap();
}
