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
async fn test_priority_failover_basic() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-priority-basic";

    let _backend_primary = create_backend_container(network, "backend-primary", "backend-primary")
        .await
        .unwrap();
    let _backend_secondary =
        create_backend_container(network, "backend-secondary", "backend-secondary")
            .await
            .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy {
    upstream "http://backend-primary:3000" {
      priority 0
    }
    upstream "http://backend-secondary:3000" {
      priority 1
    }

    algorithm round_robin
    retry_connection true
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

    for _ in 0..10 {
        let response = client
            .get(format!("http://localhost:{port}/whoami"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), "backend-primary");
    }

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_priority_within_tier() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-priority-within-tier";

    let _backend_a = create_backend_container(network, "backend-a", "backend-a")
        .await
        .unwrap();
    let _backend_b = create_backend_container(network, "backend-b", "backend-b")
        .await
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy {
    upstream "http://backend-a:3000" {
      priority 0
    }
    upstream "http://backend-b:3000" {
      priority 0
    }

    algorithm round_robin
    retry_connection true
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

    // With round_robin, requests should distribute across both backends
    let mut seen_a = false;
    let mut seen_b = false;
    for _ in 0..10 {
        let response = client
            .get(format!("http://localhost:{port}/whoami"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let body = response.text().await.unwrap();
        match body.as_str() {
            "backend-a" => seen_a = true,
            "backend-b" => seen_b = true,
            other => panic!("Unexpected backend: {other}"),
        }
    }
    assert!(
        seen_a && seen_b,
        "Expected both backends to be hit, seen_a={seen_a}, seen_b={seen_b}"
    );

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_priority_failover_across_tiers() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-priority-across-tiers";

    let _backend_secondary =
        create_backend_container(network, "backend-secondary", "backend-secondary")
            .await
            .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy {
    upstream "http://backend-secondary:3999" {
      priority 0
    }
    upstream "http://backend-secondary:3000" {
      priority 1
    }

    algorithm round_robin
    retry_connection true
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

    // Primary is unreachable (port 3999), should fail over to secondary on port 3000
    for _ in 0..10 {
        let response = client
            .get(format!("http://localhost:{port}/whoami"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), "backend-secondary");
    }

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_priority_failover_circuit_breaker() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-priority-circuit-breaker";

    let _backend_secondary =
        create_backend_container(network, "backend-secondary", "backend-secondary")
            .await
            .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy {
    upstream "http://backend-secondary:3999" {
      priority 0
    }
    upstream "http://backend-secondary:3000" {
      priority 1
    }

    algorithm round_robin
    retry_connection false
    max_retries_per_upstream 0

    circuit_breaker {
      max_fails 1
      window "30s"
      open_duration "30s"
    }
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

    let first = client
        .get(format!("http://localhost:{port}/whoami"))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), reqwest::StatusCode::BAD_GATEWAY);

    // Requests are not retried here, so only the open circuit moves them to the second tier.
    super::assert_only_backend_serves(&client, port, "backend-secondary").await;

    ferric.stop().await.unwrap();
}
