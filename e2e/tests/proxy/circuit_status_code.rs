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
async fn test_circuit_breaker_trips_on_5xx_with_record_5xx() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-cb-status-trip";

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
    upstream "http://backend-a:3000"
    upstream "http://backend-b:3000"

    algorithm round_robin
    retry_connection false

    circuit_breaker {
      max_fails 1
      window "30s"
      open_duration "30s"
      consecutive_passes 1
      record_5xx true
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

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();

    let response1 = client
        .get(format!("http://localhost:{port}/status?code=503"))
        .send()
        .await
        .unwrap();
    assert_eq!(response1.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

    super::assert_only_backend_serves(&client, port, "backend-b").await;

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_circuit_breaker_does_not_trip_on_5xx_without_record_5xx() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-cb-status-notrip";

    let _backend = create_backend_container(network, "backend", "backend")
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

    circuit_breaker {
      max_fails 3
      window "30s"
      open_duration "30s"
      consecutive_passes 1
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

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();

    // Send multiple 5xx requests, without record_5xx, the circuit should never trip.
    for _ in 0..5 {
        let response = client
            .get(format!("http://localhost:{port}/status?code=503"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    }

    // The backend should still be reachable
    let response = client
        .get(format!("http://localhost:{port}/whoami"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "backend");

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_circuit_breaker_does_not_record_4xx() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-cb-status-4xx";

    let _backend = create_backend_container(network, "backend", "backend")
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

    circuit_breaker {
      max_fails 2
      window "30s"
      open_duration "30s"
      consecutive_passes 1
      record_5xx true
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

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();

    // Send 4xx responses, should NOT trip the circuit
    for _ in 0..5 {
        let response = client
            .get(format!("http://localhost:{port}/status?code=404"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
    }

    // Backend should still be reachable with 200 OK
    let response = client
        .get(format!("http://localhost:{port}/whoami"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "backend");

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_circuit_breaker_various_5xx_codes() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-cb-status-various";

    let _backend = create_backend_container(network, "backend", "backend")
        .await
        .unwrap();
    let _fallback = create_backend_container(network, "fallback", "fallback")
        .await
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy {
    upstream "http://backend:3000"
    upstream "http://fallback:3000"

    algorithm round_robin
    retry_connection false

    circuit_breaker {
      max_fails 2
      window "30s"
      open_duration "30s"
      consecutive_passes 1
      record_5xx true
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

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();

    // Request 1 (round_robin + backend): returns 500, failure count: 1
    let response = client
        .get(format!("http://localhost:{port}/status?code=500"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );

    // Request 2 (round_robin + fallback): returns 502, not a failure for backend.
    // This also verifies the fallback works correctly.
    let response = client
        .get(format!("http://localhost:{port}/status?code=502"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::BAD_GATEWAY);

    // Request 3 (round_robin + backend): returns 500, failure count: 2, circuit trips
    let response = client
        .get(format!("http://localhost:{port}/status?code=500"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );

    super::assert_only_backend_serves(&client, port, "fallback").await;

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_circuit_breaker_5xx_half_open_recovery() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-cb-status-recovery";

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
    upstream "http://backend-a:3000"
    upstream "http://backend-b:3000"

    algorithm round_robin
    retry_connection false

    circuit_breaker {
      max_fails 1
      window "30s"
      open_duration "1s"
      consecutive_passes 1
      record_5xx true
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

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();

    let response = client
        .get(format!("http://localhost:{port}/status?code=503"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

    super::assert_only_backend_serves(&client, port, "backend-b").await;

    super::wait_until_backend_serves(&client, port, "backend-a").await;

    ferric.stop().await.unwrap();
}
