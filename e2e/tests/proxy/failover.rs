//! Inspired by nginx-tests `proxy_next_upstream.t`: <https://github.com/nginx/nginx-tests/blob/master/proxy_next_upstream.t>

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
async fn test_failover_on_connection_refused() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-failover-connrefused";

    let _backend = create_backend_container(network, "backend-ok", "backend-ok", 0)
        .await
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy {
    upstream "http://backend-ok:3999" # Connection refused
    upstream "http://backend-ok:3000"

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

    // All requests should succeed because of retry
    for _ in 0..5 {
        let response = client
            .get(format!("http://localhost:{port}/whoami"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), "backend-ok");
    }

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_failover_disabled() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-failover-disabled";

    let _backend = create_backend_container(network, "backend-ok", "backend-ok", 0)
        .await
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy {
    upstream "http://backend-ok:3999" # Connection refused
    upstream "http://backend-ok:3000"

    algorithm round_robin
    retry_connection false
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

    let mut answers = Vec::new();
    for _ in 0..2 {
        let response = client
            .get(format!("http://localhost:{port}/whoami"))
            .send()
            .await
            .unwrap();
        answers.push((response.status(), response.text().await.unwrap()));
    }

    // Round robin gives each upstream one of the two requests.
    assert!(
        matches!(
            answers.as_slice(),
            [(reqwest::StatusCode::BAD_GATEWAY, _), (reqwest::StatusCode::OK, body)]
            | [(reqwest::StatusCode::OK, body), (reqwest::StatusCode::BAD_GATEWAY, _)]
                if body == "backend-ok"
        ),
        "{answers:?}"
    );

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_retry_budget_not_consumed_without_failover() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-retry-budget-no-failover";

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy {
    upstream "http://127.0.0.1:3999"
    algorithm round_robin
    circuit_breaker false
    retry_connection true
    max_retries_per_upstream 0
    retry_budget {
      max_retry_rate 0.5
      max_tokens 10
      refill_rate 0.0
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

    for _ in 0..15 {
        let response = client
            .get(format!("http://localhost:{port}/whoami"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            reqwest::StatusCode::BAD_GATEWAY,
            "unavailable upstream without failover must stay 502"
        );
    }

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_retry_budget_enforces_max_retry_rate() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-retry-budget-rate";

    let _backend_ok = create_backend_container(network, "backend-ok", "backend-ok", 0)
        .await
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy {
    upstream "http://127.0.0.1:3999"
    upstream "http://backend-ok:3000"

    algorithm round_robin
    retry_connection true
    max_retries_per_upstream 0
    retry_budget {
      max_retry_rate 0.0001
      max_tokens 1000000
      refill_rate 1000000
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

    let mut succeeded = 0;
    let mut refused = 0;
    for _ in 0..20 {
        let response = client
            .get(format!("http://localhost:{port}/whoami"))
            .send()
            .await
            .unwrap();
        match response.status() {
            reqwest::StatusCode::OK => succeeded += 1,
            reqwest::StatusCode::SERVICE_UNAVAILABLE => {
                assert!(response.headers().contains_key("Retry-After"));
                refused += 1;
            }
            status => panic!("unexpected status {status}"),
        }
    }

    assert!(succeeded > 0, "healthy backend must serve some requests");
    assert!(
        refused > 0,
        "max_retry_rate 0.0001 must refuse most retries to the dead backend"
    );

    ferric.stop().await.unwrap();
}
