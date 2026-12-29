use std::{io::Write, path::Path};

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

async fn create_backend_container(
    network: &str,
    alias: &str,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let backend_image = e2e::common::build_backend_image().await?;
    backend_image
        .with_exposed_port(ContainerPort::Tcp(3000))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(3000))
                .with_response_matcher(|_| true),
        )))
        .with_env_var("BACKEND_NAME", alias)
        .with_network(network)
        .with_hostname(alias)
        .start()
        .await
}

async fn create_ferric_container(
    network: &str,
    config_file: &Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferric_image = e2e::common::build_ferric_image().await?;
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

const LB_ALGORITHMS_CONFIG: &[u8] = br#"
ferric-random:80 {
  proxy {
    upstream "http://backend-1:3000"
    upstream "http://backend-2:3000"
    upstream "http://backend-3:3000"
    algorithm "random"
  }
}

ferric-round-robin:80 {
  proxy {
    upstream "http://backend-1:3000"
    upstream "http://backend-2:3000"
    upstream "http://backend-3:3000"
    algorithm "round_robin"
  }
}

ferric-least-conn:80 {
  proxy {
    upstream "http://backend-1:3000"
    upstream "http://backend-2:3000"
    upstream "http://backend-3:3000"
    algorithm "least_conn"
  }
}

ferric-two-random:80 {
  proxy {
    upstream "http://backend-1:3000"
    upstream "http://backend-2:3000"
    upstream "http://backend-3:3000"
    algorithm "two_random"
  }
}

ferric-p2c-ewma:80 {
  proxy {
    upstream "http://backend-1:3000"
    upstream "http://backend-2:3000"
    upstream "http://backend-3:3000"
    algorithm "p2c_ewma"
  }
}

ferric-weighted-round-robin:80 {
  proxy {
    upstream "http://backend-1:3000" {
      weight 2
    }
    upstream "http://backend-2:3000" {
      weight 2
    }
    upstream "http://backend-3:3000" {
      weight 1
    }
    algorithm "round_robin"
  }
}
"#;

#[derive(Clone, Copy)]
enum BackendOrder {
    Any,
    Alternating,
}

#[tokio::test]
async fn test_lb() {
    e2e::common::ensure_crypto_provider();

    let mut config_file = e2e::common::create_temp_file();

    let network = "e2e-test-lb";

    let _backend1 = create_backend_container(network, "backend-1")
        .await
        .unwrap();
    let _backend2 = create_backend_container(network, "backend-2")
        .await
        .unwrap();
    let _backend3 = create_backend_container(network, "backend-3")
        .await
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(LB_ALGORITHMS_CONFIG)
        .unwrap();

    let ferric = create_ferric_container(network, config_file.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let test_algo = |host: &'static str, count: usize, backend_order: BackendOrder| {
        let client = client.clone();
        async move {
            let mut previous_body = None;
            for _ in 0..count {
                match backend_order {
                    BackendOrder::Alternating => {
                        let response = client
                            .get(format!("http://localhost:{port}/whoami"))
                            .header("Host", host)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), reqwest::StatusCode::OK);
                        let body = response.text().await.unwrap();
                        assert_ne!(
                            Some(&body),
                            previous_body.as_ref(),
                            "round-robin should select a next backend"
                        );
                        previous_body = Some(body);
                    }
                    BackendOrder::Any => {
                        let response = client
                            .get(format!("http://localhost:{port}/"))
                            .header("Host", host)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), reqwest::StatusCode::OK);
                        assert_eq!(response.text().await.unwrap(), "Hello, World!");
                    }
                }
            }
        }
    };

    test_algo("ferric-random", 3, BackendOrder::Any).await;
    test_algo("ferric-round-robin", 3, BackendOrder::Alternating).await;
    test_algo("ferric-least-conn", 3, BackendOrder::Any).await;
    test_algo("ferric-two-random", 3, BackendOrder::Any).await;
    test_algo("ferric-p2c-ewma", 33, BackendOrder::Any).await; // 10 samples per backend would be warmup...

    let mut requests_per_backend = std::collections::BTreeMap::new();
    for _ in 0..5 {
        let response = client
            .get(format!("http://localhost:{port}/whoami"))
            .header("Host", "ferric-weighted-round-robin")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        *requests_per_backend
            .entry(response.text().await.unwrap())
            .or_insert(0) += 1;
    }
    assert_eq!(
        requests_per_backend,
        [("backend-1", 2), ("backend-2", 2), ("backend-3", 1)]
            .map(|(backend, requests)| (backend.to_string(), requests))
            .into()
    );
}

#[tokio::test]
async fn test_lb_retry_connection() {
    e2e::common::ensure_crypto_provider();

    let mut config_file = e2e::common::create_temp_file();

    let network = "e2e-test-lb-retry";

    // One healthy backend, one closed port
    let _backend = create_backend_container(network, "backend-ok")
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
    let url = format!("http://localhost:{port}/whoami");

    // Send multiple requests. They should all succeed because of retries,
    // even though half of the initial choices will hit the failing backend.
    for _ in 0..10 {
        let resp = client.get(&url).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "backend-ok");
    }

    ferric.stop().await.unwrap();
}
