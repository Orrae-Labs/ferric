use std::io::Write;
use std::time::Duration;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use e2e::common;

async fn create_backend_container(
    network: &str,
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
        .with_hostname("backend")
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
            HttpWaitStrategy::new("/")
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
async fn test_pipeline_timeout() {
    common::ensure_crypto_provider();

    let mut config_file = common::create_temp_file();

    let network = "e2e-test-timeout";

    let _backend = create_backend_container(network).await.unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  http {
    timeout "1s"
  }
  proxy http://backend:3000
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
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    let response = client
        .get(format!("http://localhost:{port}/unstable?sleep=5000"))
        .send()
        .await
        .unwrap();

    if response.status() != reqwest::StatusCode::GATEWAY_TIMEOUT {
        let stdout = e2e::common::stdout_text(&ferric).await;
        let stderr = e2e::common::stderr_text(&ferric).await;
        println!("--- Ferric stdout ---\n{stdout}\n--- Ferric stderr ---\n{stderr}\n---");
    }

    assert_eq!(response.status(), reqwest::StatusCode::GATEWAY_TIMEOUT);

    ferric.stop().await.unwrap();
}
