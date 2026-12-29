use std::path::Path;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

mod admin;
mod cross_plane;
mod metrics;
mod otlp_exemplars;
mod otlp_grpc;
mod otlp_http_json;
mod otlp_logs;
mod otlp_metrics;
mod otlp_native_histograms;
mod statsd;
mod trace_id;
mod traces;

struct TestFiles {
    webroot: tempfile::TempDir,
    config: tempfile::NamedTempFile,
}

fn create_test_files() -> TestFiles {
    let webroot = e2e::common::create_temp_dir();
    let config = e2e::common::create_temp_file();
    TestFiles { webroot, config }
}

async fn create_ferric_container(
    network: &str,
    webroot_dir: &Path,
    config_file: &Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferric_image = e2e::common::build_ferric_image().await?;
    ferric_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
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

async fn create_otlp_container(
    network: &str,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let mut attempts = 0;
    loop {
        attempts += 1;
        let otlp_image = e2e::common::build_otlp_image().await?;
        let start_res = otlp_image
            .with_exposed_port(ContainerPort::Tcp(4318))
            .with_exposed_port(ContainerPort::Tcp(4317))
            .with_wait_for(WaitFor::Http(Box::new(
                HttpWaitStrategy::new("/ready")
                    .with_port(ContainerPort::Tcp(4318))
                    .with_expected_status_code(reqwest::StatusCode::OK),
            )))
            .with_network(network)
            .with_hostname("otlp")
            .start()
            .await;

        match start_res {
            Ok(container) => return Ok(container),
            Err(err) => {
                if attempts >= 3 {
                    return Err(err);
                }
                eprintln!("otlp container start attempt {attempts} failed: {err:?}, retrying...");
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }
    }
}

/// Poll the mock collector's `/received` endpoint until `predicate` matches
/// the decoded payload, then return it. Returns `None` on timeout.
async fn poll_received(
    client: &reqwest::Client,
    received_url: &str,
    mut predicate: impl FnMut(&serde_json::Value) -> bool,
) -> Option<serde_json::Value> {
    for _ in 0..150 {
        if let Ok(resp) = client.get(received_url).send().await
            && resp.status().is_success()
            && let Ok(json) = resp.json::<serde_json::Value>().await
            && predicate(&json)
        {
            return Some(json);
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    None
}

fn find_metric<'a>(payload: &'a serde_json::Value, name: &str) -> Option<&'a serde_json::Value> {
    payload.get("metrics").and_then(|metrics| {
        metrics
            .as_array()
            .and_then(|metrics| metrics.iter().find(|metric| metric["name"] == name))
    })
}
