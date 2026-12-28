mod affinity;
mod circuit_half_open_timeout;
mod circuit_latency;
mod circuit_status_code;
mod dns_resolution;
mod failover;
mod grpc;
mod header;
mod lb;
mod mtls;
mod priority;
mod retry_interval;
mod rproxy;
mod same_upstream_retry;
mod srv;
mod strict_dns;

async fn whoami(client: &reqwest::Client, port: u16) -> String {
    let response = client
        .get(format!("http://localhost:{port}/whoami"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    response.text().await.unwrap()
}

/// Sends more requests than there are backends, so that round robin would reach each of them.
async fn assert_only_backend_serves(client: &reqwest::Client, port: u16, backend_name: &str) {
    for _ in 0..4 {
        assert_eq!(whoami(client, port).await, backend_name);
    }
}

async fn wait_until_backend_serves(client: &reqwest::Client, port: u16, backend_name: &str) {
    e2e::common::poll_until(async || (whoami(client, port).await == backend_name).then_some(()))
        .await
        .unwrap_or_else(|_| panic!("{backend_name} serves no requests again"));
}

async fn poll_for_backend(client: &reqwest::Client, port: u16, backend_name: &str) -> bool {
    for _ in 0..10 {
        if let Ok(response) = client
            .get(format!("http://localhost:{port}/whoami"))
            .send()
            .await
            && response.status().is_success()
            && response.text().await.unwrap().trim() == backend_name
        {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    false
}
