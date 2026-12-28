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
