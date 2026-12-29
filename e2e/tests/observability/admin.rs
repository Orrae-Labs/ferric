use reqwest::StatusCode;
use std::io::Write;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

async fn create_ferric_container(
    webroot_dir: &std::path::Path,
    config_file: &std::path::Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferric_image = e2e::common::build_ferric_image().await?;
    ferric_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_exposed_port(ContainerPort::Tcp(8081))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(8081))
                .with_response_matcher(|_| true),
        )))
        .with_network("bridge")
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

#[tokio::test]
async fn test_admin_status_and_config() {
    e2e::common::ensure_crypto_provider();

    let webroot_dir = e2e::common::create_temp_dir();
    let mut config_file = e2e::common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"{
  admin {
    listen "0.0.0.0:8081"
    health true
    status true
    config true
    reload true
  }
}
*:80 {
  root "/var/www/ferric"
}
"#
            .as_bytes(),
        )
        .unwrap();

    e2e::common::write_file(webroot_dir.path().join("index.html"), b"ok").unwrap();

    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let admin_port = container
        .get_host_port_ipv4(ContainerPort::Tcp(8081))
        .await
        .unwrap();

    let client = reqwest::Client::new();

    let resp = client
        .get(format!("http://localhost:{admin_port}/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = client
        .get(format!("http://localhost:{admin_port}/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json: serde_json::Value = resp.json().await.unwrap();
    assert!(json.get("uptime_sec").is_some());
    assert!(json.get("requests_total").is_some());
    assert!(json.get("config_file_hash").is_some());
    assert!(json.get("config_file_mtime").is_some());

    let resp = client
        .get(format!("http://localhost:{admin_port}/config"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json: serde_json::Value = resp.json().await.unwrap();
    assert!(json.get("global_config").is_some());
    assert!(json.get("ports").is_some());

    let resp = client
        .post(format!("http://localhost:{admin_port}/reload"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let reload_response: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        reload_response.get("status").and_then(|v| v.as_str()),
        Some("reload_initiated")
    );

    container.stop().await.unwrap();
}
