//! The revalidation of expired entries (RFC 9111 section 4.3, RFC 5861).

use std::{io::Write, path::Path, time::Duration};

use reqwest::StatusCode;
use testcontainers::{ContainerAsync, GenericImage, core::ContainerPort};

use e2e::common;

use super::{create_ferric_container, is_cache_hit};

/// Starts Ferric for `webroot` with this `file_cache_control`, and returns the URL
/// of `test.txt`.
async fn start(webroot: &Path, cache_control: &str) -> (ContainerAsync<GenericImage>, String) {
    common::ensure_crypto_provider();
    let config = format!(
        r#"
      *:80 {{
        root "/var/www/ferric"
        file_cache_control "{cache_control}"
        cache true
      }}
  "#
    );
    let mut config_file = common::create_temp_file();
    config_file
        .as_file_mut()
        .write_all(config.as_bytes())
        .unwrap();
    let container = create_ferric_container(webroot, config_file.path())
        .await
        .unwrap();
    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    (container, format!("http://localhost:{port}/test.txt"))
}

fn cache_status(response: &reqwest::Response) -> &str {
    response.headers()["Cache-Status"].to_str().unwrap()
}

#[tokio::test]
async fn test_cache_confirms_an_expired_entry() {
    let webroot_dir = common::create_temp_dir();
    let file = webroot_dir.path().join("test.txt");
    common::write_file(file.clone(), b"v1").unwrap();
    let (container, url) = start(webroot_dir.path(), "public, max-age=2").await;
    let client = reqwest::Client::new();

    let response = client.get(&url).send().await.unwrap();
    let etag = response.headers()["ETag"].clone();
    assert_eq!(response.text().await.unwrap(), "v1");
    tokio::time::sleep(Duration::from_secs(4)).await;

    // Unchanged: the client without a condition gets the page, not the 304.
    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let status = cache_status(&response);
    assert!(status.contains("fwd=stale; fwd-status=304"), "{status}");
    assert_eq!(response.text().await.unwrap(), "v1");
    assert!(is_cache_hit(&client.get(&url).send().await.unwrap()));
    tokio::time::sleep(Duration::from_secs(4)).await;

    // The condition of the client counts for the client only.
    let conditional = || client.get(&url).header("If-None-Match", etag.clone());
    let response = conditional().send().await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    tokio::time::sleep(Duration::from_secs(4)).await;

    common::write_file(file.clone(), b"changed").unwrap();
    let response = conditional().send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "changed");

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_cache_revalidates_in_the_background() {
    let webroot_dir = common::create_temp_dir();
    let file = webroot_dir.path().join("test.txt");
    common::write_file(file.clone(), b"v1").unwrap();
    let cache_control = "public, max-age=2, stale-while-revalidate=600";
    let (container, url) = start(webroot_dir.path(), cache_control).await;

    let response = reqwest::get(&url).await.unwrap();
    assert_eq!(response.text().await.unwrap(), "v1");
    tokio::time::sleep(Duration::from_secs(4)).await;
    common::write_file(file.clone(), b"changed").unwrap();

    let response = reqwest::get(&url).await.unwrap();
    let status = cache_status(&response);
    assert!(status.contains("stale-while-revalidate"), "{status}");
    assert_eq!(response.text().await.unwrap(), "v1");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let response = reqwest::get(&url).await.unwrap();
    assert!(is_cache_hit(&response));
    assert_eq!(response.text().await.unwrap(), "changed");

    container.stop().await.unwrap();
}
