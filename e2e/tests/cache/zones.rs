use std::{io::Write, path::Path};

use futures_util::StreamExt;
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use super::is_cache_hit;
use e2e::common;

async fn create_ferric_container(
    config_file: &Path,
    mounts: &[(&Path, &str)],
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferric_image = common::build_ferric_image().await?;
    let mut container = ferric_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network("bridge")
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy(),
            "/etc/ferric.conf",
        ));
    for (host_path, container_path) in mounts {
        container = container.with_mount(Mount::bind_mount(
            host_path.to_string_lossy(),
            *container_path,
        ));
    }
    container.start().await
}

async fn get(client: &reqwest::Client, port: u16, host: &str, path: &str) -> reqwest::Response {
    client
        .get(format!("http://localhost:{port}{path}"))
        .header("Host", host)
        .send()
        .await
        .unwrap()
}

fn cache_status_header(response: &reqwest::Response) -> String {
    response
        .headers()
        .get("Cache-Status")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
}

/// Requests `path` with `urls` different queries on both hosts, twice, and returns how many of the
/// second requests were cache hits. This is at most the number of entries that the zones of the two
/// hosts hold together.
async fn count_cached(client: &reqwest::Client, port: u16, path: &str, urls: usize) -> usize {
    let request_all = async || {
        let hosts = ["host-a.example.com", "host-b.example.com"];
        let requests = hosts
            .into_iter()
            .flat_map(|host| (0..urls).map(move |n| (host, format!("{path}?n={n}"))));
        futures_util::stream::iter(requests)
            .map(|(host, uri)| async move {
                let response = get(client, port, host, &uri).await;
                assert_eq!(response.status(), reqwest::StatusCode::OK);
                is_cache_hit(&response)
            })
            .buffered(32)
            .filter(|is_hit| std::future::ready(*is_hit))
            .count()
            .await
    };
    assert_eq!(request_all().await, 0);
    request_all().await
}

#[tokio::test]
async fn test_cache_zone_global_shared() {
    common::ensure_crypto_provider();

    let webroot_a = common::create_temp_dir();
    let webroot_b = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
      {
        cache {
          max_entries 128
        }
      }

      host-a.example.com:80 {
        root "/var/www/host-a"
        file_cache_control "public, max-age=60"
        cache true
      }

      host-b.example.com:80 {
        root "/var/www/host-b"
        file_cache_control "public, max-age=60"
        cache true
      }
    "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(
        config_file.path(),
        &[
            (webroot_a.path(), "/var/www/host-a"),
            (webroot_b.path(), "/var/www/host-b"),
        ],
    )
    .await
    .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    common::write_file(webroot_a.path().join("test.txt"), b"host-a-content").unwrap();
    common::write_file(webroot_b.path().join("test.txt"), b"host-b-content").unwrap();

    let client = reqwest::Client::new();

    let resp = get(&client, port, "host-a.example.com", "/test.txt").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache_status = cache_status_header(&resp);
    assert!(
        cache_status.contains("miss"),
        "expected miss, got: {cache_status}"
    );
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"host-a-content");

    let resp = get(&client, port, "host-a.example.com", "/test.txt").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache_status = cache_status_header(&resp);
    assert!(is_cache_hit(&resp), "expected hit, got: {cache_status}");

    let resp = get(&client, port, "host-b.example.com", "/test.txt").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache_status = cache_status_header(&resp);
    assert!(
        cache_status.contains("miss"),
        "expected miss for host-b, got: {cache_status}"
    );
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"host-b-content");

    let resp = get(&client, port, "host-b.example.com", "/test.txt").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache_status = cache_status_header(&resp);
    assert!(
        is_cache_hit(&resp),
        "expected hit for host-b, got: {cache_status}"
    );

    let cached = count_cached(&client, port, "/test.txt", 100).await;
    assert!(
        (1..=128).contains(&cached),
        "the hosts do not share the global zone: {cached} entries"
    );

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_cache_zone_per_host_opt_out() {
    common::ensure_crypto_provider();

    let webroot_a = common::create_temp_dir();
    let webroot_b = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
      {
        cache {
          max_entries 128
        }
      }

      host-a.example.com:80 {
        root "/var/www/host-a"
        file_cache_control "public, max-age=60"
        cache true
      }

      host-b.example.com:80 {
        root "/var/www/host-b"
        file_cache_control "public, max-age=60"
        cache true
        cache {
          max_entries 128
        }
      }
    "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(
        config_file.path(),
        &[
            (webroot_a.path(), "/var/www/host-a"),
            (webroot_b.path(), "/var/www/host-b"),
        ],
    )
    .await
    .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    common::write_file(webroot_a.path().join("test.txt"), b"global-zone").unwrap();
    common::write_file(webroot_b.path().join("test.txt"), b"per-host-zone").unwrap();

    let client = reqwest::Client::new();

    // host-a caches in the global zone
    let resp = get(&client, port, "host-a.example.com", "/test.txt").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"global-zone");

    let resp = get(&client, port, "host-a.example.com", "/test.txt").await;
    let cache_status = cache_status_header(&resp);
    assert!(
        is_cache_hit(&resp),
        "host-a expected hit, got: {cache_status}"
    );

    // host-b caches in its own per-host zone (opted out via max_entries)
    let resp = get(&client, port, "host-b.example.com", "/test.txt").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"per-host-zone");

    let resp = get(&client, port, "host-b.example.com", "/test.txt").await;
    let cache_status = cache_status_header(&resp);
    assert!(
        is_cache_hit(&resp),
        "host-b expected hit, got: {cache_status}"
    );

    let cached = count_cached(&client, port, "/test.txt", 100).await;
    assert!(
        cached > 128,
        "host-b stores in the global zone: {cached} entries"
    );

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_cache_zone_named_shared() {
    common::ensure_crypto_provider();

    let webroot_a = common::create_temp_dir();
    let webroot_b = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
      {
        cache {
          max_entries 1024
          zone "shared" {
            max_entries 128
          }
        }
      }

      host-a.example.com:80 {
        root "/var/www/host-a"
        file_cache_control "public, max-age=60"
        cache {
          zone "shared"
        }
      }

      host-b.example.com:80 {
        root "/var/www/host-b"
        file_cache_control "public, max-age=60"
        cache {
          zone "shared"
        }
      }
    "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(
        config_file.path(),
        &[
            (webroot_a.path(), "/var/www/host-a"),
            (webroot_b.path(), "/var/www/host-b"),
        ],
    )
    .await
    .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    common::write_file(webroot_a.path().join("page.txt"), b"named-zone-a").unwrap();
    common::write_file(webroot_b.path().join("page.txt"), b"named-zone-b").unwrap();

    let client = reqwest::Client::new();

    let resp = get(&client, port, "host-a.example.com", "/page.txt").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache_status = cache_status_header(&resp);
    assert!(
        cache_status.contains("miss"),
        "host-a first request should miss, got: {cache_status}"
    );
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"named-zone-a");

    let resp = get(&client, port, "host-a.example.com", "/page.txt").await;
    let cache_status = cache_status_header(&resp);
    assert!(
        is_cache_hit(&resp),
        "host-a second request should hit, got: {cache_status}"
    );

    // host-b shares the named zone but has its own cache key.
    let resp = get(&client, port, "host-b.example.com", "/page.txt").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache_status = cache_status_header(&resp);
    assert!(
        cache_status.contains("miss"),
        "host-b first request should miss, got: {cache_status}"
    );
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"named-zone-b");

    let resp = get(&client, port, "host-b.example.com", "/page.txt").await;
    let cache_status = cache_status_header(&resp);
    assert!(
        is_cache_hit(&resp),
        "host-b second request should hit, got: {cache_status}"
    );

    let cached = count_cached(&client, port, "/page.txt", 100).await;
    assert!(
        (1..=128).contains(&cached),
        "the hosts do not share the named zone: {cached} entries"
    );

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_cache_zone_per_host_default() {
    common::ensure_crypto_provider();

    let webroot_a = common::create_temp_dir();
    let webroot_b = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    // No global cache block, so each host should get its own per-host zone
    config_file
        .as_file_mut()
        .write_all(
            r#"
      host-a.example.com:80 {
        root "/var/www/host-a"
        file_cache_control "public, max-age=60"
        cache true
      }

      host-b.example.com:80 {
        root "/var/www/host-b"
        file_cache_control "public, max-age=60"
        cache true
      }
    "#
            .as_bytes(),
        )
        .unwrap();

    let container = create_ferric_container(
        config_file.path(),
        &[
            (webroot_a.path(), "/var/www/host-a"),
            (webroot_b.path(), "/var/www/host-b"),
        ],
    )
    .await
    .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    common::write_file(webroot_a.path().join("item.txt"), b"isolated-a").unwrap();
    common::write_file(webroot_b.path().join("item.txt"), b"isolated-b").unwrap();

    let client = reqwest::Client::new();

    let resp = get(&client, port, "host-a.example.com", "/item.txt").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"isolated-a");

    let resp = get(&client, port, "host-a.example.com", "/item.txt").await;
    let cache_status = cache_status_header(&resp);
    assert!(
        is_cache_hit(&resp),
        "host-a expected hit, got: {cache_status}"
    );

    // host-b has its own per-host zone.
    let resp = get(&client, port, "host-b.example.com", "/item.txt").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"isolated-b");

    let resp = get(&client, port, "host-b.example.com", "/item.txt").await;
    let cache_status = cache_status_header(&resp);
    assert!(
        is_cache_hit(&resp),
        "host-b expected hit, got: {cache_status}"
    );

    // A zone holds 1024 entries by default.
    let cached = count_cached(&client, port, "/item.txt", 800).await;
    assert!(cached > 1024, "the hosts share one zone: {cached} entries");

    container.stop().await.unwrap();
}
