//! Responses that belong together: `No-Vary-Search` and cache groups (RFC 9875).

use std::io::Write;

use testcontainers::core::ContainerPort;

use e2e::common;

use super::{create_ferric_container, is_cache_hit};

#[tokio::test]
async fn test_cache_no_vary_search_and_groups() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();
    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy "http://127.0.0.1:8080"
  cache true
}

*:8080 {
  header Cache-Groups "\"pages\""
  header No-Vary-Search "params=(\"utm\")"
  header Cache-Control "public, max-age=60"
  location /edit {
    header Cache-Group-Invalidation "\"pages\""
    status 200 {
      body "done"
    }
  }
  status 200 {
    body "page"
  }
}
"#,
        )
        .unwrap();
    let container = create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();
    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let get = async |target: &str| {
        let response = reqwest::get(format!("http://localhost:{port}{target}"))
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        is_cache_hit(&response)
    };

    assert!(!get("/page?id=1&utm=a").await);
    assert!(get("/page?id=1&utm=b").await);
    assert!(!get("/page?id=2&utm=b").await);

    let response = reqwest::Client::new()
        .post(format!("http://localhost:{port}/edit"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(!get("/page?id=1&utm=b").await);
    assert!(!get("/page?id=2").await);

    container.stop().await.unwrap();
}
