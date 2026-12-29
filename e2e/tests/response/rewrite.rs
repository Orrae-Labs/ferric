use std::io::Write;

use testcontainers::core::ContainerPort;

#[tokio::test]
async fn test_url_rewriting() {
    e2e::common::ensure_crypto_provider();

    let webroot_dir = e2e::common::create_temp_dir();
    let mut config_file = e2e::common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  location "/" {
    root "/var/www/ferric"
    rewrite "^/($|[?#].*)" "/basic.txt$1" {
      last true
      name "index-to-basic"
    }
    rewrite "^/([^?#]*)($|[?#].*)" "/$1.txt$2" {
      file false
      name "append-txt-extension"
    }
  }
  location "/chain/" {
    root "/var/www/ferric"
    rewrite "^/foo$" "/intermediate" {
      name "chain-first"
    }
    rewrite "^/intermediate$" "/basic.txt" {
      name "chain-second"
    }
  }
}
"#
            .as_bytes(),
        )
        .unwrap();

    e2e::common::write_file(webroot_dir.path().join("basic.txt"), b"test content").unwrap();

    let container = e2e::common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let response = client
        .get(format!("http://localhost:{port}/"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "test content");

    let response = client
        .get(format!("http://localhost:{port}/basic"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "test content");

    let response = client
        .get(format!("http://localhost:{port}/chain/foo"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "test content");

    container.stop().await.unwrap();
}
