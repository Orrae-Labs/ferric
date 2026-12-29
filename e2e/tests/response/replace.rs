use std::io::Write;
use testcontainers::core::ContainerPort;

#[tokio::test]
async fn test_string_replacement() {
    e2e::common::ensure_crypto_provider();

    let webroot_dir = e2e::common::create_temp_dir();
    let mut config_file = e2e::common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  root "/var/www/ferric"
  replace "World" "Ferric"
  replace_filter_types "*"
}
"#
            .as_bytes(),
        )
        .unwrap();

    e2e::common::write_file(webroot_dir.path().join("test.txt"), b"Hello, World!").unwrap();

    let container = e2e::common::create_ferric_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let response = client
        .get(format!("http://localhost:{port}/test.txt"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "Hello, Ferric!");

    // Requirement: a range cannot show the text that `replace` hides.
    let response = client
        .get(format!("http://localhost:{port}/test.txt"))
        .header("Range", "bytes=0-9")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(!response.headers().contains_key("accept-ranges"));
    assert_eq!(response.text().await.unwrap(), "Hello, Ferric!");

    container.stop().await.unwrap();
}
