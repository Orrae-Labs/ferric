use std::path::Path;
use std::{io::Write, time::Duration};

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use e2e::common;

async fn create_php_fpm_container(
    network: &str,
    wwwroot_dir: &Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    GenericImage::new("php", "8.4-fpm")
        .with_exposed_port(ContainerPort::Tcp(9000))
        .with_wait_for(WaitFor::message_on_stderr("ready to handle connections"))
        .with_network(network)
        .with_mount(Mount::bind_mount(
            wwwroot_dir.to_string_lossy(),
            "/var/www/html",
        ))
        .with_hostname("php-fpm")
        .start()
        .await
}

async fn create_fcgiwrap_container(
    network: &str,
    wwwroot_dir: &Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let fcgiwrap_image = common::build_fcgiwrap_image().await?;
    fcgiwrap_image
        .with_exposed_port(ContainerPort::Tcp(9000))
        .with_wait_for(WaitFor::seconds(2))
        .with_network(network)
        .with_mount(Mount::bind_mount(
            wwwroot_dir.to_string_lossy(),
            "/var/www/html",
        ))
        .with_hostname("fcgiwrap")
        .start()
        .await
}

async fn create_ferric_container(
    network: &str,
    wwwroot_dir: &Path,
    config_file: &Path,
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
        .with_mount(Mount::bind_mount(
            wwwroot_dir.to_string_lossy(),
            "/var/www/html",
        ))
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy(),
            "/etc/ferric.conf",
        ))
        .start()
        .await
}

#[tokio::test]
async fn test_fcgi_php_hello_world() {
    common::ensure_crypto_provider();

    let wwwroot_dir = common::create_temp_dir();

    let mut config_file = common::create_temp_file();

    common::write_file(
        wwwroot_dir.path().join("index.php"),
        br#"<?php
echo "Hello, World!";
"#,
    )
    .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  root "/var/www/html"
  fcgi_php "tcp://php-fpm:9000/"
}
"#
            .as_bytes(),
        )
        .unwrap();

    let network = "e2e-test-fcgi";

    let _php_fpm = create_php_fpm_container(network, wwwroot_dir.path())
        .await
        .unwrap();

    let ferric = create_ferric_container(network, wwwroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let response = reqwest::get(format!("http://localhost:{port}/"))
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = response.text().await.unwrap();
    assert_eq!(body.trim(), "Hello, World!");

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_fcgiwrap_cgi_hello_world() {
    common::ensure_crypto_provider();

    let wwwroot_dir = common::create_temp_dir();

    let mut config_file = common::create_temp_file();

    common::create_dir(wwwroot_dir.path().join("cgi-bin")).unwrap();
    common::write_executable(
        wwwroot_dir.path().join("cgi-bin/index.cgi"),
        br#"#!/bin/sh
echo "Content-Type: text/plain"
echo ""
echo "Hello, World!"
"#,
    )
    .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  root "/var/www/html"

  match CGI {
    request.uri.path ~ "(?i)^/cgi-bin(?:$|/)"
  }

  if CGI {
    fcgi "tcp://fcgiwrap:9000/" {
      pass false
      extension ".cgi"
    }
  }
}
"#
            .as_bytes(),
        )
        .unwrap();

    let network = "e2e-test-fcgiwrap";

    let _fcgiwrap = create_fcgiwrap_container(network, wwwroot_dir.path())
        .await
        .unwrap();

    let ferric = create_ferric_container(network, wwwroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let response = reqwest::get(format!("http://localhost:{port}/cgi-bin/index.cgi"))
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = response.text().await.unwrap();
    assert_eq!(body.trim(), "Hello, World!");

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_fcgi_backend_reset_midrequest() {
    common::ensure_crypto_provider();

    let wwwroot_dir = common::create_temp_dir();

    let mut config_file = common::create_temp_file();

    // The marker file shows that PHP is running the request, so the backend is stopped in the middle
    // of it.
    common::write_file(
        wwwroot_dir.path().join("slow.php"),
        br#"<?php
touch(__DIR__ . "/started");
sleep(10);
echo "Hello after sleep";
"#,
    )
    .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"*:80 {
  root "/var/www/html"
  fcgi_php "tcp://php-fpm:9000/"
}
"#
            .as_bytes(),
        )
        .unwrap();

    let network = "e2e-test-fcgi-reset";

    let php_fpm = create_php_fpm_container(network, wwwroot_dir.path())
        .await
        .unwrap();

    let ferric = create_ferric_container(network, wwwroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    let client_clone = client.clone();
    let req_future = tokio::spawn(async move {
        client_clone
            .get(format!("http://localhost:{port}/slow.php"))
            .send()
            .await
    });

    let started_marker = wwwroot_dir.path().join("started");
    common::poll_until(async || started_marker.exists().then_some(()))
        .await
        .expect("PHP did not start the request");
    // The removal kills PHP at once. A stop would send SIGQUIT first, on which a worker ends the
    // `sleep` and answers if SIGTERM does not follow fast enough.
    php_fpm.rm().await.unwrap();

    let response = tokio::time::timeout(Duration::from_secs(10), req_future)
        .await
        .expect("request timeout, should have been 500")
        .unwrap()
        .expect("client error, should have been 500");
    assert_eq!(
        response.status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );

    ferric.stop().await.unwrap();
}
