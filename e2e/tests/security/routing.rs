use std::io::Write;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use crate::common;

#[tokio::test]
async fn test_routing_bypass() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
    root "/var/www/ferron"
    location /private {
        status 403
    }
}
"#
            .as_bytes(),
        )
        .unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"test content").unwrap();
    common::create_dir(webroot_dir.path().join("private")).unwrap();
    common::write_file(
        webroot_dir.path().join("private").join("test.txt"),
        b"private content",
    )
    .unwrap();

    let container = common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    let client = reqwest::Client::new();

    // Smoke test
    let response = client
        .get(format!("http://localhost:{}/test.txt", port))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    // Normal case
    let response = client
        .get(format!("http://localhost:{}/private/test.txt", port))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);

    // Potential bypass edge cases
    let response = client
        .get(format!("http://localhost:{}/private%2Ftest.txt", port))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    let response = client
        .get(format!("http://localhost:{}/private%2F..%2Ftest.txt", port))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    // A guard on another location is not skipped either.
    let response = client
        .get(format!(
            "http://localhost:{}/public/..%2Fprivate/test.txt",
            port
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_wildcard_proxy_does_not_leak_into_named_host() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let network = "e2e-test-routing-host-isolation";

    let backend_image = common::build_backend_image().await.unwrap();
    let backend = backend_image
        .with_exposed_port(ContainerPort::Tcp(3000))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(3000))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname("backend")
        .with_env_var("BACKEND_NAME", "proxied-backend")
        .start()
        .await
        .unwrap();

    let webroot_dir = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
    proxy "http://backend:3000"
}

isolated.example.com:80 {
    root "/var/www/ferron"
}
"#
            .as_bytes(),
        )
        .unwrap();
    config_file.flush().unwrap();

    common::write_file(webroot_dir.path().join("index.html"), b"static content").unwrap();

    let ferron_image = common::build_ferron_image().await.unwrap();
    let container: ContainerAsync<GenericImage> = ferron_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_mount(Mount::bind_mount(
            webroot_dir.path().to_string_lossy(),
            "/var/www/ferron",
        ))
        .with_mount(Mount::bind_mount(
            config_file.path().to_string_lossy(),
            "/etc/ferron.conf",
        ))
        .start()
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    // The named host serves static files instead of proxying.
    let response = client
        .get(format!("http://localhost:{}/index.html", port))
        .header("Host", "isolated.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "static content");

    // Other hosts are still proxied through the wildcard host.
    let response = client
        .get(format!("http://localhost:{}/whoami", port))
        .header("Host", "other.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.text().await.unwrap(), "proxied-backend");

    backend.stop().await.unwrap();
    container.stop().await.unwrap();
}

/// Starts Ferron with `config` and a file for each path in `files`, whose
/// content is its path. Returns the container and its base URL.
async fn start_with_files(
    config: &str,
    files: &[&str],
) -> (
    ContainerAsync<GenericImage>,
    String,
    (tempfile::TempDir, tempfile::NamedTempFile),
) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let webroot_dir = common::create_temp_dir();
    for file in files {
        let path = webroot_dir.path().join(file);
        if let Some(parent) = path.parent()
            && !parent.exists()
        {
            common::create_dir(parent.to_path_buf()).unwrap();
        }
        common::write_file(path, file.as_bytes()).unwrap();
    }

    let mut config_file = common::create_temp_file();
    config_file
        .as_file_mut()
        .write_all(config.as_bytes())
        .unwrap();

    let container = common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();
    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    (
        container,
        format!("http://localhost:{port}"),
        (webroot_dir, config_file),
    )
}

async fn status_of(client: &reqwest::Client, url: String) -> u16 {
    client.get(url).send().await.unwrap().status().as_u16()
}

// Requirement: a nested location guards its path below the parent, with and
// without an `if` block in between.
#[tokio::test]
async fn test_nested_location_guards_its_path() {
    let (container, base, _files) = start_with_files(
        r#"
match any_get {
    request.method == "GET"
}

*:80 {
    location /a {
        root "/var/www/ferron"
        location /admin {
            status 403
        }
        if any_get {
            location /private {
                status 403
            }
        }
    }
}
"#,
        &["test.txt", "admin/test.txt", "private/test.txt"],
    )
    .await;
    let client = reqwest::Client::new();

    for (path, expected) in [
        ("/a/test.txt", 200),
        ("/a/admin/test.txt", 403),
        ("/a/private/test.txt", 403),
        ("/a//admin//test.txt", 403),
    ] {
        assert_eq!(
            status_of(&client, format!("{base}{path}")).await,
            expected,
            "{path}"
        );
    }

    container.stop().await.unwrap();
}

// Requirement: `handle_error` in a location does not serve a file that a nested
// path of the location protects.
#[tokio::test]
async fn test_error_handler_does_not_strip_the_location_twice() {
    let (container, base, _files) = start_with_files(
        r#"
*:80 {
    root "/var/www/ferron"
    location /a {
        handle_error 404 {
            header +X-Error-Handler yes
        }
    }
    location /a/admin {
        status 403
    }
}
"#,
        &["admin/test.txt"],
    )
    .await;
    let client = reqwest::Client::new();

    for (path, expected) in [("/a/admin/test.txt", 403), ("/a/nope/admin/test.txt", 404)] {
        assert_eq!(
            status_of(&client, format!("{base}{path}")).await,
            expected,
            "{path}"
        );
    }

    container.stop().await.unwrap();
}
