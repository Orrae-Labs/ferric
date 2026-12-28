use std::{io::Write, path::Path};

use testcontainers::{
    GenericImage, ImageExt,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use e2e::common;

async fn create_ferron_container(
    webroot_dir: &Path,
    config_file: &Path,
    extra_files: &[(&Path, &str)],
) -> Result<testcontainers::ContainerAsync<GenericImage>, testcontainers::TestcontainersError> {
    let ferron_image = common::build_ferron_image().await?;
    let mut image = ferron_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_mount(Mount::bind_mount(
            webroot_dir.to_string_lossy(),
            "/var/www/ferron",
        ))
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy(),
            "/etc/ferron.conf",
        ));

    for (host_path, container_path) in extra_files {
        image = image.with_mount(Mount::bind_mount(
            host_path.to_string_lossy(),
            *container_path,
        ));
    }

    image.start().await
}

#[tokio::test]
async fn test_include_extra_config() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    std::fs::write(webroot_dir.path().join("index.html"), b"hello").unwrap();

    let mut extra_file = common::create_temp_file();
    extra_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
    root "/var/www/ferron"
}
"#,
        )
        .unwrap();
    extra_file.flush().unwrap();

    let mut config_file = common::create_temp_file();
    config_file
        .as_file_mut()
        .write_all(
            br#"include "/etc/extra.conf"
"#,
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = create_ferron_container(
        webroot_dir.path(),
        config_file.path(),
        &[(extra_file.path(), "/etc/extra.conf")],
    )
    .await
    .expect("Failed to create container");

    let ferron_addr = format!(
        "http://127.0.0.1:{}",
        container
            .get_host_port_ipv4(80)
            .await
            .expect("Failed to get host port")
    );

    let client = reqwest::Client::new();
    let response = client
        .get(format!("{}/index.html", ferron_addr))
        .send()
        .await
        .expect("Failed to send request");

    assert_eq!(
        response.status(),
        200,
        "Expected 200 OK from included config"
    );
    let body = response.text().await.expect("Failed to read body");
    assert_eq!(body, "hello", "Response body should be correct");
}

#[tokio::test]
async fn test_include_glob_pattern() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    std::fs::write(webroot_dir.path().join("index.html"), b"hello").unwrap();

    let mut extra_a = common::create_temp_file();
    extra_a
        .as_file_mut()
        .write_all(
            br#"
*:80 {
    root "/var/www/ferron"
}
"#,
        )
        .unwrap();
    extra_a.flush().unwrap();

    let mut extra_b = common::create_temp_file();
    extra_b
        .as_file_mut()
        .write_all(
            br#"
*:80 {
    header +X-Included "from-extra-b"
}
"#,
        )
        .unwrap();
    extra_b.flush().unwrap();

    let mut config_file = common::create_temp_file();
    config_file
        .as_file_mut()
        .write_all(
            br#"include "/etc/extra_*.conf"
"#,
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = create_ferron_container(
        webroot_dir.path(),
        config_file.path(),
        &[
            (extra_a.path(), "/etc/extra_a.conf"),
            (extra_b.path(), "/etc/extra_b.conf"),
        ],
    )
    .await
    .unwrap();

    let port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    let client = reqwest::Client::new();
    let response = client
        .get(format!("http://127.0.0.1:{port}/index.html"))
        .send()
        .await
        .expect("Failed to send request");

    assert_eq!(response.status(), 200, "Expected 200 OK");
    let headers = response.headers();
    let included_header = headers
        .get("x-included")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(
        included_header, "from-extra-b",
        "Header from second included file should be present"
    );
}

#[tokio::test]
async fn test_include_multiple_files() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    std::fs::write(webroot_dir.path().join("index.html"), b"hello").unwrap();

    let mut extra_a = common::create_temp_file();
    extra_a
        .as_file_mut()
        .write_all(
            br#"
*:80 {
    root "/var/www/ferron"
}
"#,
        )
        .unwrap();
    extra_a.flush().unwrap();

    let mut extra_b = common::create_temp_file();
    extra_b
        .as_file_mut()
        .write_all(
            br#"
*:80 {
    header +X-Included "from-extra-b"
}
"#,
        )
        .unwrap();
    extra_b.flush().unwrap();

    let mut config_file = common::create_temp_file();
    config_file
        .as_file_mut()
        .write_all(
            br#"include "/etc/extra_a.conf"
include "/etc/extra_b.conf"
"#,
        )
        .unwrap();
    config_file.flush().unwrap();

    let container = create_ferron_container(
        webroot_dir.path(),
        config_file.path(),
        &[
            (extra_a.path(), "/etc/extra_a.conf"),
            (extra_b.path(), "/etc/extra_b.conf"),
        ],
    )
    .await
    .unwrap();

    let port = container
        .get_host_port_ipv4(80)
        .await
        .expect("Failed to get host port");

    let client = reqwest::Client::new();
    let response = client
        .get(format!("http://127.0.0.1:{port}/index.html"))
        .send()
        .await
        .expect("Failed to send request");

    assert_eq!(response.status(), 200, "Expected 200 OK");
    let headers = response.headers();
    let included_header = headers
        .get("x-included")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(
        included_header, "from-extra-b",
        "Header from second included file should be present"
    );
}
