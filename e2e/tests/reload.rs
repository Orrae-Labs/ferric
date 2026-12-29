use std::{
    io::{Seek, SeekFrom, Write},
    path::Path,
};

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    bollard::query_parameters::KillContainerOptionsBuilder,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use e2e::common;

async fn create_ferric_container(
    webroot_dir: &Path,
    webroot_dir2: &Path,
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
        .with_network("bridge")
        .with_mount(Mount::bind_mount(
            webroot_dir.to_string_lossy(),
            "/var/www/ferric",
        ))
        .with_mount(Mount::bind_mount(
            webroot_dir2.to_string_lossy(),
            "/var/www/ferric2",
        ))
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy(),
            "/etc/ferric.conf",
        ))
        .start()
        .await
}

#[tokio::test]
async fn test_config_reload() {
    common::ensure_crypto_provider();

    let webroot_dir = common::create_temp_dir();
    let webroot_dir2 = common::create_temp_dir();
    let mut config_file = common::create_temp_file();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  root "/var/www/ferric"
}
"#
            .as_bytes(),
        )
        .unwrap();

    common::write_file(webroot_dir.path().join("test.txt"), b"before reload").unwrap();
    common::write_file(webroot_dir2.path().join("test.txt"), b"after reload").unwrap();

    let container =
        create_ferric_container(webroot_dir.path(), webroot_dir2.path(), config_file.path())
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
    assert_eq!(response.text().await.unwrap(), "before reload");

    config_file.as_file_mut().seek(SeekFrom::Start(0)).unwrap();
    config_file.as_file_mut().set_len(0).unwrap();

    config_file
        .as_file_mut()
        .write_all(
            r#"
*:80 {
  root "/var/www/ferric2"
}
"#
            .as_bytes(),
        )
        .unwrap();

    testcontainers::bollard::Docker::connect_with_local_defaults()
        .unwrap()
        .kill_container(
            container.id(),
            Some(KillContainerOptionsBuilder::new().signal("SIGHUP").build()),
        )
        .await
        .unwrap();

    common::poll_until(async || {
        let response = client
            .get(format!("http://localhost:{port}/test.txt"))
            .send()
            .await
            .expect("a reload must not refuse or drop requests");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        (response.text().await.unwrap() == "after reload").then_some(())
    })
    .await
    .expect("Ferric still serves the old configuration");

    container.stop().await.unwrap();
}
