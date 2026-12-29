use std::io::Write;
use std::path::Path;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

async fn create_backend_container(
    network: &str,
    alias: &str,
    name: Option<&str>,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let backend_image = e2e::common::build_backend_image().await?;
    let mut builder = backend_image
        .with_exposed_port(ContainerPort::Tcp(3000))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(3000))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname(alias);
    if let Some(backend_name) = name {
        builder = builder.with_env_var("BACKEND_NAME", backend_name);
    }
    builder.start().await
}

async fn create_ferric_container(
    network: &str,
    config_file: &Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferric_image = e2e::common::build_ferric_image().await?;
    ferric_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/%")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname("ferric")
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy(),
            "/etc/ferric.conf",
        ))
        .start()
        .await
}

#[tokio::test]
async fn test_affinity_cookie() {
    e2e::common::ensure_crypto_provider();

    let mut config_file = e2e::common::create_temp_file();

    let network = "e2e-test-affinity-cookie";

    let _backend1 = create_backend_container(network, "backend-1", Some("A"))
        .await
        .unwrap();
    let _backend2 = create_backend_container(network, "backend-2", Some("B"))
        .await
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
ferric-affinity-cookie:80 {
  proxy {
    upstream "http://backend-1:3000"
    upstream "http://backend-2:3000"
    algorithm "random"
    affinity cookie {
      name "sticky"
      httponly
      samesite lax
    }
  }
}
"#,
        )
        .unwrap();

    let ferric = create_ferric_container(network, config_file.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();

    let resp1 = client
        .get(format!("http://localhost:{port}/whoami"))
        .header("Host", "ferric-affinity-cookie")
        .send()
        .await
        .unwrap();
    assert_eq!(resp1.status(), reqwest::StatusCode::OK);
    assert!(
        resp1.cookies().next().is_some_and(|c| c.name() == "sticky"),
        "A cookie named 'sticky' should be set"
    );
    let body1 = resp1.text().await.unwrap();

    for _ in 0..5 {
        let resp = client
            .get(format!("http://localhost:{port}/whoami"))
            .header("Host", "ferric-affinity-cookie")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert!(
            resp.headers().get(reqwest::header::SET_COOKIE).is_none(),
            "Set-Cookie should not be here (cookie is already there)"
        );
        let body = resp.text().await.unwrap();
        assert_eq!(body, body1);
    }
}

#[tokio::test]
async fn test_affinity_header() {
    e2e::common::ensure_crypto_provider();

    let mut config_file = e2e::common::create_temp_file();

    let network = "e2e-test-affinity-header";

    let _backend1 = create_backend_container(network, "backend-1", Some("A"))
        .await
        .unwrap();
    let _backend2 = create_backend_container(network, "backend-2", Some("B"))
        .await
        .unwrap();

    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  proxy {
    upstream "http://backend-1:3000"
    upstream "http://backend-2:3000"
    affinity header {
      name "X-Sticky"
    }
  }
}
"#,
        )
        .unwrap();

    let ferric = create_ferric_container(network, config_file.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    let client = reqwest::Client::new();
    let url = format!("http://localhost:{port}/whoami");

    let mut responses_user1 = Vec::new();
    for _ in 0..5 {
        let resp = client
            .get(&url)
            .header("X-Sticky", "user-1")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        responses_user1.push(resp.text().await.unwrap());
    }
    let first1 = &responses_user1[0];
    assert!(["A", "B"].contains(&first1.as_str()), "{first1}");
    for r in &responses_user1 {
        assert_eq!(r, first1, "User-1 should always route to the same backend");
    }

    let mut responses_user2 = Vec::new();
    for _ in 0..5 {
        let resp = client
            .get(&url)
            .header("X-Sticky", "user-2")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        responses_user2.push(resp.text().await.unwrap());
    }
    let first2 = &responses_user2[0];
    assert!(["A", "B"].contains(&first2.as_str()), "{first2}");
    for r in &responses_user2 {
        assert_eq!(r, first2, "User-2 should always route to the same backend");
    }

    ferric.stop().await.unwrap();
}
