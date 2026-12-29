use std::io::Write;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor},
    runners::AsyncRunner,
};

async fn create_backend_container(
    network: &str,
    hostname: &str,
    backend_name: &str,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let backend_image = e2e::common::build_backend_image().await?;
    backend_image
        .with_exposed_port(ContainerPort::Tcp(3000))
        .with_wait_for(WaitFor::Http(Box::new(
            testcontainers::core::wait::HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(3000))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname(hostname)
        .with_env_var("BACKEND_NAME", backend_name)
        .start()
        .await
}

async fn create_bind9_container(
    network: &str,
    bind9_config_file: &std::path::Path,
    zones_dir: &std::path::Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let bind9_image = e2e::common::build_bind9_image().await?;
    bind9_image
        .with_exposed_port(ContainerPort::Tcp(53))
        .with_exposed_port(ContainerPort::Udp(53))
        .with_network(network)
        .with_hostname("bind9")
        .with_mount(Mount::bind_mount(
            bind9_config_file.to_string_lossy(),
            "/etc/bind/named.conf.tmpl",
        ))
        .with_mount(Mount::bind_mount(
            zones_dir.to_string_lossy(),
            "/etc/bind/zones",
        ))
        .start()
        .await
}

async fn create_ferric_container(
    network: &str,
    config_file: &std::path::Path,
    resolv_conf: &std::path::Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferric_image = e2e::common::build_ferric_image().await?;
    ferric_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::Http(Box::new(
            testcontainers::core::wait::HttpWaitStrategy::new("/%")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname("ferric")
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy(),
            "/etc/ferric.conf",
        ))
        .with_mount(Mount::bind_mount(
            resolv_conf.to_string_lossy(),
            "/etc/resolv.conf",
        ))
        .start()
        .await
}

fn named_conf(zone: &str) -> String {
    let tsig_key_name = "ferric-test-key";
    let tsig_key_secret = "c2VjcmV0c2FsdDEyMzQ1Njc4"; // "secretsalt12345678" in base64

    format!(
        r#"key "{tsig_key_name}" {{
    algorithm HMAC-SHA256;
    secret "{tsig_key_secret}";
}};

options {{
    directory "/var/lib/bind";
    allow-query {{ any; }};
    dnssec-validation no;
}};

zone "{zone}" {{
    type primary;
    file "/etc/bind/zones/db.{zone}";
    allow-update {{ key "{tsig_key_name}"; }};
}};

zone "." {{
    type forward;
    {{{{FORWARDERS}}}}
    forward only;
}};"#
    )
}

async fn assert_requests_reach(client: &reqwest::Client, port: u16, backend_name: &str) {
    for request_index in 0..10 {
        let response = client
            .get(format!("http://localhost:{port}/whoami"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            reqwest::StatusCode::OK,
            "request {request_index} failed"
        );
        assert_eq!(
            response.text().await.unwrap().trim(),
            backend_name,
            "request {request_index} reached the wrong backend"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

#[tokio::test]
async fn test_proxy_srv_resolution() {
    e2e::common::ensure_crypto_provider();

    let zones_dir = e2e::common::create_temp_dir();
    let mut bind9_config = e2e::common::create_temp_file();
    let mut ferric_config = e2e::common::create_temp_file();
    let mut resolv_conf = e2e::common::create_temp_file();

    let network = "e2e-test-proxy-srv";

    let backend = create_backend_container(network, "backend", "srv-backend")
        .await
        .unwrap();
    let backend_ip = backend.get_bridge_ip_address().await.unwrap();

    let named_conf = named_conf("backend.test");

    bind9_config
        .as_file_mut()
        .write_all(named_conf.as_bytes())
        .unwrap();

    let zone_file = format!(
        r"$TTL 300
@   IN  SOA bind9. admin.backend.test. (
            2024051901  ; serial
            3600        ; refresh
            1800        ; retry
            604800      ; expire
            300         ; minimum
            )

    IN  NS  bind9.

_http._tcp.backend.test. IN SRV 10 60 3000 backend.backend.test.
backend.backend.test. IN A {backend_ip}
"
    );

    std::fs::write(
        zones_dir.path().join("db.backend.test"),
        zone_file.as_bytes(),
    )
    .unwrap();

    let bind9 = create_bind9_container(network, bind9_config.path(), zones_dir.path())
        .await
        .unwrap();

    resolv_conf
        .as_file_mut()
        .write_all(
            format!(
                "nameserver {}\n",
                bind9.get_bridge_ip_address().await.unwrap()
            )
            .as_bytes(),
        )
        .unwrap();

    ferric_config
        .as_file_mut()
        .write_all(
            br"
*:80 {
  proxy {
    srv _http._tcp.backend.test
  }
}
",
        )
        .unwrap();

    let ferric = create_ferric_container(network, ferric_config.path(), resolv_conf.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    assert!(
        super::poll_for_backend(&client, port, "srv-backend").await,
        "Failed to proxy request via SRV resolution"
    );

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_proxy_srv_priority_selection() {
    e2e::common::ensure_crypto_provider();

    let zones_dir = e2e::common::create_temp_dir();
    let mut bind9_config = e2e::common::create_temp_file();
    let mut ferric_config = e2e::common::create_temp_file();
    let mut resolv_conf = e2e::common::create_temp_file();

    let network = "e2e-test-proxy-srv-priority";

    let high_priority = create_backend_container(network, "backend-high", "priority-high")
        .await
        .unwrap();
    let high_priority_ip = high_priority.get_bridge_ip_address().await.unwrap();

    let low_priority = create_backend_container(network, "backend-low", "priority-low")
        .await
        .unwrap();
    let low_priority_ip = low_priority.get_bridge_ip_address().await.unwrap();

    let named_conf = named_conf("priority.test");

    bind9_config
        .as_file_mut()
        .write_all(named_conf.as_bytes())
        .unwrap();

    // SRV record with priority 10 (higher priority = lower number)
    // and priority 20 (lower priority = higher number)
    let zone_file = format!(
        r"$TTL 300
@   IN  SOA bind9. admin.priority.test. (
            2024051901  ; serial
            3600        ; refresh
            1800        ; retry
            604800      ; expire
            300         ; minimum
            )

    IN  NS  bind9.

_http._tcp.priority.test. IN SRV 10 60 3000 backend-high.priority.test.
_http._tcp.priority.test. IN SRV 20 60 3000 backend-low.priority.test.
backend-high.priority.test. IN A {high_priority_ip}
backend-low.priority.test. IN A {low_priority_ip}
"
    );

    std::fs::write(
        zones_dir.path().join("db.priority.test"),
        zone_file.as_bytes(),
    )
    .unwrap();

    let bind9 = create_bind9_container(network, bind9_config.path(), zones_dir.path())
        .await
        .unwrap();

    resolv_conf
        .as_file_mut()
        .write_all(
            format!(
                "nameserver {}\n",
                bind9.get_bridge_ip_address().await.unwrap()
            )
            .as_bytes(),
        )
        .unwrap();

    ferric_config
        .as_file_mut()
        .write_all(
            br"
*:80 {
  proxy {
    srv _http._tcp.priority.test
  }
}
",
        )
        .unwrap();

    let ferric = create_ferric_container(network, ferric_config.path(), resolv_conf.path())
        .await
        .unwrap();

    let port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    assert_requests_reach(&client, port, "priority-high").await;

    ferric.stop().await.unwrap();
}
