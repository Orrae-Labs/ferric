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
        .with_exposed_port(ContainerPort::Tcp(8889)) // Prometheus endpoint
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

async fn assert_metrics_have_dns_status(
    client: &reqwest::Client,
    ferric: &ContainerAsync<GenericImage>,
    dns_status: &str,
) {
    let metrics_port = ferric
        .get_host_port_ipv4(ContainerPort::Tcp(8889))
        .await
        .unwrap();
    let label = format!("ferric_proxy_dns_status=\"{dns_status}\"");
    let mut metrics = String::new();
    let labelled = e2e::common::poll_until(async || {
        metrics = client
            .get(format!("http://localhost:{metrics_port}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        metrics.contains("ferric_proxy_dns_status=").then_some(())
    })
    .await;
    assert!(
        labelled.is_ok() && metrics.contains(&label),
        "no metric has {label}:\n{metrics}"
    );
}

const NAMED_CONF: &[u8] = br#"
options {
    directory "/var/lib/bind";
    allow-query { any; };
    dnssec-validation no;
};

zone "dns.test" {
    type primary;
    file "/etc/bind/zones/db.dns.test";
};

zone "." {
    type forward;
    {{FORWARDERS}}
    forward only;
};"#;

/// Proxies to a hostname that BIND resolves and requires that the proxy metrics report
/// `dns_status` for it.
async fn assert_dns_status(mode: &str, upstream_options: &str, dns_status: &str) {
    e2e::common::ensure_crypto_provider();

    let zones_dir = e2e::common::create_temp_dir();
    let mut bind9_config = e2e::common::create_temp_file();
    let mut ferric_config = e2e::common::create_temp_file();
    let mut resolv_conf = e2e::common::create_temp_file();

    let network = &format!("e2e-test-proxy-{mode}");

    let backend = create_backend_container(network, "backend", "dns-backend")
        .await
        .unwrap();
    let backend_ip = backend.get_bridge_ip_address().await.unwrap();

    bind9_config.as_file_mut().write_all(NAMED_CONF).unwrap();

    let zone_file = format!(
        r"$TTL 300
@   IN  SOA bind9. admin.dns.test. (
            2024051901  ; serial
            3600        ; refresh
            1800        ; retry
            604800      ; expire
            300         ; minimum
            )

    IN  NS  bind9.

backend.dns.test. IN A {backend_ip}
"
    );

    std::fs::write(zones_dir.path().join("db.dns.test"), zone_file.as_bytes()).unwrap();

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
            format!(
                r#"
*:80 {{
  observability {{
    provider prometheus
    endpoint_listen "0.0.0.0:8889"
  }}
  proxy {{
    upstream http://backend.dns.test:3000 {{
      {upstream_options}
    }}
  }}
}}
"#
            )
            .as_bytes(),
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
        super::poll_for_backend(&client, port, "dns-backend").await,
        "Failed to proxy a request to a hostname"
    );

    assert_metrics_have_dns_status(&client, &ferric, dns_status).await;

    ferric.stop().await.unwrap();
}

#[tokio::test]
async fn test_proxy_strict_dns_resolution() {
    assert_dns_status("strict-dns", "", "resolved").await;
}

#[tokio::test]
async fn test_proxy_strict_dns_logical_dns_opt_out() {
    assert_dns_status("logical-dns", "logical_dns", "logical_dns").await;
}
