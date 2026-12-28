//! Mutual TLS from a Ferron edge to a Ferron backend.
//!
//! `bin/tests/mtls` covers the details without containers. This test checks
//! that the same setup works with the image and across a `SIGHUP`.

use std::path::Path;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    date_time_ymd,
};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    bollard::query_parameters::KillContainerOptionsBuilder,
    core::{ContainerPort, Mount, WaitFor},
    runners::AsyncRunner,
};

const NETWORK: &str = "e2e-test-proxy-mtls";

/// The backend, which trusts the edge at `edge_ip` to name the client.
fn backend_config(edge_ip: std::net::IpAddr) -> String {
    format!(
        r#"
*:443 {{
  tls {{
    provider manual
    cert "/etc/mtls/server.crt"
    key "/etc/mtls/server.key"
    client_auth
    client_auth_ca "/etc/mtls/ca.crt"
  }}
  client_ip_from_header x-forwarded-for {{
    trusted_proxy "{edge_ip}"
  }}
  status 200 {{
    body "cn=<{{{{mtls.cn}}}}> host=<{{{{request.header.host}}}}> ip=<{{{{remote.ip}}}}>"
  }}
}}
"#
    )
}

/// The hostname of the backend: Docker resolves the names of containers.
fn backend_name() -> String {
    format!("e2e-proxy-mtls-backend-{}", std::process::id())
}

fn authority(name: &str) -> (Issuer<'static, KeyPair>, String) {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    let key = KeyPair::generate().unwrap();
    let pem = params.self_signed(&key).unwrap().pem();
    (Issuer::new(params, key), pem)
}

#[derive(Clone, Copy)]
enum Validity {
    Current,
    Expired,
}

/// Writes `<file>.crt` and `<file>.key` with a certificate for `cn`.
fn write_identity(
    dir: &Path,
    file: &str,
    cn: &str,
    issuer: &Issuer<'static, KeyPair>,
    validity: Validity,
) {
    let mut params = CertificateParams::new(vec![backend_name()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, cn);
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    match validity {
        Validity::Current => {}
        Validity::Expired => {
            params.not_before = date_time_ymd(2020, 1, 1);
            params.not_after = date_time_ymd(2021, 1, 1);
        }
    }
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, issuer).unwrap();
    e2e::common::write_file(dir.join(format!("{file}.crt")), cert.pem().as_bytes()).unwrap();
    e2e::common::write_file(
        dir.join(format!("{file}.key")),
        key.serialize_pem().as_bytes(),
    )
    .unwrap();
}

/// A host on the edge that uses the client certificate `file`, if any.
fn edge_host(host: &str, file: Option<&str>) -> String {
    let credentials = file.map_or_else(String::new, |file| {
        format!("cert \"/etc/mtls/{file}.crt\"\n key \"/etc/mtls/{file}.key\"")
    });
    format!(
        r#"
{host}:80 {{
  proxy {{
    ca "/etc/mtls/ca.crt"
    circuit_breaker false
    upstream "https://{backend}:443" {{
      {credentials}
    }}
  }}
}}
"#,
        backend = backend_name(),
    )
}

async fn start_ferron(
    dir: &Path,
    config_file_name: &str,
    container_name: String,
) -> ContainerAsync<GenericImage> {
    e2e::common::build_ferron_image()
        .await
        .unwrap()
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::message_on_stdout(" server listening on "))
        .with_network(NETWORK)
        .with_container_name(container_name)
        .with_mount(Mount::bind_mount(
            dir.join(config_file_name).to_string_lossy(),
            "/etc/ferron.conf",
        ))
        .with_mount(Mount::bind_mount(dir.to_string_lossy(), "/etc/mtls"))
        .start()
        .await
        .unwrap()
}

#[tokio::test]
async fn test_proxy_mtls_to_ferron_backend() {
    e2e::common::ensure_crypto_provider();

    let dir = e2e::common::create_temp_dir();
    let dir = dir.path();
    let (ca, ca_pem) = authority("backend-ca");
    let (other_ca, _) = authority("other-ca");
    e2e::common::write_file(dir.join("ca.crt"), ca_pem.as_bytes()).unwrap();
    write_identity(dir, "server", "server", &ca, Validity::Current);
    write_identity(dir, "edge", "edge", &ca, Validity::Current);
    write_identity(dir, "other", "edge", &other_ca, Validity::Current);
    write_identity(dir, "expired", "edge", &ca, Validity::Expired);
    let edge_config = [
        edge_host("valid.test", Some("edge")),
        edge_host("none.test", None),
        edge_host("other.test", Some("other")),
        edge_host("expired.test", Some("expired")),
        "client.test:80 {\n status 200 {\n body \"ip=<{{remote.ip}}>\"\n }\n}\n".to_string(),
    ]
    .concat();
    e2e::common::write_file(dir.join("edge.conf"), edge_config.as_bytes()).unwrap();

    let edge_name = format!("e2e-proxy-mtls-edge-{}", std::process::id());
    let edge = start_ferron(dir, "edge.conf", edge_name).await;
    let backend_config = backend_config(edge.get_bridge_ip_address().await.unwrap());
    e2e::common::write_file(dir.join("backend.conf"), backend_config.as_bytes()).unwrap();
    let backend = start_ferron(dir, "backend.conf", backend_name()).await;
    let port = edge
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();
    let get = async |host: &str| {
        let response = client
            .get(format!("http://127.0.0.1:{port}/"))
            .header("host", host)
            .send()
            .await
            .unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    };

    let client_ip = get("client.test").await.1;
    // The hosts take turns, so that a pooled connection of one would be there
    // for the next.
    for _ in 0..3 {
        let (status, body) = get("valid.test").await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body, format!("cn=<edge> host=<valid.test> {client_ip}"));
        for host in ["none.test", "other.test", "expired.test"] {
            assert_eq!(get(host).await.0, 502, "{host}");
        }
    }

    // Rotation: new files in the same place, then a reload.
    write_identity(dir, "edge", "edge-2", &ca, Validity::Current);
    assert!(get("valid.test").await.1.starts_with("cn=<edge>"));
    testcontainers::bollard::Docker::connect_with_local_defaults()
        .unwrap()
        .kill_container(
            edge.id(),
            Some(KillContainerOptionsBuilder::new().signal("SIGHUP").build()),
        )
        .await
        .unwrap();
    e2e::common::poll_until(async || {
        let (status, body) = get("valid.test").await;
        assert_eq!(status, 200, "{body}");
        body.starts_with("cn=<edge-2>").then_some(())
    })
    .await
    .expect("Ferron still uses the old client certificate");
    for _ in 0..3 {
        let (status, body) = get("valid.test").await;
        assert_eq!(status, 200, "{body}");
        assert!(body.starts_with("cn=<edge-2>"), "{body}");
    }

    edge.stop().await.unwrap();
    backend.stop().await.unwrap();
}
