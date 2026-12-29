use std::io::Write;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor},
    runners::AsyncRunner,
};

async fn create_ferric_container_proxy(
    network: &str,
    hostname: &str,
    config_file: &std::path::Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferric_image = e2e::common::build_ferric_image().await?;
    ferric_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::message_on_stdout("HTTP server listening on"))
        .with_network(network)
        .with_hostname(hostname)
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy(),
            "/etc/ferric.conf",
        ))
        .start()
        .await
}

async fn request_from(port: u16, client_ip: &str) -> String {
    let request = format!(
        "PROXY TCP4 {client_ip} 127.0.0.1 12345 80\r\n\
         GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    e2e::common::raw_exchange(port, request.as_bytes())
        .await
        .unwrap()
}

#[tokio::test]
async fn test_proxy_header_end_to_end() {
    e2e::common::ensure_crypto_provider();

    let mut config_a = e2e::common::create_temp_file();
    let mut config_b = e2e::common::create_temp_file();

    let network = "e2e-test-proxy-header-e2e";

    // Ferric B: Backend, accepts PROXY protocol, blocks 1.2.3.4
    config_b
        .as_file_mut()
        .write_all(
            br#"{
    http {
        protocol_proxy true
    }
}
*:80 {
    block "1.2.3.4"
    status 200 {
        body "Success from B"
    }
}
"#,
        )
        .unwrap();

    let ferric_b = create_ferric_container_proxy(network, "ferric-b", config_b.path())
        .await
        .unwrap();

    // Ferric A: Proxy, accepts PROXY protocol, sends PROXY protocol v1
    config_a
        .as_file_mut()
        .write_all(
            br#"{
    http {
        protocol_proxy true
    }
}
*:80 {
    proxy "http://ferric-b:80" {
        proxy_header v1
    }
}
"#,
        )
        .unwrap();

    let ferric_a = create_ferric_container_proxy(network, "ferric-a", config_a.path())
        .await
        .unwrap();

    let port_a = ferric_a
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    let blocked = request_from(port_a, "1.2.3.4").await;
    let allowed = request_from(port_a, "1.2.3.5").await;

    // Ferric B only sees the client address that Ferric A sends on in the PROXY header.
    if !blocked.starts_with("HTTP/1.1 403 ") || !allowed.starts_with("HTTP/1.1 200 ") {
        let stdout = e2e::common::stdout_text(&ferric_a).await;
        let stderr = e2e::common::stderr_text(&ferric_a).await;
        println!("--- Ferric A stdout ---\n{stdout}\n--- Ferric A stderr ---\n{stderr}\n---");

        let stdout_b = e2e::common::stdout_text(&ferric_b).await;
        let stderr_b = e2e::common::stderr_text(&ferric_b).await;
        println!("--- Ferric B stdout ---\n{stdout_b}\n--- Ferric B stderr ---\n{stderr_b}\n---");
    }
    assert!(blocked.starts_with("HTTP/1.1 403 "), "{blocked}");
    assert!(allowed.starts_with("HTTP/1.1 200 "), "{allowed}");
    assert!(allowed.contains("Success from B"), "{allowed}");
}
