use std::io::Write;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor},
    runners::AsyncRunner,
};

async fn create_ferron_container_proxy(
    network: &str,
    hostname: &str,
    config_file: &std::path::Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferron_image = e2e::common::build_ferron_image().await?;
    ferron_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::message_on_stdout("HTTP server listening on"))
        .with_network(network)
        .with_hostname(hostname)
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy(),
            "/etc/ferron.conf",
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

    // Ferron B: Backend, accepts PROXY protocol, blocks 1.2.3.4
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

    let ferron_b = create_ferron_container_proxy(network, "ferron-b", config_b.path())
        .await
        .unwrap();

    // Ferron A: Proxy, accepts PROXY protocol, sends PROXY protocol v1
    config_a
        .as_file_mut()
        .write_all(
            br#"{
    http {
        protocol_proxy true
    }
}
*:80 {
    proxy "http://ferron-b:80" {
        proxy_header v1
    }
}
"#,
        )
        .unwrap();

    let ferron_a = create_ferron_container_proxy(network, "ferron-a", config_a.path())
        .await
        .unwrap();

    let port_a = ferron_a
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();

    let blocked = request_from(port_a, "1.2.3.4").await;
    let allowed = request_from(port_a, "1.2.3.5").await;

    // Ferron B only sees the client address that Ferron A sends on in the PROXY header.
    if !blocked.starts_with("HTTP/1.1 403 ") || !allowed.starts_with("HTTP/1.1 200 ") {
        let stdout = e2e::common::stdout_text(&ferron_a).await;
        let stderr = e2e::common::stderr_text(&ferron_a).await;
        println!("--- Ferron A stdout ---\n{stdout}\n--- Ferron A stderr ---\n{stderr}\n---");

        let stdout_b = e2e::common::stdout_text(&ferron_b).await;
        let stderr_b = e2e::common::stderr_text(&ferron_b).await;
        println!("--- Ferron B stdout ---\n{stdout_b}\n--- Ferron B stderr ---\n{stderr_b}\n---");
    }
    assert!(blocked.starts_with("HTTP/1.1 403 "), "{blocked}");
    assert!(allowed.starts_with("HTTP/1.1 200 "), "{allowed}");
    assert!(allowed.contains("Success from B"), "{allowed}");
}
