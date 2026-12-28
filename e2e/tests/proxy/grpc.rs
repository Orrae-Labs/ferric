use std::{io::Write, path::Path};

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

#[expect(unreachable_pub, reason = "prost generates public items")]
mod hello {
    include!(concat!(env!("OUT_DIR"), "/helloworld.rs"));
}

async fn create_backend_grpc_container(
    network: &str,
    cert_dir: &Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let backend_grpc_image: GenericImage = e2e::common::build_backend_grpc_image().await?;
    backend_grpc_image
        .with_exposed_port(ContainerPort::Tcp(50051))
        .with_wait_for(WaitFor::message_on_stdout("gRPC listening on"))
        .with_network(network)
        .with_hostname("backend")
        .with_mount(Mount::bind_mount(
            cert_dir.to_string_lossy().to_string(),
            "/etc/certs",
        ))
        .start()
        .await
}

async fn create_ferron_container(
    network: &str,
    config_file: &Path,
    cert_dir: &Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferron_image: GenericImage = e2e::common::build_ferron_image().await?;
    ferron_image
        .with_exposed_port(ContainerPort::Tcp(443))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/%")
                .with_port(ContainerPort::Tcp(443))
                .with_tls()
                .with_client(
                    reqwest::Client::builder()
                        .danger_accept_invalid_certs(true)
                        .danger_accept_invalid_hostnames(true)
                        .build()
                        .map_err(TestcontainersError::other)?,
                )
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname("ferron")
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy().to_string(),
            "/etc/ferron.conf",
        ))
        .with_mount(Mount::bind_mount(
            cert_dir.to_string_lossy().to_string(),
            "/etc/certs",
        ))
        .start()
        .await
}

struct GRpcRProxyTestContext {
    _backend: ContainerAsync<GenericImage>,
    _ferron: ContainerAsync<GenericImage>,
    ferron_port: u16,
    _cert_dir: tempfile::TempDir,
    _config_file: tempfile::NamedTempFile,
}

impl GRpcRProxyTestContext {
    async fn new(test_name: &str, config_content: &[u8]) -> Self {
        let cert_dir = e2e::common::create_temp_dir();
        let mut config_file = e2e::common::create_temp_file();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(cert_dir.path().join("server.crt"), cert.cert.pem()).unwrap();
        std::fs::write(
            cert_dir.path().join("server.key"),
            cert.signing_key.serialize_pem(),
        )
        .unwrap();

        let network = format!("e2e-test-grpc-rproxy-{test_name}");

        let backend = create_backend_grpc_container(&network, cert_dir.path())
            .await
            .unwrap();

        config_file.as_file_mut().write_all(config_content).unwrap();

        let ferron = create_ferron_container(&network, config_file.path(), cert_dir.path())
            .await
            .unwrap();

        let ferron_port = ferron
            .get_host_port_ipv4(ContainerPort::Tcp(443))
            .await
            .unwrap();

        Self {
            _backend: backend,
            _ferron: ferron,
            ferron_port,
            _cert_dir: cert_dir,
            _config_file: config_file,
        }
    }
}

async fn call_say_hello(
    host: String,
    port: u16,
    name: String,
) -> Result<String, Box<dyn std::error::Error>> {
    use prost::Message;

    let request_msg = hello::HelloRequest { name };
    let mut request_bytes = Vec::new();
    request_msg.encode(&mut request_bytes)?;

    // gRPC message format: compression flag (1 byte) + length (4 bytes) + data
    let mut grpc_message = Vec::with_capacity(5 + request_bytes.len());
    grpc_message.push(0); // no compression
    grpc_message.extend_from_slice(&u32::try_from(request_bytes.len())?.to_be_bytes());
    grpc_message.extend_from_slice(&request_bytes);

    let response = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .build()?
        .post(format!("https://{host}:{port}/helloworld.Greeter/SayHello"))
        .header("Content-Type", "application/grpc")
        .body(grpc_message)
        .send()
        .await?;

    let status = response.status();
    if !status.is_success() {
        return Err(format!("gRPC request failed with status: {status}").into());
    }

    let body_bytes = response.bytes().await?;

    let Some(([compressed, length @ ..], message_bytes)) = body_bytes.split_first_chunk::<5>()
    else {
        return Err(format!("no gRPC message in {body_bytes:?}").into());
    };
    if *compressed != 0 || usize::try_from(u32::from_be_bytes(*length))? != message_bytes.len() {
        return Err(format!("not exactly one uncompressed message: {body_bytes:?}").into());
    }
    let response_msg = hello::HelloReply::decode(message_bytes)?;

    Ok(response_msg.message)
}

#[tokio::test]
async fn test_grpc_reverse_proxy_basic() {
    e2e::common::ensure_crypto_provider();

    let config = br#"
{
  http {
    protocols "h1" "h2"
  }
}

*:443 {
  tls {
    provider manual
    cert "/etc/certs/server.crt"
    key "/etc/certs/server.key"
  }
  proxy "http://backend:50051/" {
    http2_only true
  }
}
"#;

    let ctx = GRpcRProxyTestContext::new("basic", config).await;

    let response = call_say_hello(
        "localhost".to_string(),
        ctx.ferron_port,
        "Ferron".to_string(),
    )
    .await
    .expect("Failed to call SayHello");

    assert_eq!(response, "Hello Ferron");
}

#[tokio::test]
async fn test_grpc_multiple_requests() {
    e2e::common::ensure_crypto_provider();

    let config = br#"
{
  http {
    protocols "h1" "h2"
  }
}

*:443 {
  tls {
    provider manual
    cert "/etc/certs/server.crt"
    key "/etc/certs/server.key"
  }
  proxy "http://backend:50051/" {
    http2_only true
  }
}
"#;

    let ctx = GRpcRProxyTestContext::new("multi-request", config).await;

    for i in 0..5 {
        let name = format!("User{i}");
        let response = call_say_hello("localhost".to_string(), ctx.ferron_port, name.clone())
            .await
            .unwrap_or_else(|e| panic!("Request {i} failed: {e}"));

        assert_eq!(response, format!("Hello {name}"));
    }
}
