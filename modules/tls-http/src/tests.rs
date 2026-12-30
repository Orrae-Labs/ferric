//! On-demand requests through the provider, as the HTTP server makes them.

use std::sync::Arc;
use std::time::Duration;

use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationHostFilters,
    ServerConfigurationValue,
};
use ferric_core::providers::Provider;
use ferric_tls::{TlsContext, TlsResolver};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::{TlsHttpProvider, TlsHttpState};

type Requests = Arc<parking_lot::Mutex<Vec<String>>>;

/// Answers every request with a certificate and records its path, up to the
/// domain. Paths that contain `deny` are refused.
async fn serve(listener: tokio::net::TcpListener, requests: Requests) -> std::io::Result<()> {
    let key = rcgen::KeyPair::generate().map_err(std::io::Error::other)?;
    let certificate = rcgen::CertificateParams::default()
        .self_signed(&key)
        .map_err(std::io::Error::other)?;
    let body = serde_json::json!({
        "private_key": key.serialize_pem(),
        "certificate": certificate.pem(),
    })
    .to_string();
    loop {
        let (mut stream, _) = listener.accept().await?;
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await?);
        }
        let request = String::from_utf8_lossy(&request).into_owned();
        let path = request
            .split(['?', ' '])
            .nth(1)
            .unwrap_or_default()
            .to_string();
        let status = if path.contains("deny") {
            "403 Forbidden"
        } else {
            "200 OK"
        };
        requests.lock().push(path);
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await?;
    }
}

struct Fixture {
    runtime: tokio::runtime::Runtime,
    provider: TlsHttpProvider,
    address: std::net::SocketAddr,
    requests: Requests,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
        let address = listener.local_addr()?;
        let requests = Requests::default();
        runtime.spawn(serve(listener, requests.clone()));
        let state = Arc::new(TlsHttpState::new());
        runtime.spawn(crate::fetch::run_tls_http_background_task(
            state.on_demand_rx.clone(),
            state.event_sink.clone(),
        ));
        Ok(Self {
            runtime,
            provider: TlsHttpProvider { state },
            address,
            requests,
        })
    }

    /// Loads the TLS block of `host`, whose endpoints are under `/<name>/`.
    fn load(
        &self,
        host: &str,
        port: u16,
        name: &str,
    ) -> Result<Arc<dyn TlsResolver>, Box<dyn std::error::Error>> {
        let entry = |value| {
            vec![ServerConfigurationDirectiveEntry {
                args: vec![value],
                children: None,
                span: None,
            }]
        };
        let url = |kind: &str| {
            let url = format!("http://{}/{name}/{kind}", self.address);
            entry(ServerConfigurationValue::String(url, None))
        };
        let mut ctx = TlsContext {
            config: ServerConfigurationBlock {
                directives: Arc::new(
                    [
                        ("url".to_string(), url("cert")),
                        ("on_demand_ask".to_string(), url("ask")),
                        (
                            "on_demand".to_string(),
                            entry(ServerConfigurationValue::Boolean(true, None)),
                        ),
                    ]
                    .into_iter()
                    .collect(),
                ),
                ..Default::default()
            },
            alpn: None,
            domain: ServerConfigurationHostFilters {
                ip: None,
                host: Some(host.to_string()),
            },
            port,
            resolver: None,
            registry: ferric_core::registry::RegistryBuilder::new().build(),
        };
        self.provider.execute(&mut ctx)?;
        ctx.resolver.ok_or_else(|| "no resolver".into())
    }

    /// Whether a handshake for `sni` gets a certificate.
    fn handshake(
        resolver: &dyn TlsResolver,
        sni: &str,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let client_config = ferric_tls::builder::client_config_builder()?
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let mut client =
            rustls::ClientConnection::new(Arc::new(client_config), sni.to_string().try_into()?)?;
        let mut client_hello = Vec::new();
        client.write_tls(&mut client_hello)?;
        let mut server = rustls::ServerConnection::new(resolver.get_tls_config())?;
        server.read_tls(&mut client_hello.as_slice())?;
        Ok(server.process_new_packets().is_ok())
    }

    /// Lets the background task work until `condition` holds. Returns whether
    /// it did within 5 seconds.
    fn eventually(&self, condition: impl Fn() -> bool) -> bool {
        self.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                while !condition() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_ok()
        })
    }

    /// Lets the background task work until `count` more requests arrived, and
    /// returns their paths. The last response may not be handled yet.
    fn next_requests(&self, count: usize) -> Vec<String> {
        let _all_arrived = self.eventually(|| self.requests.lock().len() >= count);
        // Time for requests that should not be.
        self.runtime
            .block_on(async { tokio::time::sleep(Duration::from_millis(100)).await });
        std::mem::take(&mut *self.requests.lock())
    }
}

// Requirement: each hostname uses the approval and certificate endpoints of
// the host that its handshake reached, and a certificate serves only that host.
#[test]
fn each_host_uses_its_own_endpoints() {
    let fixture = Fixture::new().unwrap();
    let open = fixture.load("*.example.com", 443, "open").unwrap();
    let strict = fixture.load("a.example.com", 443, "deny").unwrap();
    let other_port = fixture.load("*.example.com", 8443, "other").unwrap();

    assert!(!Fixture::handshake(&*strict, "a.example.com").unwrap());
    assert_eq!(fixture.next_requests(1), ["/deny/ask"]);
    assert!(!Fixture::handshake(&*strict, "a.example.com").unwrap());

    assert!(!Fixture::handshake(&*open, "b.example.com").unwrap());
    assert_eq!(fixture.next_requests(2), ["/open/ask", "/open/cert"]);
    assert!(fixture.eventually(|| Fixture::handshake(&*open, "b.example.com").unwrap()));

    assert!(!Fixture::handshake(&*other_port, "b.example.com").unwrap());
    assert_eq!(fixture.next_requests(2), ["/other/ask", "/other/cert"]);
}

// Requirement: after a reload, a host with changed endpoints uses only the new
// ones, and an unchanged host keeps its certificates.
#[test]
fn a_reload_replaces_changed_endpoints() {
    let fixture = Fixture::new().unwrap();
    let before = fixture.load("*.example.com", 443, "old").unwrap();
    assert!(!Fixture::handshake(&*before, "a.example.com").unwrap());
    assert_eq!(fixture.next_requests(2), ["/old/ask", "/old/cert"]);
    assert!(fixture.eventually(|| Fixture::handshake(&*before, "a.example.com").unwrap()));

    let unchanged = fixture.load("*.example.com", 443, "old").unwrap();
    assert!(Fixture::handshake(&*unchanged, "a.example.com").unwrap());

    let changed = fixture.load("*.example.com", 443, "deny").unwrap();
    for sni in ["a.example.com", "b.example.com"] {
        assert!(!Fixture::handshake(&*changed, sni).unwrap());
        assert_eq!(fixture.next_requests(1), ["/deny/ask"]);
        assert!(!Fixture::handshake(&*changed, sni).unwrap());
    }
}

// Requirement: the OCSP response of a fetched certificate is fetched at once,
// not after the next handshake.
#[test]
fn a_fetched_certificate_is_queued_for_ocsp() {
    let fixture = Fixture::new().unwrap();
    let resolver = fixture.load("*.example.com", 443, "ocsp").unwrap();
    assert!(!Fixture::handshake(&*resolver, "ocsp.example.com").unwrap());
    assert_eq!(fixture.next_requests(2), ["/ocsp/ask", "/ocsp/cert"]);

    let ocsp = ferric_ocsp::take_ocsp_startup_state().unwrap();
    assert!(fixture.eventually(|| {
        ocsp.host_map
            .read()
            .values()
            .any(|host| host == "ocsp.example.com")
    }));
}

// Requirement: a failed handshake of an on-demand host can say why its hostname
// has no certificate.
#[test]
fn a_refused_hostname_has_a_background_error() {
    let fixture = Fixture::new().unwrap();
    let resolver = fixture.load("*.example.com", 443, "deny").unwrap();
    assert!(!Fixture::handshake(&*resolver, "a.example.com").unwrap());
    assert!(fixture.eventually(|| {
        resolver
            .get_tls_background_error(Some("a.example.com"))
            .is_some_and(|error| error.contains("refused"))
    }));
    assert_eq!(
        resolver.get_tls_background_error(Some("b.example.com")),
        None
    );
}

/// Keeps the hosts of the expiry metrics.
#[derive(Default)]
struct ReportedHosts(parking_lot::Mutex<Vec<String>>);

impl ferric_observability::EventSink for ReportedHosts {
    fn emit(&self, event: ferric_observability::Event) {
        if let ferric_observability::Event::Metric(metric) = event
            && metric.name == ferric_tls::observability::METRIC_NAME
        {
            self.0.lock().push(format!("{:?}", metric.attributes));
        }
    }
}

// Requirement: a certificate that a host kept over a reload is reported to the
// sinks of the new configuration, which do not know it.
#[test]
fn a_kept_certificate_is_reported_after_a_reload() {
    let fixture = Fixture::new().unwrap();
    let resolver = fixture.load("*.example.com", 443, "kept").unwrap();
    assert!(!Fixture::handshake(&*resolver, "a.example.com").unwrap());
    assert!(fixture.eventually(|| Fixture::handshake(&*resolver, "a.example.com").unwrap()));

    let state = &fixture.provider.state;
    for (name, count) in [("kept", 1), ("changed", 0)] {
        state.loaded_hosts.lock().clear();
        let _reloaded = fixture.load("*.example.com", 443, name).unwrap();
        let reported = Arc::new(ReportedHosts::default());
        state.report_kept_certificates(&Arc::new(ferric_observability::CompositeEventSink::new(
            vec![reported.clone()],
        )));
        assert_eq!(reported.0.lock().len(), count, "{name}");
    }
}
