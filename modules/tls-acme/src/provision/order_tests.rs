//! Renewal checks and orders against an ACME server on the loopback interface.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ferric_observability::CompositeEventSink;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod merkle_tree;

use super::*;
use crate::cache::tests::test_config;
use crate::config::CertKeySpec;

/// A request that the ACME server got, with the payload of its JWS, if any.
#[derive(Clone, Debug)]
struct Received {
    path: String,
    accept: Option<String>,
    payload: Value,
}

struct Answer {
    status: u16,
    /// A string is sent as it is.
    body: Value,
}

/// Answers requests other than those for the directory and a nonce. `SERVER_URL`
/// in the body becomes the URL of the server.
type Respond = dyn Fn(&Received) -> Answer + Send + Sync;

/// Keeps the summary and the message of every log event.
#[derive(Default)]
pub(super) struct LogRecorder(parking_lot::Mutex<Vec<(String, String)>>);

impl ferric_observability::EventSink for LogRecorder {
    fn emit(&self, event: ferric_observability::Event) {
        match event {
            ferric_observability::Event::Log(log) => {
                self.0.lock().push((log.summary.to_string(), log.message));
            }
            ferric_observability::Event::Access(_)
            | ferric_observability::Event::Metric(_)
            | ferric_observability::Event::Trace(_) => {}
        }
    }
}

impl LogRecorder {
    pub(super) fn event_sink(self: &Arc<Self>) -> Arc<CompositeEventSink> {
        Arc::new(CompositeEventSink::new(vec![self.clone()]))
    }

    /// The messages of the events with this summary.
    pub(super) fn messages(&self, summary: &str) -> Vec<String> {
        let events = self.0.lock().clone();
        events
            .into_iter()
            .filter(|(event_summary, _)| event_summary == summary)
            .map(|(_, message)| message)
            .collect()
    }
}

struct AcmeServer {
    url: String,
    received: Arc<parking_lot::Mutex<Vec<Received>>>,
}

impl AcmeServer {
    async fn start(respond: Box<Respond>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let received = Arc::default();
        tokio::spawn(serve(
            listener,
            None,
            url.clone(),
            respond,
            Arc::clone(&received),
        ));
        Self { url, received }
    }

    /// Like [`Self::start`], over TLS with a certificate that no one trusts. It is
    /// an ML-DSA one, like those of the `local` provider.
    async fn start_tls(respond: Box<Respond>) -> Self {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let tls = ferric_tls::builder::server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let received = Arc::default();
        tokio::spawn(serve(
            listener,
            Some(tokio_rustls::TlsAcceptor::from(Arc::new(tls))),
            url.clone(),
            respond,
            Arc::clone(&received),
        ));
        Self { url, received }
    }

    /// The requests for `path` and the paths below it.
    fn requests(&self, path: &str) -> Vec<Received> {
        let mut requests = self.received.lock().clone();
        requests.retain(|request| request.path.starts_with(path));
        requests
    }

    /// A configuration with an account on this server.
    async fn config(&self) -> AcmeConfig {
        let mut config = test_config(&["example.com"], CertKeySpec::default());
        let directory = format!("{}/directory", self.url);
        config.provider_list.write().await.primary.directory = directory.clone();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let credentials = json!({
            "id": format!("{}/account/1", self.url),
            "key_pkcs8": URL_SAFE_NO_PAD.encode(key.serialize_der()),
            "directory": directory,
        });
        config
            .account_cache
            .set(
                &get_account_cache_key(&[], &directory),
                credentials.to_string().into_bytes(),
            )
            .await
            .unwrap();
        config.directory = directory;
        config
    }
}

trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for S {}

async fn serve(
    listener: tokio::net::TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    url: String,
    respond: Box<Respond>,
    received: Arc<parking_lot::Mutex<Vec<Received>>>,
) {
    let directory = json!({
        "newNonce": format!("{url}/nonce"),
        "newAccount": format!("{url}/account"),
        "newOrder": format!("{url}/order"),
        "renewalInfo": format!("{url}/renewal"),
    });
    while let Ok((stream, _)) = listener.accept().await {
        let mut stream: Box<dyn Stream> = match &tls {
            Some(tls) => match tls.accept(stream).await {
                Ok(stream) => Box::new(stream),
                Err(_) => continue,
            },
            None => Box::new(stream),
        };
        let Some(request) = read_request(&mut stream).await else {
            continue;
        };
        received.lock().push(request.clone());
        let answer = match request.path.as_str() {
            "/directory" => Answer {
                status: 200,
                body: directory.clone(),
            },
            "/nonce" => Answer {
                status: 200,
                body: Value::Null,
            },
            _ => respond(&request),
        };
        let body = if request.path == "/nonce" {
            String::new()
        } else {
            let body = answer
                .body
                .as_str()
                .map_or_else(|| answer.body.to_string(), ToString::to_string);
            body.replace("SERVER_URL", &url)
        };
        let response = format!(
            "HTTP/1.1 {} Test\r\nContent-Length: {}\r\nConnection: close\r\n\
             Replay-Nonce: nonce\r\nRetry-After: 21600\r\nLocation: {url}/order/1\r\n\
             Link: </landmark>;rel=\"acme-optional-alternate\"\r\n\r\n{body}",
            answer.status,
            body.len()
        );
        let _client_gone = stream.write_all(response.as_bytes()).await;
        let _client_gone = stream.shutdown().await;
    }
}

async fn read_request(stream: &mut Box<dyn Stream>) -> Option<Received> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.ok()?);
    }
    let head = String::from_utf8(head).ok()?;
    let header = |wanted: &str| {
        head.lines()
            .filter_map(|line| line.split_once(": "))
            .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
            .map(|(_, value)| value.to_string())
    };
    let body_len = header("content-length").map_or(0, |value| value.parse().unwrap());
    let mut body = vec![0; body_len];
    stream.read_exact(&mut body).await.ok()?;
    let payload = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|jws| {
            let payload = URL_SAFE_NO_PAD.decode(jws.get("payload")?.as_str()?).ok()?;
            serde_json::from_slice(&payload).ok()
        })
        .unwrap_or_default();
    Some(Received {
        path: head.split(' ').nth(1)?.to_string(),
        accept: header("accept"),
        payload,
    })
}

/// Caches a certificate that a CA issued `age` ago for `lifetime`. Returns its
/// serial number.
async fn cache_certificate(config: &AcmeConfig, age: Duration, lifetime: Duration) -> Vec<u8> {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(config.domains.clone()).unwrap();
    let serial = vec![1, 2, 3, 4];
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
    params.use_authority_key_identifier_extension = true;
    params.not_before = (std::time::SystemTime::now() - age).into();
    params.not_after = params.not_before + lifetime;
    let certificate = params.signed_by(&key, &issuer).unwrap();
    let cached = CertificateCacheData {
        certificate_chain_pem: certificate.pem(),
        private_key_pem: key.serialize_pem(),
        landmark: None,
    };
    config
        .certificate_cache
        .set(
            &get_certificate_cache_key(config),
            serde_json::to_vec(&cached).unwrap(),
        )
        .await
        .unwrap();
    serial
}

fn event_sink() -> Arc<CompositeEventSink> {
    Arc::new(CompositeEventSink::new(vec![]))
}

const DAY: Duration = Duration::from_hours(24);

// Requirement (RFC 9773 section 4.3): the renewal information is fetched again
// after the time in Retry-After, six hours here, and not in every cycle. An
// error does not lead to more requests.
#[tokio::test]
async fn renewal_information_is_not_fetched_in_every_cycle() {
    for status in [200, 500] {
        let server = AcmeServer::start(Box::new(move |_| Answer {
            status,
            body: json!({"suggestedWindow": {
                "start": "2999-01-01T00:00:00Z",
                "end": "2999-01-02T00:00:00Z",
            }}),
        }))
        .await;
        let mut config = server.config().await;
        cache_certificate(&config, DAY, DAY * 90).await;

        for _cycle in 0..3 {
            let outcome = provision_certificate(&mut config, &event_sink())
                .await
                .unwrap();
            assert_eq!(outcome, ProvisionOutcome::AlreadyValid);
        }
        assert_eq!(server.requests("/renewal").len(), 1);
        assert_eq!(server.requests("/directory").len(), 1);
    }
}

// Requirement (RFC 9773 section 4.3): the renewal information of an expired
// certificate is not fetched, and the certificate is renewed at once, whatever
// the server would say.
#[tokio::test]
async fn an_expired_certificate_is_renewed_without_a_check() {
    let server = AcmeServer::start(Box::new(|_| Answer {
        status: 200,
        body: json!({"suggestedWindow": {
            "start": "2999-01-01T00:00:00Z",
            "end": "2999-01-02T00:00:00Z",
        }}),
    }))
    .await;
    let mut config = server.config().await;
    cache_certificate(&config, DAY * 91, DAY * 90).await;

    // The order fails, because the server does not answer like an ACME server.
    assert!(
        provision_certificate(&mut config, &event_sink())
            .await
            .is_err()
    );
    assert!(server.requests("/renewal").is_empty());
    assert!(!server.requests("/order").is_empty());
}

// Requirement: a failed order is not repeated in the next cycle, but a new
// configuration places its first order at once. A certificate that a peer puts
// into the shared cache is still installed.
#[tokio::test]
async fn a_failed_order_is_not_repeated_in_the_next_cycle() {
    let server = AcmeServer::start(Box::new(|_| Answer {
        status: 500,
        body: Value::Null,
    }))
    .await;
    let mut config = server.config().await;

    assert!(
        provision_certificate(&mut config, &event_sink())
            .await
            .is_err()
    );
    assert_eq!(server.requests("/order").len(), 1);
    for _cycle in 0..3 {
        let outcome = provision_certificate(&mut config, &event_sink())
            .await
            .unwrap();
        assert_eq!(outcome, ProvisionOutcome::Delayed);
    }
    assert_eq!(server.requests("/order").len(), 1);

    let mut new_config = server.config().await;
    assert!(
        provision_certificate(&mut new_config, &event_sink())
            .await
            .is_err()
    );
    assert_eq!(server.requests("/order").len(), 2);

    cache_certificate(&config, DAY, DAY * 90).await;
    let outcome = provision_certificate(&mut config, &event_sink())
        .await
        .unwrap();
    assert_eq!(outcome, ProvisionOutcome::AlreadyValid);
}

/// Renews an expired certificate at a server that answers with `respond`, and
/// returns the predecessors that the orders named. Every order fails.
async fn predecessors_of_renewal(respond: Box<Respond>) -> Vec<Option<String>> {
    let server = AcmeServer::start(respond).await;
    let config = server.config().await;
    let serial = cache_certificate(&config, DAY * 91, DAY * 90).await;
    let configs = tokio::sync::RwLock::new(vec![config]);
    crate::install_cached_certificates(&configs, &event_sink()).await;
    let mut config = configs.into_inner().pop().unwrap();
    assert!(
        provision_certificate(&mut config, &event_sink())
            .await
            .is_err()
    );

    let serial = URL_SAFE_NO_PAD.encode(serial);
    server
        .requests("/order")
        .iter()
        .map(|order| {
            let replaces = order.payload.get("replaces")?.as_str()?;
            // RFC 9773 section 4.1: the key identifier, a dot and the serial.
            Some(replaces.split_once('.')?.1.to_string())
        })
        .inspect(|replaced| assert!(replaced.as_ref().is_none_or(|it| *it == serial)))
        .collect()
}

fn problem(status: u16, name: &str) -> Answer {
    Answer {
        status,
        body: json!({"type": format!("urn:ietf:params:acme:error:{name}")}),
    }
}

// Requirement (RFC 9773 section 5): the order for a renewal names the
// certificate that it replaces. The server may refuse that with alreadyReplaced
// (section 7.4) or when it did not issue the certificate. The renewal then goes
// on without it. Other errors do not lead to a second order.
#[tokio::test]
async fn a_renewal_names_the_certificate_that_it_replaces() {
    let named = Some(URL_SAFE_NO_PAD.encode([1, 2, 3, 4]));
    for (status, name) in [(409, "alreadyReplaced"), (404, "malformed")] {
        let orders = predecessors_of_renewal(Box::new(move |_| problem(status, name))).await;
        assert_eq!(orders, [named.clone(), None], "{name}");
    }
    for (status, name) in [(429, "rateLimited"), (500, "serverInternal")] {
        let orders = predecessors_of_renewal(Box::new(move |_| problem(status, name))).await;
        assert_eq!(orders, std::slice::from_ref(&named), "{name}");
    }
}

// Requirement: an account that the server lost is created again with the TLS
// settings of the configuration, `no_verification` here.
#[tokio::test]
async fn a_lost_account_is_recreated_with_the_configured_tls_settings() {
    let server = AcmeServer::start_tls(Box::new(|request| match request.path.as_str() {
        "/account" => Answer {
            status: 201,
            body: json!({"status": "valid"}),
        },
        _ => problem(400, "accountDoesNotExist"),
    }))
    .await;
    let mut config = server.config().await;
    config.rustls_client_config = crate::config::build_rustls_client_config(true).unwrap();
    assert!(
        provision_certificate(&mut config, &event_sink())
            .await
            .is_err()
    );
    assert_eq!(server.requests("/account").len(), 1);
    assert_eq!(server.requests("/order").len(), 2);
}

// Requirement: an account that cannot be read from the cache does not lead to a
// new account. A corrupt one is replaced, and the log says so.
#[tokio::test]
async fn only_a_corrupt_account_is_replaced() {
    let server = AcmeServer::start(Box::new(|request| match request.path.as_str() {
        "/account" => Answer {
            status: 201,
            body: json!({"status": "valid"}),
        },
        _ => problem(500, "serverInternal"),
    }))
    .await;
    let cache = tempfile::tempdir().unwrap();
    let account = cache.path().join(get_account_cache_key(
        &[],
        &format!("{}/directory", server.url),
    ));

    let log = Arc::new(LogRecorder::default());
    let mut config = server.config().await;
    config.account_cache = crate::cache::AcmeCache::File(cache.path().to_path_buf());
    std::fs::create_dir(&account).unwrap();
    let error = provision_certificate(&mut config, &log.event_sink())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("cannot read"), "{error}");
    assert!(server.requests("/account").is_empty());

    std::fs::remove_dir(&account).unwrap();
    std::fs::write(&account, "{").unwrap();
    let mut config = server.config().await;
    config.account_cache = crate::cache::AcmeCache::File(cache.path().to_path_buf());
    assert!(
        provision_certificate(&mut config, &log.event_sink())
            .await
            .is_err()
    );
    assert_eq!(server.requests("/account").len(), 1);
    assert_eq!(log.messages("ACME cache entry corrupt").len(), 1);
    assert_ne!(std::fs::read(&account).unwrap(), b"{");
}

// Requirement: a certificate cache that cannot be read is an error and places no
// order. A corrupt certificate is logged once and ordered again.
#[tokio::test]
async fn a_failing_certificate_cache_places_no_order() {
    let server = AcmeServer::start(Box::new(|_| problem(500, "serverInternal"))).await;
    let cache = tempfile::tempdir().unwrap();
    let mut config = server.config().await;
    config.certificate_cache = crate::cache::AcmeCache::File(cache.path().to_path_buf());
    let certificate = cache.path().join(get_certificate_cache_key(&config));
    let log = Arc::new(LogRecorder::default());

    std::fs::create_dir(&certificate).unwrap();
    let error = provision_certificate(&mut config, &log.event_sink())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("cannot read"), "{error}");
    let outcome = provision_certificate(&mut config, &log.event_sink())
        .await
        .unwrap();
    assert_eq!(outcome, ProvisionOutcome::Delayed);
    assert!(server.requests("/order").is_empty());

    std::fs::remove_dir(&certificate).unwrap();
    std::fs::write(&certificate, "{}").unwrap();
    config.renewal = crate::provision::renewal::RenewalState::default();
    assert!(
        provision_certificate(&mut config, &log.event_sink())
            .await
            .is_err()
    );
    assert_eq!(server.requests("/order").len(), 1);
    assert_eq!(log.messages("ACME cache entry corrupt").len(), 1);
}

// Requirement: a certificate in use that cannot be parsed is replaced, and does
// not stop the renewal.
#[tokio::test]
async fn an_unreadable_certificate_is_renewed() {
    let server = AcmeServer::start(Box::new(|_| problem(500, "serverInternal"))).await;
    let mut config = server.config().await;
    let key = rcgen::KeyPair::generate().unwrap();
    let signing_key = rustls::crypto::aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(key.serialize_der().try_into().unwrap())
        .unwrap();
    *config.certified_key_lock.write() = Some(Arc::new(rustls::sign::CertifiedKey::new(
        vec![vec![0x30, 0x00].into()],
        signing_key,
    )));
    assert!(
        provision_certificate(&mut config, &event_sink())
            .await
            .is_err()
    );
    assert_eq!(server.requests("/order").len(), 1);
}

// Requirement: the log says why a provider issued no certificate, also when the
// next one is tried.
#[tokio::test]
async fn every_failed_provider_is_logged() {
    let server = AcmeServer::start(Box::new(|_| problem(500, "serverInternal"))).await;
    let log = Arc::new(LogRecorder::default());
    let mut config = server.config().await;
    {
        let mut providers = config.provider_list.write().await;
        let fallback = providers.primary.clone();
        providers.fallbacks.push(fallback);
    }
    let error = provision_certificate(&mut config, &log.event_sink())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("fallback provider"), "{error}");
    assert_eq!(server.requests("/order").len(), 2);
    let failed = log.messages("ACME provider failed");
    assert_eq!(failed.len(), 1);
    assert!(failed[0].contains("primary ACME provider"), "{failed:?}");
    assert!(failed[0].contains("serverInternal"), "{failed:?}");
}

// Requirement: an order that failed before its finalization is not reported as
// one that could not be finalized.
#[tokio::test]
async fn an_order_that_does_not_become_ready_has_its_own_message() {
    let server = AcmeServer::start(Box::new(|request| match request.path.as_str() {
        "/order" => Answer {
            status: 201,
            body: json!({
                "status": "pending",
                "identifiers": [{"type": "dns", "value": "example.com"}],
                "authorizations": [],
                "finalize": "SERVER_URL/finalize",
            }),
        },
        _ => problem(500, "serverInternal"),
    }))
    .await;
    let log = Arc::new(LogRecorder::default());
    let mut config = server.config().await;
    assert!(
        provision_certificate(&mut config, &log.event_sink())
            .await
            .is_err()
    );
    assert_eq!(log.messages("ACME order readiness failed").len(), 1);
    assert!(server.requests("/finalize").is_empty());
}

// Requirement: a challenge that cannot be shared with other servers is logged,
// and the order goes on.
#[tokio::test]
async fn a_challenge_that_cannot_be_shared_is_logged() {
    let server = AcmeServer::start(Box::new(|request| Answer {
        status: 200,
        body: match request.path.as_str() {
            "/authorization/1" => json!({
                "status": "pending",
                "identifier": {"type": "dns", "value": "example.com"},
                "challenges": [{
                    "type": "http-01",
                    "url": "SERVER_URL/challenge/1",
                    "token": "token",
                    "status": "pending",
                }],
            }),
            "/challenge/1" => json!({
                "type": "http-01", "url": "SERVER_URL/challenge/1", "token": "token",
                "status": "processing",
            }),
            path => json!({
                "status": if path == "/order" { "pending" } else { "invalid" },
                "identifiers": [{"type": "dns", "value": "example.com"}],
                "authorizations": ["SERVER_URL/authorization/1"],
                "finalize": "SERVER_URL/finalize",
            }),
        },
    }))
    .await;
    let mut config = server.config().await;
    // The certificate cache is the shared directory here. A directory at the
    // name of the challenge file makes the rename fail.
    let cache = tempfile::tempdir().unwrap();
    config.certificate_cache = crate::cache::AcmeCache::File(cache.path().to_path_buf());
    let challenge = crate::cache::get_challenge_http_key("token");
    std::fs::create_dir(cache.path().join(challenge)).unwrap();
    let log = Arc::new(LogRecorder::default());

    let error = provision_certificate(&mut config, &log.event_sink())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("order is invalid"), "{error}");
    assert_eq!(server.requests("/challenge/1").len(), 1);
    assert_eq!(log.messages("ACME challenge not shared").len(), 1);
}

/// A DNS provider that replaces the whole record set, like those of
/// `dns-stalwartlite`.
#[derive(Default)]
struct ReplacingDnsClient {
    records: parking_lot::Mutex<std::collections::HashMap<String, Vec<String>>>,
}

#[async_trait::async_trait]
impl ferric_dns::DnsClient for ReplacingDnsClient {
    fn minimum_ttl(&self) -> u32 {
        1
    }

    async fn update_record(
        &self,
        record: &ferric_dns::DnsRecord,
    ) -> Result<(), ferric_dns::DnsProviderError> {
        self.create_records(
            &record.name,
            record.record_type,
            std::slice::from_ref(&record.value),
            record.ttl,
        )
        .await
    }

    async fn create_records(
        &self,
        name: &str,
        _record_type: ferric_dns::DnsRecordType,
        values: &[String],
        _ttl: u32,
    ) -> Result<(), ferric_dns::DnsProviderError> {
        self.records
            .lock()
            .insert(name.to_string(), values.to_vec());
        Ok(())
    }

    async fn delete_record(
        &self,
        name: &str,
        _record_type: ferric_dns::DnsRecordType,
    ) -> Result<(), ferric_dns::DnsProviderError> {
        self.records.lock().remove(name);
        Ok(())
    }
}

/// Answers an order for `example.invalid` and `*.example.invalid` with one
/// DNS-01 authorization each. Validation always fails.
fn answer_wildcard_order(request: &Received) -> Answer {
    let authorization = |token: &str, wildcard: bool| {
        json!({
            "status": "pending",
            "identifier": {"type": "dns", "value": "example.invalid"},
            "wildcard": wildcard,
            "challenges": [{
                "type": "dns-01",
                "url": format!("SERVER_URL/challenge/{token}"),
                "token": token,
                "status": "pending",
            }],
        })
    };
    let order = |status: &str| {
        json!({
            "status": status,
            "identifiers": [
                {"type": "dns", "value": "example.invalid"},
                {"type": "dns", "value": "*.example.invalid"},
            ],
            "authorizations": ["SERVER_URL/authorization/1", "SERVER_URL/authorization/2"],
            "finalize": "SERVER_URL/finalize",
        })
    };
    let body = match request.path.as_str() {
        "/order" => order("pending"),
        "/authorization/1" => authorization("one", false),
        "/authorization/2" => authorization("two", true),
        "/challenge/one" | "/challenge/two" => {
            json!({"type": "dns-01", "url": "SERVER_URL/challenge", "token": "x", "status": "processing"})
        }
        _ => order("invalid"),
    };
    Answer { status: 200, body }
}

// Requirement (RFC 8555 section 8.4): the TXT record exists when the server is
// told that it can validate, and until it has done so. A name and its wildcard
// need two values for one record name. The records are removed after the order,
// also when it fails. The paused clock skips the wait for the propagation, which
// cannot be checked for a name under `.invalid`.
#[tokio::test(start_paused = true)]
async fn all_txt_values_of_an_order_exist_at_the_same_time() {
    let dns = Arc::new(ReplacingDnsClient::default());
    let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let server = AcmeServer::start(Box::new({
        let (dns, seen) = (Arc::clone(&dns), Arc::clone(&seen));
        move |request| {
            if request.path.starts_with("/challenge/") {
                let mut values = dns
                    .records
                    .lock()
                    .get("_acme-challenge.example.invalid")
                    .cloned()
                    .unwrap_or_default();
                values.dedup();
                seen.lock().push(values.len());
            }
            answer_wildcard_order(request)
        }
    }))
    .await;
    let mut config = server.config().await;
    config.domains = vec![
        "example.invalid".to_string(),
        "*.example.invalid".to_string(),
    ];
    config.challenge_type = ConfiguredChallenge::Dns01;
    config.dns_client = Some(dns.clone());

    let error = provision_certificate(&mut config, &event_sink())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("order is invalid"), "{error}");
    assert_eq!(*seen.lock(), [2, 2]);
    assert!(dns.records.lock().is_empty());
}

// Requirement: the account key is ECDSA P-384. An account with another key is refused with that
// reason, and no other account is registered in its place.
#[tokio::test]
async fn an_account_with_a_p256_key_is_refused() {
    let server = AcmeServer::start(Box::new(|_| Answer {
        status: 500,
        body: Value::Null,
    }))
    .await;
    let mut config = server.config().await;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let credentials = json!({
        "id": format!("{}/account/1", server.url),
        "key_pkcs8": URL_SAFE_NO_PAD.encode(key.serialize_der()),
        "directory": config.directory,
    });
    config
        .account_cache
        .set(
            &get_account_cache_key(&[], &config.directory),
            credentials.to_string().into_bytes(),
        )
        .await
        .unwrap();

    let error = provision_certificate(&mut config, &event_sink())
        .await
        .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("the ACME account key is not an ECDSA P-384 private key"),
        "{error}"
    );
    assert!(server.requests("/account").is_empty());
    assert!(server.requests("/order").is_empty());
}
