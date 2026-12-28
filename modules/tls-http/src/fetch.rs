use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Instant;

use ferron_observability::{
    LogAttributeValue, LogEvent, LogLevel, Measurement, MetricAttributeValue, MetricEvent,
    MetricValue, UnsignedOrFloat,
};
use ferron_tls::observability;
use ferron_tls::on_demand::{ASK_TIMEOUT, MAX_CONCURRENT_REQUESTS, RequestLog};
use http_body_util::{BodyExt, Empty};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use parking_lot::RwLock;
use rustls::ClientConfig;
use rustls::server::ResolvesServerCert;
use rustls_pki_types::pem::PemObject;
use serde::Deserialize;
use tokio::sync::RwLock as TokioRwLock;

use crate::config::{AskEndpoint, CertEndpoint, TlsHttpOnDemandConfigData, Verification};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type CertifiedKeyLock = Arc<RwLock<Option<Arc<rustls::sign::CertifiedKey>>>>;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type ErrorMessageLock = Arc<RwLock<Option<String>>>;
type SniCertLock = Arc<TokioRwLock<HashMap<String, Arc<rustls::sign::CertifiedKey>>>>;

/// The sink of the current configuration, replaced on reload.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type EventSinkLock = Arc<RwLock<Arc<ferron_observability::CompositeEventSink>>>;

fn emit_log_and_record_error(
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
    level: LogLevel,
    summary: &'static str,
    message: &str,
    target: &'static str,
    attributes: Vec<(&'static str, LogAttributeValue)>,
    error_message: &ErrorMessageLock,
) {
    emit_log(event_sink, level, summary, message, target, attributes);
    *error_message.write() = Some(message.to_string());
}

fn emit_log(
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
    level: LogLevel,
    summary: &'static str,
    message: &str,
    target: &'static str,
    attributes: Vec<(&'static str, LogAttributeValue)>,
) {
    event_sink.emit(ferron_observability::Event::Log(LogEvent {
        level,
        message: message.to_string(),
        summary: summary.into(),
        target,
        attributes,
        trace_context: None,
    }));
}

#[inline]
fn emit_metric(
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
    name: &'static str,
    measurement: Measurement,
    unit: Option<&'static str>,
    description: Option<&'static str>,
    attributes: Vec<(&'static str, MetricAttributeValue)>,
) {
    event_sink.emit(ferron_observability::Event::Metric(MetricEvent {
        name,
        attributes,
        measurement,
        unit,
        description,
        trace_context: None,
    }));
}

/// How long the certificate endpoint can take to send its whole response.
const CERTIFICATE_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Deserialize)]
struct TlsHttpResponse {
    private_key: String,
    certificate: String,
}

type TlsHttpClient = HyperClient<hyper_rustls::HttpsConnector<HttpConnector>, Empty<bytes::Bytes>>;

/// Fetch a certificate for a specific domain from the given endpoint URL.
///
/// Appends `?domain=<encoded>` to the URL for domain-specific certificate
/// retrieval.
async fn fetch_cert_for_domain(
    url: &hyper::Uri,
    domain: &str,
    verification: Verification,
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
) -> Result<Arc<rustls::sign::CertifiedKey>, ()> {
    let hyper_client = build_hyper_client(verification)?;

    let endpoint_url = append_domain_to_url(url, domain).map_err(|_| ())?;
    request_certified_key(&hyper_client, endpoint_url, event_sink, None).await
}

/// Request a certificate and private key from the endpoint and load them.
///
/// Every failure is logged as a warning (and, when `error_message` is given,
/// stored there as the resolver's background error) before `Err(())` is
/// returned. Request duration and count metrics are emitted along the way.
async fn request_certified_key(
    hyper_client: &TlsHttpClient,
    endpoint_url: hyper::Uri,
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
    error_message: Option<&ErrorMessageLock>,
) -> Result<Arc<rustls::sign::CertifiedKey>, ()> {
    let warn = WarnLogger {
        event_sink,
        error_message,
    };
    let start = Instant::now();

    let request = hyper::Request::builder()
        .method("GET")
        .uri(endpoint_url)
        .body(Empty::<bytes::Bytes>::new())
        .map_err(|e| {
            warn.warn(
                "TLS-HTTP request build failed",
                &format!("Failed to build HTTP request for `tls-http`: {e}"),
                vec![("error.message", LogAttributeValue::String(e.to_string()))],
            );
        })?;

    let deadline = tokio::time::Instant::now() + CERTIFICATE_REQUEST_TIMEOUT;
    let response = before(deadline, hyper_client.request(request))
        .await
        .map_err(|e| {
            let duration = start.elapsed().as_secs_f64();
            emit_metric(
                event_sink,
                "ferron.tls_http.request_duration_seconds",
                Measurement::Histogram {
                    buckets: None,
                    sample: UnsignedOrFloat::F64(duration),
                },
                Some("s"),
                Some("HTTP request duration for TLS certificate endpoint"),
                vec![("status", MetricAttributeValue::StaticStr("error"))],
            );
            warn.warn(
                "TLS-HTTP request failed",
                &format!("Failed to send HTTP request for `tls-http`: {e}"),
                vec![("error.message", LogAttributeValue::String(e.to_string()))],
            );
        })?;

    let duration = start.elapsed().as_secs_f64();
    emit_metric(
        event_sink,
        "ferron.tls_http.request_duration_seconds",
        Measurement::Histogram {
            buckets: None,
            sample: UnsignedOrFloat::F64(duration),
        },
        Some("s"),
        Some("HTTP request duration for TLS certificate endpoint"),
        vec![("status", MetricAttributeValue::StaticStr("success"))],
    );
    emit_metric(
        event_sink,
        "ferron.tls_http.requests_total",
        Measurement::Counter(UnsignedOrFloat::U64(1)),
        None,
        Some("Total HTTP requests to TLS certificate endpoint"),
        vec![("status", MetricAttributeValue::StaticStr("success"))],
    );

    if !response.status().is_success() {
        warn.warn(
            "TLS-HTTP endpoint error",
            &format!(
                "TLS certificate endpoint returned unsuccessful status: {}",
                response.status()
            ),
            vec![(
                "http.status_code",
                LogAttributeValue::I64(i64::from(response.status().as_u16())),
            )],
        );
        return Err(());
    }

    let body_bytes = before(deadline, response.into_body().collect())
        .await
        .map_err(|e| {
            warn.warn(
                "TLS-HTTP response read failed",
                &format!("Failed to read the HTTP response from TLS certificate endpoint: {e}"),
                vec![("error.message", LogAttributeValue::String(e.to_string()))],
            );
        })?
        .to_bytes();

    parse_certified_key(&body_bytes, &warn)
}

/// Waits for `result`, or fails once `deadline` has passed.
async fn before<T, E>(
    deadline: tokio::time::Instant,
    result: impl Future<Output = Result<T, E>>,
) -> Result<T, Box<dyn std::error::Error + Send + Sync>>
where
    E: std::error::Error + Send + Sync + 'static,
{
    Ok(tokio::time::timeout_at(deadline, result).await??)
}

/// Parse the endpoint's JSON response and load its certificate chain and
/// private key. Failures are logged through `warn`.
fn parse_certified_key(
    body_bytes: &[u8],
    warn: &WarnLogger<'_>,
) -> Result<Arc<rustls::sign::CertifiedKey>, ()> {
    let body: TlsHttpResponse = serde_json::from_slice(body_bytes).map_err(|e| {
        warn.warn(
            "TLS-HTTP response parse failed",
            &format!("Failed to parse the HTTP response from TLS certificate endpoint: {e}"),
            vec![("error.message", LogAttributeValue::String(e.to_string()))],
        );
    })?;

    let cert_chain = rustls_pki_types::CertificateDer::pem_slice_iter(body.certificate.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            warn.warn(
                "TLS-HTTP certificate chain parse failed",
                &format!(
                    "Failed to parse the TLS certificate chain from TLS endpoint response: {e}"
                ),
                vec![("error.message", LogAttributeValue::String(e.to_string()))],
            );
        })?;

    let private_key = rustls_pki_types::PrivateKeyDer::from_pem_slice(body.private_key.as_bytes())
        .map_err(|e| {
            warn.warn(
                "TLS-HTTP private key parse failed",
                &format!("Failed to parse the TLS private key from TLS endpoint response: {e}"),
                vec![("error.message", LogAttributeValue::String(e.to_string()))],
            );
        })?;

    let signing_key = rustls::crypto::aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(private_key)
        .map_err(|e| {
            warn.warn(
                "TLS-HTTP private key load failed",
                &format!("Failed to load the TLS private key: {e}"),
                vec![("error.message", LogAttributeValue::String(e.to_string()))],
            );
        })?;

    Ok(Arc::new(rustls::sign::CertifiedKey::new(
        cert_chain,
        signing_key,
    )))
}

/// Logs warnings for a certificate request and, when `error_message` is set,
/// also stores the message as the resolver's background error.
struct WarnLogger<'a> {
    event_sink: &'a Arc<ferron_observability::CompositeEventSink>,
    error_message: Option<&'a ErrorMessageLock>,
}

impl WarnLogger<'_> {
    fn warn(
        &self,
        summary: &'static str,
        message: &str,
        attributes: Vec<(&'static str, LogAttributeValue)>,
    ) {
        if let Some(error_message) = self.error_message {
            emit_log_and_record_error(
                self.event_sink,
                LogLevel::Warn,
                summary,
                message,
                "ferron-tls-http",
                attributes,
                error_message,
            );
        } else {
            emit_log(
                self.event_sink,
                LogLevel::Warn,
                summary,
                message,
                "ferron-tls-http",
                attributes,
            );
        }
    }
}

/// Whether `new` should replace `existing`: true when there is no existing
/// key, when either chain is empty, or when the leaf certificates differ.
fn leaf_changed(
    existing: Option<&rustls::sign::CertifiedKey>,
    new: &rustls::sign::CertifiedKey,
) -> bool {
    let Some(existing) = existing else {
        return true;
    };
    match (existing.cert.first(), new.cert.first()) {
        (Some(old_leaf), Some(new_leaf)) => old_leaf.as_ref() != new_leaf.as_ref(),
        _ => true,
    }
}

fn build_hyper_client(verification: Verification) -> Result<TlsHttpClient, ()> {
    // FIXME: the client configuration error is dropped here and no caller logs
    // it, so an on-demand fetch that fails at this step leaves no trace.
    let tls_config = build_rustls_client_config(verification).map_err(|_| ())?;
    Ok(https_client(tls_config))
}

fn https_client(tls_config: ClientConfig) -> TlsHttpClient {
    HyperClient::builder(TokioExecutor::new()).build(
        hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls_config)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build(),
    )
}

/// Append `?domain=<encoded>` to a URI.
fn append_domain_to_url(
    url: &hyper::Uri,
    domain: &str,
) -> Result<hyper::Uri, Box<dyn std::error::Error + Send + Sync>> {
    let mut url_parts = url.clone().into_parts();
    let domain_encoded = urlencoding::encode(domain);
    let path_and_query_str = url_parts.path_and_query.map_or_else(
        || format!("/?domain={domain_encoded}"),
        |path_and_query| {
            let query = path_and_query.query();
            let query = query.map_or_else(
                || format!("domain={domain_encoded}"),
                |query| format!("{query}&domain={domain_encoded}"),
            );
            format!("{}?{}", path_and_query.path(), query)
        },
    );
    url_parts.path_and_query = Some(path_and_query_str.parse()?);
    Ok(hyper::Uri::from_parts(url_parts)?)
}

/// The on-demand state of one host block. A reload shares it with the new
/// configuration when the settings are the same, and otherwise starts empty,
/// so certificates never outlive the endpoints that approved them.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct OnDemandHost {
    config: TlsHttpOnDemandConfigData,
    certificates: SniCertLock,
    requests: RequestLog<String>,
}

impl OnDemandHost {
    pub(crate) fn new(config: TlsHttpOnDemandConfigData) -> Self {
        Self {
            config,
            certificates: SniCertLock::default(),
            requests: RequestLog::new([]),
        }
    }

    pub(crate) const fn config(&self) -> &TlsHttpOnDemandConfigData {
        &self.config
    }
}

// Leaves out the settings, which hold the credential for the approval endpoint.
impl std::fmt::Debug for OnDemandHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnDemandHost").finish_non_exhaustive()
    }
}

/// A TLS handshake for `sni` that found no certificate. The request is dropped
/// when no configuration uses its host any more.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct OnDemandRequest {
    sni: String,
    host: Weak<OnDemandHost>,
}

/// SNI-aware resolver for on-demand mode.
///
/// Resolves certificates from the SNI-indexed map of its host. If no
/// certificate is found for the requested hostname, sends an on-demand request
/// through the channel to trigger a background fetch.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct OnDemandCertResolver {
    host: Arc<OnDemandHost>,
    on_demand_tx: async_channel::Sender<OnDemandRequest>,
}

impl OnDemandCertResolver {
    pub(crate) const fn new(
        host: Arc<OnDemandHost>,
        on_demand_tx: async_channel::Sender<OnDemandRequest>,
    ) -> Self {
        Self { host, on_demand_tx }
    }
}

impl ResolvesServerCert for OnDemandCertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let sni = client_hello.server_name()?;

        if let Ok(map) = self.host.certificates.try_read()
            && let Some(cert) = map.get(sni)
        {
            return Some(cert.clone());
        }

        // The send fails when too many requests wait, and the next handshake
        // asks again, or when the background task has stopped.
        let _request_not_queued = self.on_demand_tx.try_send(OnDemandRequest {
            sni: sni.to_string(),
            host: Arc::downgrade(&self.host),
        });

        None
    }
}

/// Background listener for on-demand certificate requests.
///
/// Receives requests from the resolvers, checks the approval endpoint of the
/// host (if configured), fetches the certificate, stores it for the host, and
/// spawns a per-SNI refresh task. Requests are handled at the same time, up to
/// [`MAX_CONCURRENT_REQUESTS`].
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn run_tls_http_background_task(
    on_demand_rx: async_channel::Receiver<OnDemandRequest>,
    event_sink: EventSinkLock,
) {
    let mut in_progress = tokio::task::JoinSet::new();

    while let Ok(OnDemandRequest { sni, host }) = on_demand_rx.recv().await {
        while in_progress.try_join_next().is_some() {}
        let Some(host) = host.upgrade() else {
            continue;
        };
        let Some(claim) = host.requests.begin(&sni) else {
            continue;
        };
        if in_progress.len() >= MAX_CONCURRENT_REQUESTS {
            let _finished_request = in_progress.join_next().await;
        }
        let event_sink = event_sink.clone();
        in_progress.spawn(async move {
            if handle_on_demand_request(&sni, &host, &event_sink)
                .await
                .is_some()
            {
                claim.accept();
            }
        });
    }
}

/// Fetches and stores the certificate for one request. Returns `None` when no
/// certificate was stored; the reason is logged.
async fn handle_on_demand_request(
    sni_hostname: &str,
    host: &Arc<OnDemandHost>,
    event_sink_lock: &EventSinkLock,
) -> Option<()> {
    let config = &host.config;
    let port = config.port;
    let event_sink = &event_sink_lock.read().clone();
    let request_attributes = || {
        vec![
            (
                "tls.sni",
                LogAttributeValue::String(sni_hostname.to_string()),
            ),
            ("tls.port", LogAttributeValue::I64(i64::from(port))),
        ]
    };

    emit_log(
        event_sink,
        LogLevel::Info,
        "On-demand certificate requested",
        &format!("On-demand certificate requested for SNI {sni_hostname}:{port}"),
        "ferron-tls-http",
        request_attributes(),
    );
    emit_metric(
        event_sink,
        "ferron.tls_http.on_demand_requests_total",
        Measurement::Counter(UnsignedOrFloat::U64(1)),
        Some("{request}"),
        Some("Total on-demand certificate requests"),
        vec![],
    );

    if !is_issuance_allowed(sni_hostname, config, event_sink).await {
        return None;
    }

    let certified_key = fetch_cert_for_domain(
        &config.endpoint.url,
        sni_hostname,
        config.endpoint.verification,
        event_sink,
    )
    .await
    .ok()?;

    if let Some(first_cert) = certified_key.cert.first() {
        observability::emit_certificate_not_after(
            event_sink,
            observability::CertificateProvider::Http,
            sni_hostname,
            first_cert,
        );
    }

    host.certificates
        .write()
        .await
        .insert(sni_hostname.to_string(), certified_key);

    emit_log(
        event_sink,
        LogLevel::Info,
        "On-demand certificate fetched",
        &format!("On-demand TLS certificate fetched for {sni_hostname}:{port}"),
        "ferron-tls-http",
        request_attributes(),
    );

    tokio::spawn(refresh_on_demand_cert_loop(
        sni_hostname.to_string(),
        config.endpoint.refresh_interval,
        Arc::downgrade(host),
        event_sink_lock.clone(),
    ));
    Some(())
}

/// Ask the approval endpoint (if configured) whether a certificate may be
/// issued for `sni_hostname`. A denial or an endpoint error is logged and
/// counts as not allowed.
async fn is_issuance_allowed(
    sni_hostname: &str,
    config: &TlsHttpOnDemandConfigData,
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
) -> bool {
    match check_ask_endpoint(sni_hostname, config.ask.as_ref()).await {
        Ok(true) => true,
        Ok(false) => {
            emit_log(
                event_sink,
                LogLevel::Error,
                "Certificate issuance denied",
                &format!("The TLS certificate cannot be issued for \"{sni_hostname}\" hostname"),
                "ferron-tls-http",
                vec![(
                    "tls.sni",
                    LogAttributeValue::String(sni_hostname.to_string()),
                )],
            );
            false
        }
        Err(err) => {
            emit_log(
                event_sink,
                LogLevel::Error,
                "Ask endpoint error",
                &format!(
                    "Error while determining if the TLS certificate can be issued for \
                     \"{sni_hostname}\" hostname: {err}"
                ),
                "ferron-tls-http",
                vec![
                    (
                        "tls.sni",
                        LogAttributeValue::String(sni_hostname.to_string()),
                    ),
                    ("error.message", LogAttributeValue::String(err.to_string())),
                ],
            );
            false
        }
    }
}

/// Periodically re-fetch an on-demand certificate and replace the stored one
/// when its leaf certificate changed. Runs until no configuration uses the host
/// any more.
async fn refresh_on_demand_cert_loop(
    sni: String,
    refresh_interval: std::time::Duration,
    host: Weak<OnDemandHost>,
    event_sink: EventSinkLock,
) {
    loop {
        tokio::time::sleep(refresh_interval).await;
        let Some(host) = host.upgrade() else {
            return;
        };
        let endpoint = &host.config.endpoint;
        let sni_cert_lock = &host.certificates;
        let event_sink = event_sink.read().clone();

        // FIXME: `fetch_cert_for_domain` logs request and response failures,
        // but drops client configuration and URL errors without logging them,
        // so those failures leave no trace here.
        if let Ok(new_cert) =
            fetch_cert_for_domain(&endpoint.url, &sni, endpoint.verification, &event_sink).await
        {
            let key_changed = {
                let map = sni_cert_lock.read().await;
                leaf_changed(map.get(&sni).map(AsRef::as_ref), &new_cert)
            };

            if key_changed {
                if let Some(first_cert) = new_cert.cert.first() {
                    observability::emit_certificate_not_after(
                        &event_sink,
                        observability::CertificateProvider::Http,
                        &sni,
                        first_cert,
                    );
                }
                sni_cert_lock.write().await.insert(sni.clone(), new_cert);
                emit_log(
                    &event_sink,
                    LogLevel::Info,
                    "TLS-HTTP certificate refreshed",
                    &format!("TLS certificate refreshed successfully from HTTP endpoint for {sni}"),
                    "ferron-tls-http",
                    vec![(
                        "ferron.tls_http.host",
                        LogAttributeValue::String(sni.clone()),
                    )],
                );
                emit_refreshed_metric(&event_sink);
            }
        }

        emit_next_refresh_metric(&event_sink, refresh_interval);
    }
}

fn emit_refreshed_metric(event_sink: &Arc<ferron_observability::CompositeEventSink>) {
    emit_metric(
        event_sink,
        "ferron.tls_http.certificates_refreshed_total",
        Measurement::Counter(UnsignedOrFloat::U64(1)),
        None,
        Some("Total TLS certificate refresh outcomes from HTTP endpoint"),
        vec![("status", MetricAttributeValue::StaticStr("success"))],
    );
}

fn emit_next_refresh_metric(
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
    refresh_interval: std::time::Duration,
) {
    emit_metric(
        event_sink,
        "ferron.tls_http.next_refresh_seconds",
        Measurement::Gauge(MetricValue::U64(refresh_interval.as_secs())),
        Some("s"),
        Some("Seconds until next certificate refresh"),
        vec![],
    );
}

/// Check the approval endpoint to see if a certificate can be issued for the
/// given domain.
async fn check_ask_endpoint(
    domain: &str,
    ask: Option<&AskEndpoint>,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let Some(ask) = ask else {
        return Ok(true);
    };

    let base_url = ask.url.parse::<hyper::Uri>()?;
    let endpoint_url = append_domain_to_url(&base_url, domain)?;

    let client = https_client(build_rustls_client_config(ask.verification)?);

    let mut request_builder = hyper::Request::builder()
        .method(hyper::Method::GET)
        .uri(endpoint_url);

    if let Some(auth) = ask.auth.as_deref() {
        request_builder = request_builder.header("Authorization", auth);
    }

    let request = request_builder.body(Empty::<hyper::body::Bytes>::new())?;
    let response = tokio::time::timeout(ASK_TIMEOUT, client.request(request)).await??;

    Ok(response.status().is_success())
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn fetch_tls_cert_loop(
    config: CertEndpoint,
    certified_key: CertifiedKeyLock,
    error_message: ErrorMessageLock,
    host: String,
    event_sink: Arc<ferron_observability::CompositeEventSink>,
) {
    let url_string = config.url.to_string();
    emit_log_and_record_error(
        &event_sink,
        LogLevel::Info,
        "TLS-HTTP polling started",
        &format!("TLS-HTTP certificate polling started for {url_string}"),
        "ferron-tls-http",
        vec![("ferron.tls_http.url", LogAttributeValue::String(url_string))],
        &error_message,
    );

    let Ok(tls_config) = build_rustls_client_config(config.verification) else {
        emit_log_and_record_error(
            &event_sink,
            LogLevel::Warn,
            "TLS-HTTP client config build failed",
            "Can't build TLS client configuration for `tls-http`",
            "ferron-tls-http",
            Vec::new(),
            &error_message,
        );
        return;
    };

    let hyper_client = https_client(tls_config);

    loop {
        poll_cert_once(
            &hyper_client,
            &config,
            &certified_key,
            &error_message,
            &host,
            &event_sink,
        )
        .await;
        tokio::time::sleep(config.refresh_interval).await;
    }
}

/// Fetches the certificate once and installs it when its leaf changed.
/// A failed fetch is logged by `request_certified_key` and skips the
/// `next_refresh_seconds` metric.
async fn poll_cert_once(
    hyper_client: &TlsHttpClient,
    config: &CertEndpoint,
    certified_key: &CertifiedKeyLock,
    error_message: &ErrorMessageLock,
    host: &str,
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
) {
    let Ok(certified_key_to_write) = request_certified_key(
        hyper_client,
        config.url.clone(),
        event_sink,
        Some(error_message),
    )
    .await
    else {
        return;
    };

    let key_changed = leaf_changed(
        certified_key.read().as_ref().map(AsRef::as_ref),
        &certified_key_to_write,
    );

    if key_changed {
        if let Some(first_cert) = certified_key_to_write.cert.first() {
            observability::emit_certificate_not_after(
                event_sink,
                observability::CertificateProvider::Http,
                host,
                first_cert,
            );
        }

        *certified_key.write() = Some(certified_key_to_write);
        emit_log_and_record_error(
            event_sink,
            LogLevel::Info,
            "TLS-HTTP certificate refreshed",
            "TLS certificate refreshed successfully from HTTP endpoint",
            "ferron-tls-http",
            vec![(
                "ferron.tls_http.host",
                LogAttributeValue::String(host.to_string()),
            )],
            error_message,
        );
        emit_refreshed_metric(event_sink);
    }

    emit_next_refresh_metric(event_sink, config.refresh_interval);
}

#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PolledCertResolver {
    certified_key: CertifiedKeyLock,
}

impl PolledCertResolver {
    pub(crate) const fn new(certified_key: CertifiedKeyLock) -> Self {
        Self { certified_key }
    }
}

impl ResolvesServerCert for PolledCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.certified_key.read().as_ref().cloned()
    }
}

fn build_rustls_client_config(
    verification: Verification,
) -> Result<ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    match verification {
        Verification::Disabled => {
            #[derive(Debug)]
            struct NoVerifier;

            impl rustls::client::danger::ServerCertVerifier for NoVerifier {
                fn verify_server_cert(
                    &self,
                    _end_entity: &rustls_pki_types::CertificateDer<'_>,
                    _intermediates: &[rustls_pki_types::CertificateDer<'_>],
                    _server_name: &rustls_pki_types::ServerName<'_>,
                    _ocsp_response: &[u8],
                    _now: rustls_pki_types::UnixTime,
                ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error>
                {
                    Ok(rustls::client::danger::ServerCertVerified::assertion())
                }

                fn verify_tls12_signature(
                    &self,
                    _message: &[u8],
                    _cert: &rustls_pki_types::CertificateDer<'_>,
                    _dss: &rustls::DigitallySignedStruct,
                ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
                {
                    Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
                }

                fn verify_tls13_signature(
                    &self,
                    _message: &[u8],
                    _cert: &rustls_pki_types::CertificateDer<'_>,
                    _dss: &rustls::DigitallySignedStruct,
                ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
                {
                    Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
                }

                fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                    use rustls::SignatureScheme as Scheme;
                    vec![
                        Scheme::ECDSA_NISTP384_SHA384,
                        Scheme::ECDSA_NISTP256_SHA256,
                        Scheme::ED25519,
                        Scheme::RSA_PSS_SHA512,
                        Scheme::RSA_PSS_SHA384,
                        Scheme::RSA_PSS_SHA256,
                        Scheme::RSA_PKCS1_SHA512,
                        Scheme::RSA_PKCS1_SHA384,
                        Scheme::RSA_PKCS1_SHA256,
                    ]
                }
            }

            Ok(ferron_tls::builder::client_config_builder()?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerifier))
                .with_no_client_auth())
        }
        Verification::Enabled => {
            let root_store = build_root_cert_store()?;

            Ok(ferron_tls::builder::client_config_builder()?
                .with_root_certificates(root_store)
                .with_no_client_auth())
        }
    }
}

/// Build a `RootCertStore` with the native system certificates that load,
/// plus the embedded `webpki-roots`, which are always added.
fn build_root_cert_store() -> Result<rustls::RootCertStore, Box<dyn std::error::Error + Send + Sync>>
{
    let mut root_store = rustls::RootCertStore::empty();
    let mut found_any = false;

    match rustls_native_certs::load_native_certs() {
        cert_result if !cert_result.errors.is_empty() => {
            ferron_core::log_warn!(
                "native root CA certificate loading errors: {:?}",
                cert_result.errors
            );
        }
        cert_result if cert_result.certs.is_empty() => {
            ferron_core::log_warn!("no native root CA certificates found");
        }
        cert_result => {
            for cert in cert_result.certs {
                match root_store.add(cert) {
                    Err(err) => {
                        ferron_core::log_warn!("native certificate parsing failed: {:?}", err);
                    }
                    _ => {
                        found_any = true;
                    }
                }
            }
        }
    }

    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if !found_any {
        ferron_core::log_warn!("using webpki-roots as fallback (no native root CAs available)");
    }

    if root_store.is_empty() {
        return Err("No root certificates available".into());
    }

    Ok(root_store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Answers `/ask` and `/cert` requests. Requests for `slow.example` get no
    /// answer, and `/ask` refuses `refused.example`.
    async fn serve(listener: tokio::net::TcpListener, certificate: String) {
        while let Ok((mut stream, _)) = listener.accept().await {
            let certificate = certificate.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(len @ 1..) => request.extend_from_slice(&chunk[..len]),
                        Ok(0) | Err(_) => return,
                    }
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                if request.contains("domain=slow.example") {
                    return std::future::pending().await;
                }
                let status = if request.contains("domain=refused.example") {
                    "403 Forbidden"
                } else {
                    "200 OK"
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{certificate}",
                    certificate.len()
                );
                let _client_gone = stream.write_all(response.as_bytes()).await;
            });
        }
    }

    // Requirement: an endpoint that hangs for one hostname does not hold up the
    // certificates of others.
    #[tokio::test]
    async fn a_hanging_endpoint_does_not_block_other_hostnames() {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        let body = serde_json::json!({
            "private_key": key.serialize_pem(),
            "certificate": certificate.pem(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, body.to_string()));

        let config = TlsHttpOnDemandConfigData {
            endpoint: CertEndpoint {
                url: format!("http://{address}/cert").parse().unwrap(),
                refresh_interval: std::time::Duration::from_hours(1),
                verification: Verification::Enabled,
            },
            ask: Some(AskEndpoint {
                url: format!("http://{address}/ask"),
                auth: None,
                verification: Verification::Enabled,
            }),
            filters: ferron_core::config::ServerConfigurationHostFilters::default(),
            port: 443,
        };
        let host = Arc::new(OnDemandHost::new(config));
        let certificates = &host.certificates;
        let (tx, rx) = async_channel::bounded(8);
        for sni in ["slow.example", "refused.example", "good.example"] {
            tx.try_send(OnDemandRequest {
                sni: sni.to_string(),
                host: Arc::downgrade(&host),
            })
            .unwrap();
        }
        let task = tokio::spawn(run_tls_http_background_task(
            rx,
            Arc::new(RwLock::new(Arc::new(
                ferron_observability::CompositeEventSink::new(vec![]),
            ))),
        ));

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !certificates.read().await.contains_key("good.example") {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(certificates.read().await.len(), 1);
        task.abort();
    }

    // Requirement: requests to an endpoint that never answers end. The paused
    // clock jumps to the next timer once nothing else can run.
    #[tokio::test(start_paused = true)]
    async fn requests_to_a_silent_endpoint_time_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, String::new()));
        let event_sink = Arc::new(ferron_observability::CompositeEventSink::new(vec![]));

        let ask = AskEndpoint {
            url: format!("http://{address}/ask"),
            auth: None,
            verification: Verification::Enabled,
        };
        assert!(
            check_ask_endpoint("slow.example", Some(&ask))
                .await
                .is_err()
        );
        let url = format!("http://{address}/cert").parse().unwrap();
        let certificate =
            fetch_cert_for_domain(&url, "slow.example", Verification::Enabled, &event_sink).await;
        assert!(certificate.is_err());
    }
}
