use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Instant;

use ferric_observability::{
    CompositeEventSink, LogAttributeValue, LogEvent, LogLevel, Measurement, MetricAttributeValue,
    MetricEvent, MetricValue, UnsignedOrFloat,
};
use ferric_ocsp::OcspServiceHandle;
use ferric_tls::endpoint::AskEndpoint;
use ferric_tls::observability;
use ferric_tls::on_demand::{ASK_TIMEOUT, MAX_CONCURRENT_REQUESTS, RequestLog};
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use parking_lot::RwLock;
use rustls::ClientConfig;
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use serde::Deserialize;

use crate::config::{CertEndpoint, TlsHttpOnDemandConfigData, Verification};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type CertifiedKeyLock = Arc<RwLock<Option<Arc<CertifiedKey>>>>;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type ErrorMessageLock = Arc<RwLock<Option<String>>>;
/// The sink of the current configuration, replaced on reload.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type EventSinkLock = Arc<RwLock<Arc<CompositeEventSink>>>;

fn emit_log(
    event_sink: &Arc<CompositeEventSink>,
    level: LogLevel,
    summary: &'static str,
    message: &str,
    target: &'static str,
    attributes: Vec<(&'static str, LogAttributeValue)>,
) {
    event_sink.emit(ferric_observability::Event::Log(LogEvent {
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
    event_sink: &Arc<CompositeEventSink>,
    name: &'static str,
    measurement: Measurement,
    unit: Option<&'static str>,
    description: Option<&'static str>,
    attributes: Vec<(&'static str, MetricAttributeValue)>,
) {
    event_sink.emit(ferric_observability::Event::Metric(MetricEvent {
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

/// Largest response of the certificate endpoint. A key and a chain take some
/// kilobytes, also with post-quantum signatures.
const MAX_RESPONSE_LEN: usize = 1024 * 1024;

#[derive(Deserialize)]
struct TlsHttpResponse {
    private_key: String,
    certificate: String,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Why no certificate came from the endpoint.
#[derive(Debug)]
enum FetchError {
    /// The URL for the domain is not valid, for example because it is too long.
    Request(http::Error),
    Send(hyper_util::client::legacy::Error),
    TimedOut,
    Status(hyper::StatusCode),
    /// The response broke off, or is longer than [`MAX_RESPONSE_LEN`].
    Read(BoxError),
    Json(serde_json::Error),
    Chain(rustls_pki_types::pem::Error),
    EmptyChain,
    PrivateKey(rustls_pki_types::pem::Error),
    LoadKey(rustls::Error),
    KeyMismatch(rustls::Error),
}

impl FetchError {
    const fn summary(&self) -> &'static str {
        match self {
            Self::Request(_) => "TLS-HTTP request build failed",
            Self::Send(_) | Self::TimedOut => "TLS-HTTP request failed",
            Self::Status(_) => "TLS-HTTP endpoint error",
            Self::Read(_) => "TLS-HTTP response read failed",
            Self::Json(_) => "TLS-HTTP response parse failed",
            Self::Chain(_) | Self::EmptyChain => "TLS-HTTP certificate chain parse failed",
            Self::PrivateKey(_) => "TLS-HTTP private key parse failed",
            Self::LoadKey(_) => "TLS-HTTP private key load failed",
            Self::KeyMismatch(_) => "TLS-HTTP private key check failed",
        }
    }

    fn cause(&self) -> Option<String> {
        match self {
            Self::Request(error) => Some(error.to_string()),
            Self::Send(error) => Some(error.to_string()),
            Self::Read(error) => Some(error.to_string()),
            Self::Json(error) => Some(error.to_string()),
            Self::Chain(error) | Self::PrivateKey(error) => Some(error.to_string()),
            Self::LoadKey(error) | Self::KeyMismatch(error) => Some(error.to_string()),
            Self::TimedOut | Self::Status(_) | Self::EmptyChain => None,
        }
    }

    /// Logs the error for `host`, and returns the message.
    fn log(&self, event_sink: &Arc<CompositeEventSink>, host: &str) -> String {
        let message = self.to_string();
        let mut attributes = vec![(
            "ferric.tls_http.host",
            LogAttributeValue::String(host.to_string()),
        )];
        if let Some(cause) = self.cause() {
            attributes.push(("error.message", LogAttributeValue::String(cause)));
        }
        if let Self::Status(status) = self {
            attributes.push((
                "http.status_code",
                LogAttributeValue::I64(i64::from(status.as_u16())),
            ));
        }
        emit_log(
            event_sink,
            LogLevel::Warn,
            self.summary(),
            &format!("{message} (host: {host})"),
            "ferric-tls-http",
            attributes,
        );
        message
    }
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request(error) => {
                write!(f, "Failed to build HTTP request for `tls-http`: {error}")
            }
            Self::Send(error) => write!(f, "Failed to send HTTP request for `tls-http`: {error}"),
            Self::TimedOut => write!(
                f,
                "TLS certificate endpoint did not send its response within {} seconds",
                CERTIFICATE_REQUEST_TIMEOUT.as_secs()
            ),
            Self::Status(status) => write!(
                f,
                "TLS certificate endpoint returned unsuccessful status: {status}"
            ),
            Self::Read(error) => write!(
                f,
                "Failed to read the HTTP response from TLS certificate endpoint: {error}"
            ),
            Self::Json(error) => write!(
                f,
                "Failed to parse the HTTP response from TLS certificate endpoint: {error}"
            ),
            Self::Chain(error) => write!(
                f,
                "Failed to parse the TLS certificate chain from TLS endpoint response: {error}"
            ),
            Self::EmptyChain => {
                f.write_str("The TLS endpoint response has no certificate in its chain")
            }
            Self::PrivateKey(error) => write!(
                f,
                "Failed to parse the TLS private key from TLS endpoint response: {error}"
            ),
            Self::LoadKey(error) => write!(f, "Failed to load the TLS private key: {error}"),
            Self::KeyMismatch(error) => write!(
                f,
                "The TLS private key is not that of the certificate: {error}"
            ),
        }
    }
}

impl std::error::Error for FetchError {}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type HttpsClient =
    HyperClient<hyper_rustls::HttpsConnector<HttpConnector>, Empty<bytes::Bytes>>;

/// Requests a certificate and its private key from `url` and loads them.
async fn request_certified_key(
    client: &HttpsClient,
    url: hyper::Uri,
    event_sink: &Arc<CompositeEventSink>,
) -> Result<Arc<CertifiedKey>, FetchError> {
    let request = hyper::Request::get(url)
        .body(Empty::new())
        .map_err(FetchError::Request)?;
    let start = Instant::now();
    let body = tokio::time::timeout(CERTIFICATE_REQUEST_TIMEOUT, send(client, request))
        .await
        .unwrap_or(Err(FetchError::TimedOut));
    emit_request_metrics(event_sink, start.elapsed(), body.is_ok());
    parse_certified_key(&body?)
}

/// Sends the request, and returns the body of a successful response.
async fn send(
    client: &HttpsClient,
    request: hyper::Request<Empty<bytes::Bytes>>,
) -> Result<bytes::Bytes, FetchError> {
    let response = client.request(request).await.map_err(FetchError::Send)?;
    if !response.status().is_success() {
        return Err(FetchError::Status(response.status()));
    }
    let body = Limited::new(response.into_body(), MAX_RESPONSE_LEN)
        .collect()
        .await
        .map_err(FetchError::Read)?;
    Ok(body.to_bytes())
}

fn emit_request_metrics(
    event_sink: &Arc<CompositeEventSink>,
    duration: std::time::Duration,
    is_success: bool,
) {
    let status = || {
        let status = if is_success { "success" } else { "error" };
        vec![("status", MetricAttributeValue::StaticStr(status))]
    };
    emit_metric(
        event_sink,
        "ferric.tls_http.request_duration_seconds",
        Measurement::Histogram {
            buckets: None,
            sample: UnsignedOrFloat::F64(duration.as_secs_f64()),
        },
        Some("s"),
        Some("HTTP request duration for TLS certificate endpoint"),
        status(),
    );
    emit_metric(
        event_sink,
        "ferric.tls_http.requests_total",
        Measurement::Counter(UnsignedOrFloat::U64(1)),
        None,
        Some("Total HTTP requests to TLS certificate endpoint"),
        status(),
    );
}

/// Parses the JSON response of the endpoint, and loads its certificate chain and
/// private key.
fn parse_certified_key(body: &[u8]) -> Result<Arc<CertifiedKey>, FetchError> {
    let body: TlsHttpResponse = serde_json::from_slice(body).map_err(FetchError::Json)?;
    let chain = rustls_pki_types::CertificateDer::pem_slice_iter(body.certificate.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(FetchError::Chain)?;
    if chain.is_empty() {
        return Err(FetchError::EmptyChain);
    }
    let private_key = rustls_pki_types::PrivateKeyDer::from_pem_slice(body.private_key.as_bytes())
        .map_err(FetchError::PrivateKey)?;
    let signing_key = rustls::crypto::aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(private_key)
        .map_err(FetchError::LoadKey)?;
    let certified_key = CertifiedKey::new(chain, signing_key);
    certified_key
        .keys_match()
        .map_err(FetchError::KeyMismatch)?;
    Ok(Arc::new(certified_key))
}

/// Whether `new` should replace `existing`: true when there is no existing
/// key, when either chain is empty, or when the leaf certificates differ.
fn leaf_changed(existing: Option<&CertifiedKey>, new: &CertifiedKey) -> bool {
    let Some(existing) = existing else {
        return true;
    };
    match (existing.cert.first(), new.cert.first()) {
        (Some(old_leaf), Some(new_leaf)) => old_leaf.as_ref() != new_leaf.as_ref(),
        _ => true,
    }
}

/// A client for one endpoint, which keeps its connections open.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn https_client(verification: Verification) -> Result<HttpsClient, BoxError> {
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(build_rustls_client_config(verification)?)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build();
    Ok(HyperClient::builder(TokioExecutor::new()).build(connector))
}

/// Most hostnames of a host block with an error to report. Clients choose the
/// hostnames, so the number has to have a limit.
const MAX_REPORTED_ERRORS: usize = 1000;

/// The on-demand state of one host block. A reload shares it with the new
/// configuration when the settings are the same, and otherwise starts empty,
/// so certificates never outlive the endpoints that approved them.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct OnDemandHost {
    config: TlsHttpOnDemandConfigData,
    client: HttpsClient,
    /// The approval endpoint, if any, with its own client.
    ask: Option<(AskEndpoint, HttpsClient)>,
    certificates: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    /// Why hostnames have no certificate.
    errors: RwLock<HashMap<String, String>>,
    requests: RequestLog<String>,
}

impl OnDemandHost {
    pub(crate) fn new(config: TlsHttpOnDemandConfigData) -> Result<Self, BoxError> {
        let ask = config
            .ask
            .as_ref()
            .map(|ask| https_client(ask.verification).map(|client| (ask.endpoint.clone(), client)))
            .transpose()?;
        Ok(Self {
            client: https_client(config.endpoint.verification)?,
            ask,
            config,
            certificates: RwLock::default(),
            errors: RwLock::default(),
            requests: RequestLog::new([]),
        })
    }

    pub(crate) const fn config(&self) -> &TlsHttpOnDemandConfigData {
        &self.config
    }

    /// Why `sni` has no certificate, if an attempt to get one failed.
    pub(crate) fn error(&self, sni: &str) -> Option<String> {
        self.errors.read().get(sni).cloned()
    }

    fn record_error(&self, sni: &str, message: String) {
        let mut errors = self.errors.write();
        if errors.len() >= MAX_REPORTED_ERRORS && !errors.contains_key(sni) {
            errors.clear();
        }
        errors.insert(sni.to_string(), message);
    }

    fn install(&self, sni: &str, certified_key: Arc<CertifiedKey>) {
        self.prepare_ocsp(sni, &certified_key);
        self.certificates
            .write()
            .insert(sni.to_string(), certified_key);
        self.errors.write().remove(sni);
    }

    /// Reports the expiry of the certificates that this host has.
    pub(crate) fn report_expiry(&self, event_sink: &Arc<CompositeEventSink>) {
        for (sni, certified_key) in &*self.certificates.read() {
            report_expiry(event_sink, sni, certified_key);
        }
    }

    /// Requests the certificate of `sni`, with the hostname in the query.
    async fn fetch(
        &self,
        sni: &str,
        event_sink: &Arc<CompositeEventSink>,
    ) -> Result<Arc<CertifiedKey>, FetchError> {
        let url = self
            .config
            .endpoint
            .url
            .for_domain(sni)
            .map_err(FetchError::Request)?;
        request_certified_key(&self.client, url, event_sink).await
    }

    /// Prepares OCSP stapling for the new certificate of `sni`.
    fn prepare_ocsp(&self, sni: &str, certified_key: &CertifiedKey) {
        let ocsp_handle = self
            .config
            .is_ocsp_enabled
            .then(ferric_ocsp::get_service_handle);
        ferric_ocsp::on_certificate_installed(ocsp_handle.as_ref(), sni, &certified_key.cert);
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
    fn resolve(&self, client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?;

        if let Some(certificate) = self.host.certificates.read().get(sni) {
            return Some(certificate.clone());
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
        "ferric-tls-http",
        request_attributes(),
    );
    emit_metric(
        event_sink,
        "ferric.tls_http.on_demand_requests_total",
        Measurement::Counter(UnsignedOrFloat::U64(1)),
        Some("{request}"),
        Some("Total on-demand certificate requests"),
        vec![],
    );

    if !is_issuance_allowed(sni_hostname, host, event_sink).await {
        return None;
    }

    let certified_key = match host.fetch(sni_hostname, event_sink).await {
        Ok(certified_key) => certified_key,
        Err(error) => {
            host.record_error(sni_hostname, error.log(event_sink, sni_hostname));
            return None;
        }
    };

    report_expiry(event_sink, sni_hostname, &certified_key);
    host.install(sni_hostname, certified_key);

    emit_log(
        event_sink,
        LogLevel::Info,
        "On-demand certificate fetched",
        &format!("On-demand TLS certificate fetched for {sni_hostname}:{port}"),
        "ferric-tls-http",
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
    host: &OnDemandHost,
    event_sink: &Arc<CompositeEventSink>,
) -> bool {
    let Some((endpoint, client)) = &host.ask else {
        return true;
    };
    match check_ask_endpoint(sni_hostname, endpoint, client).await {
        Ok(true) => true,
        Ok(false) => {
            host.record_error(
                sni_hostname,
                "The approval endpoint refused a certificate for the hostname".to_string(),
            );
            emit_log(
                event_sink,
                LogLevel::Error,
                "Certificate issuance denied",
                &format!("The TLS certificate cannot be issued for \"{sni_hostname}\" hostname"),
                "ferric-tls-http",
                vec![(
                    "tls.sni",
                    LogAttributeValue::String(sni_hostname.to_string()),
                )],
            );
            false
        }
        Err(err) => {
            host.record_error(sni_hostname, format!("Approval endpoint error: {err}"));
            emit_log(
                event_sink,
                LogLevel::Error,
                "Ask endpoint error",
                &format!(
                    "Error while determining if the TLS certificate can be issued for \
                     \"{sni_hostname}\" hostname: {err}"
                ),
                "ferric-tls-http",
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
        let event_sink = event_sink.read().clone();

        match host.fetch(&sni, &event_sink).await {
            Ok(new) => {
                let is_changed =
                    leaf_changed(host.certificates.read().get(&sni).map(AsRef::as_ref), &new);
                if is_changed {
                    host.install(&sni, new.clone());
                    report_refresh(&event_sink, &sni, &new);
                }
            }
            Err(error) => {
                let _certificate_stays = error.log(&event_sink, &sni);
                emit_refreshed_metric(&event_sink, "error");
            }
        }

        emit_next_refresh_metric(&event_sink, refresh_interval);
    }
}

fn report_expiry(event_sink: &Arc<CompositeEventSink>, host: &str, certified_key: &CertifiedKey) {
    if let Some(leaf) = certified_key.cert.first() {
        observability::emit_certificate_not_after(
            event_sink,
            observability::CertificateProvider::Http,
            host,
            leaf,
        );
    }
}

/// Logs and counts a certificate that replaced the one of `host`.
fn report_refresh(event_sink: &Arc<CompositeEventSink>, host: &str, certified_key: &CertifiedKey) {
    report_expiry(event_sink, host, certified_key);
    emit_log(
        event_sink,
        LogLevel::Info,
        "TLS-HTTP certificate refreshed",
        &format!("TLS certificate refreshed successfully from HTTP endpoint for {host}"),
        "ferric-tls-http",
        vec![(
            "ferric.tls_http.host",
            LogAttributeValue::String(host.to_string()),
        )],
    );
    emit_refreshed_metric(event_sink, "success");
}

fn emit_refreshed_metric(event_sink: &Arc<CompositeEventSink>, status: &'static str) {
    emit_metric(
        event_sink,
        "ferric.tls_http.certificates_refreshed_total",
        Measurement::Counter(UnsignedOrFloat::U64(1)),
        None,
        Some("Total TLS certificate refresh outcomes from HTTP endpoint"),
        vec![("status", MetricAttributeValue::StaticStr(status))],
    );
}

fn emit_next_refresh_metric(
    event_sink: &Arc<CompositeEventSink>,
    refresh_interval: std::time::Duration,
) {
    emit_metric(
        event_sink,
        "ferric.tls_http.next_refresh_seconds",
        Measurement::Gauge(MetricValue::U64(refresh_interval.as_secs())),
        Some("s"),
        Some("Seconds until next certificate refresh"),
        vec![],
    );
}

/// Asks the approval endpoint whether `domain` can have a certificate.
async fn check_ask_endpoint(
    domain: &str,
    endpoint: &AskEndpoint,
    client: &HttpsClient,
) -> Result<bool, BoxError> {
    let request = client.request(endpoint.request(domain)?);
    let response = tokio::time::timeout(ASK_TIMEOUT, request).await??;
    Ok(response.status().is_success())
}

/// A certificate endpoint to poll for `host`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PolledHost {
    pub endpoint: CertEndpoint,
    pub client: HttpsClient,
    pub certified_key: CertifiedKeyLock,
    pub error_message: ErrorMessageLock,
    pub host: String,
    pub ocsp_handle: Option<OcspServiceHandle>,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn fetch_tls_cert_loop(polled: PolledHost, event_sink: EventSinkLock) {
    // The query can hold a credential.
    let url = polled.endpoint.url.uri();
    let url = format!(
        "{}://{}{}",
        url.scheme_str().unwrap_or_default(),
        url.host().unwrap_or_default(),
        url.path()
    );
    let first_event_sink = event_sink.read().clone();
    emit_log(
        &first_event_sink,
        LogLevel::Info,
        "TLS-HTTP polling started",
        &format!("TLS-HTTP certificate polling started for {url}"),
        "ferric-tls-http",
        vec![("ferric.tls_http.url", LogAttributeValue::String(url))],
    );

    loop {
        let current_event_sink = event_sink.read().clone();
        poll_cert_once(&polled, &current_event_sink).await;
        tokio::time::sleep(polled.endpoint.refresh_interval).await;
    }
}

/// Fetches the certificate once and installs it when its leaf changed.
async fn poll_cert_once(polled: &PolledHost, event_sink: &Arc<CompositeEventSink>) {
    let host = &polled.host;
    let url = polled.endpoint.url.uri().clone();
    match request_certified_key(&polled.client, url, event_sink).await {
        Ok(new) => {
            let is_changed = leaf_changed(
                polled.certified_key.read().as_ref().map(AsRef::as_ref),
                &new,
            );
            if is_changed {
                ferric_ocsp::on_certificate_installed(polled.ocsp_handle.as_ref(), host, &new.cert);
                *polled.certified_key.write() = Some(new.clone());
                report_refresh(event_sink, host, &new);
            }
            *polled.error_message.write() = None;
        }
        Err(error) => {
            *polled.error_message.write() = Some(error.log(event_sink, host));
            emit_refreshed_metric(event_sink, "error");
        }
    }

    emit_next_refresh_metric(event_sink, polled.endpoint.refresh_interval);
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
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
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
                    rustls::crypto::aws_lc_rs::default_provider()
                        .signature_verification_algorithms
                        .supported_schemes()
                }
            }

            Ok(ferric_tls::builder::client_config_builder()?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerifier))
                .with_no_client_auth())
        }
        Verification::Enabled => {
            let root_store = ferric_tls::config::default_server_roots()?;

            Ok(ferric_tls::builder::client_config_builder()?
                .with_root_certificates(root_store)
                .with_no_client_auth())
        }
    }
}

#[cfg(test)]
mod tests {
    use ferric_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };

    use super::*;
    use crate::config::{Mode, TlsHttpConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// An on-demand host with both endpoints at `address`.
    fn host(address: std::net::SocketAddr) -> OnDemandHost {
        let entry = |value| {
            vec![ServerConfigurationDirectiveEntry {
                args: vec![value],
                ..Default::default()
            }]
        };
        let url = |path: &str| {
            entry(ServerConfigurationValue::String(
                format!("http://{address}/{path}"),
                None,
            ))
        };
        let directives = [
            ("url".to_string(), url("cert")),
            ("on_demand_ask".to_string(), url("ask")),
            (
                "on_demand".to_string(),
                entry(ServerConfigurationValue::Boolean(true, None)),
            ),
        ];
        let config = TlsHttpConfig::from_config(&ServerConfigurationBlock {
            directives: Arc::new(directives.into_iter().collect()),
            ..Default::default()
        })
        .unwrap();
        let Mode::OnDemand { ask } = config.mode else {
            panic!("expected on-demand mode");
        };
        OnDemandHost::new(TlsHttpOnDemandConfigData {
            endpoint: config.endpoint,
            ask,
            filters: ferric_core::config::ServerConfigurationHostFilters::default(),
            port: 443,
            is_ocsp_enabled: false,
        })
        .unwrap()
    }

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

        let host = Arc::new(host(address));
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
            Arc::new(RwLock::new(Arc::new(CompositeEventSink::new(vec![])))),
        ));

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !certificates.read().contains_key("good.example") {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(certificates.read().len(), 1);
        task.abort();
    }

    // Requirement: requests to an endpoint that never answers end. The paused
    // clock jumps to the next timer once nothing else can run.
    #[tokio::test(start_paused = true)]
    async fn requests_to_a_silent_endpoint_time_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, String::new()));
        let event_sink = Arc::new(CompositeEventSink::new(vec![]));

        let host = host(address);
        assert!(!is_issuance_allowed("slow.example", &host, &event_sink).await);
        assert!(host.error("slow.example").is_some());
        let certificate = host.fetch("slow.example", &event_sink).await;
        assert!(matches!(certificate, Err(FetchError::TimedOut)));
    }

    /// Counts the requests by the status in the metric.
    #[derive(Default)]
    struct RequestCounter(parking_lot::Mutex<Vec<String>>);

    impl ferric_observability::EventSink for RequestCounter {
        fn emit(&self, event: ferric_observability::Event) {
            if let ferric_observability::Event::Metric(metric) = event
                && metric.name == "ferric.tls_http.requests_total"
            {
                self.0.lock().push(format!("{:?}", metric.attributes));
            }
        }
    }

    // Requirement: a response that cannot be used is an error, which the
    // resolver reports for its hostname, and each request counts once with its
    // outcome.
    #[tokio::test]
    async fn unusable_responses_are_errors() {
        let key = rcgen::KeyPair::generate().unwrap();
        let other_key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        let body = |key: &rcgen::KeyPair, certificate: &str| {
            serde_json::json!({
                "private_key": key.serialize_pem(),
                "certificate": certificate,
            })
            .to_string()
        };
        for (body, sni, expected, status) in [
            (
                body(&key, &certificate.pem()),
                "good.example",
                None,
                "success",
            ),
            (
                body(&key, &certificate.pem()),
                "refused.example",
                Some("unsuccessful status"),
                "error",
            ),
            (
                " ".repeat(MAX_RESPONSE_LEN + 1),
                "good.example",
                Some("Failed to read"),
                "error",
            ),
            (
                body(&key, ""),
                "good.example",
                Some("no certificate"),
                "success",
            ),
            (
                body(&other_key, &certificate.pem()),
                "good.example",
                Some("not that of the certificate"),
                "success",
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut host = host(listener.local_addr().unwrap());
            host.ask = None;
            let host = Arc::new(host);
            let server = tokio::spawn(serve(listener, body));
            let counter = Arc::new(RequestCounter::default());
            let event_sink = Arc::new(CompositeEventSink::new(vec![counter.clone()]));

            let handled =
                handle_on_demand_request(sni, &host, &Arc::new(RwLock::new(event_sink))).await;

            assert_eq!(handled.is_some(), expected.is_none());
            assert_eq!(
                host.certificates.read().len(),
                usize::from(expected.is_none())
            );
            let error = host.error(sni);
            assert_eq!(error.is_some(), expected.is_some());
            if let Some(expected) = expected {
                assert!(error.unwrap().contains(expected), "{expected}");
            }
            let statuses = std::mem::take(&mut *counter.0.lock());
            assert_eq!(statuses.len(), 1);
            assert!(statuses[0].contains(status), "{statuses:?}");
            server.abort();
        }
    }

    // Requirement: clients choose the hostnames, so they cannot fill the memory
    // with errors.
    #[test]
    fn the_number_of_reported_errors_is_limited() {
        let host = host(([127, 0, 0, 1], 1).into());
        for index in 0..=MAX_REPORTED_ERRORS {
            host.record_error(&format!("host{index}.example"), "error".to_string());
        }
        assert!(host.errors.read().len() <= MAX_REPORTED_ERRORS);
        let last = format!("host{MAX_REPORTED_ERRORS}.example");
        assert_eq!(host.error(&last).as_deref(), Some("error"));
    }
}
