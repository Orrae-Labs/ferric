//! Unified TLS observability helpers shared by every TLS provider.
//!
//! All certificate providers (`manual`, `acme`, `http`, `local`) emit a
//! single, consistent gauge once a certificate is mounted into the in-memory
//! `rustls` context. The metric name, attribute set, and value semantics are
//! owned by this module so providers do not need to know them.

use std::sync::Arc;
use std::time::Duration;

use ferric_observability::{
    CompositeEventSink, Event, LevelEnd, LevelGuard, LevelMetric, Measurement,
    MetricAttributeValue, MetricEvent, MetricValue, UnsignedOrFloat,
};
use num_bigint::ToBigInt;
use rustls::client::EchStatus;
use rustls_pki_types::CertificateDer;

/// Name of the unified certificate `notAfter` gauge emitted by every TLS
/// provider when a certificate is mounted into the in-memory context.
pub const METRIC_NAME: &str = "ferric.tls.certificate_not_after";

/// The TLS provider that mounted a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateProvider {
    Manual,
    Acme,
    AcmeMerkleTree,
    Http,
    Local,
}

impl CertificateProvider {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Acme => "acme",
            Self::AcmeMerkleTree => "acme_merkle_tree",
            Self::Http => "http",
            Self::Local => "local",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeResult {
    Success,
    Error,
}

impl HandshakeResult {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Error => "error",
        }
    }
}

/// What became of the Encrypted Client Hello of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EchOutcome {
    Accepted,
    /// The client offered it, but no key of the server fits. Some clients send random
    /// data when they have no key for the host, which looks the same.
    NotAccepted,
    NotOffered,
}

impl EchOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::NotAccepted => "not_accepted",
            Self::NotOffered => "not_offered",
        }
    }
}

impl From<EchStatus> for EchOutcome {
    fn from(status: EchStatus) -> Self {
        match status {
            EchStatus::Accepted => Self::Accepted,
            EchStatus::Rejected | EchStatus::Grease | EchStatus::Offered => Self::NotAccepted,
            EchStatus::NotOffered => Self::NotOffered,
        }
    }
}

/// Emit a `ferric.tls.certificate_not_after` gauge for a freshly mounted
/// certificate.
///
/// - `host`: the SNI hostname or IP literal the certificate is bound to.
/// - `leaf`: the first (end-entity) certificate of the chain.
///
/// If the leaf cannot be parsed as an X.509 certificate the function is a
/// silent no-op; the rest of the code path will fail to install the cert
/// anyway, so there is nothing useful to report here.
pub fn emit_certificate_not_after(
    event_sink: &Arc<CompositeEventSink>,
    provider: CertificateProvider,
    host: &str,
    leaf: &CertificateDer<'_>,
) {
    if event_sink.is_empty() {
        return;
    }

    let Ok(cert) = rasn::der::decode::<rasn_pkix::Certificate>(leaf.as_ref()) else {
        return;
    };

    let not_after = match cert.tbs_certificate.validity.not_after {
        rasn_pkix::Time::General(t) => t.timestamp(),
        rasn_pkix::Time::Utc(t) => t.timestamp(),
    };
    // A notAfter before the Unix epoch is treated as already expired.
    let not_after = u64::try_from(not_after).unwrap_or(0);
    let Some(serial) = cert
        .tbs_certificate
        .serial_number
        .to_bigint()
        .and_then(|i| i.to_biguint())
    else {
        return;
    };
    let serial_hex = serial.to_str_radix(16);

    event_sink.emit(Event::Metric(MetricEvent {
        name: METRIC_NAME,
        attributes: vec![
            (
                "ferric.host",
                MetricAttributeValue::String(host.to_string()),
            ),
            (
                "ferric.tls.provider",
                MetricAttributeValue::StaticStr(provider.as_str()),
            ),
            (
                "crypto.certificate.serial_number",
                MetricAttributeValue::String(serial_hex),
            ),
        ],
        measurement: Measurement::Gauge(MetricValue::U64(not_after)),
        unit: Some("s"),
        description: Some("Certificate `notAfter` field as Unix epoch seconds"),
        trace_context: None,
    }));
}

pub const HANDSHAKE_DURATION_METRIC: &str = "ferric.tls.handshake.duration";

pub const HANDSHAKE_TOTAL_METRIC: &str = "ferric.tls.handshake.total";

static CONNECTIONS_ACTIVE: LevelMetric = LevelMetric {
    name: "ferric.tls.connections.active",
    unit: "{connection}",
    description: "Currently open TLS connections",
};

/// Emit a `ferric.tls.handshake.duration` histogram for a TLS handshake.
///
/// - `event_sink`: the per-host `CompositeEventSink`.
/// - `host`: the SNI hostname or `"_global"` for connections without SNI.
/// - `duration`: elapsed time for the handshake.
/// - `protocol_version`: negotiated protocol (e.g. `"TLSv1.3"`).
/// - `cipher_suite`: negotiated cipher suite (e.g. `"TLS_AES_256_GCM_SHA384"`).
pub fn emit_handshake_duration(
    event_sink: &CompositeEventSink,
    host: &str,
    duration: Duration,
    protocol_version: &str,
    cipher_suite: &str,
    result: HandshakeResult,
) {
    if event_sink.is_empty() {
        return;
    }

    event_sink.emit(Event::Metric(MetricEvent {
        name: HANDSHAKE_DURATION_METRIC,
        attributes: vec![
            (
                "ferric.host",
                MetricAttributeValue::String(host.to_string()),
            ),
            (
                "tls.protocol.version",
                MetricAttributeValue::String(protocol_version.to_string()),
            ),
            (
                "tls.cipher_suite",
                MetricAttributeValue::String(cipher_suite.to_string()),
            ),
            (
                "ferric.tls.handshake.result",
                MetricAttributeValue::StaticStr(result.as_str()),
            ),
        ],
        measurement: Measurement::Histogram {
            buckets: None,
            sample: UnsignedOrFloat::F64(duration.as_secs_f64()),
        },
        unit: Some("s"),
        description: Some("TLS handshake latency"),
        trace_context: None,
    }));
}

/// Counts a TLS handshake. `ech` is `None` if Encrypted Client Hello is off, or if the
/// handshake failed.
pub fn emit_handshake_total(
    event_sink: &CompositeEventSink,
    host: &str,
    result: HandshakeResult,
    ech: Option<EchOutcome>,
) {
    if event_sink.is_empty() {
        return;
    }

    let mut attributes = vec![
        (
            "ferric.host",
            MetricAttributeValue::String(host.to_string()),
        ),
        (
            "ferric.tls.handshake.result",
            MetricAttributeValue::StaticStr(result.as_str()),
        ),
    ];
    attributes.extend(ech.map(|ech| {
        let value = MetricAttributeValue::StaticStr(ech.as_str());
        ("ferric.tls.ech", value)
    }));
    event_sink.emit(Event::Metric(MetricEvent {
        name: HANDSHAKE_TOTAL_METRIC,
        attributes,
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some("{handshake}"),
        description: Some("Total TLS handshake attempts"),
        trace_context: None,
    }));
}

/// The certificates that a provider mounted while a configuration loaded. Their
/// expiry is reported when the modules start, as the event sinks of a new
/// configuration exist only after its hosts are loaded.
pub struct MountedCertificates {
    provider: CertificateProvider,
    /// The host and the leaf certificate.
    leaves: parking_lot::Mutex<Vec<(String, CertificateDer<'static>)>>,
}

impl MountedCertificates {
    #[must_use]
    pub const fn new(provider: CertificateProvider) -> Self {
        Self {
            provider,
            leaves: parking_lot::Mutex::new(Vec::new()),
        }
    }

    /// Forgets the certificates of the previous configuration. For
    /// [`ModuleLoader::prepare_configuration`](ferric_core::loader::ModuleLoader::prepare_configuration).
    pub fn begin_load(&self) {
        self.leaves.lock().clear();
    }

    pub fn add(&self, host: String, chain: &[CertificateDer<'static>]) {
        if let Some(leaf) = chain.first() {
            self.leaves.lock().push((host, leaf.clone()));
        }
    }
}

/// Reports the expiry of [`MountedCertificates`] when a configuration starts.
pub struct ExpiryReport {
    pub certificates: Arc<MountedCertificates>,
    /// The sink of the configuration that starts.
    pub event_sink: Arc<CompositeEventSink>,
}

impl ExpiryReport {
    fn emit(&self) {
        for (host, leaf) in &*self.certificates.leaves.lock() {
            emit_certificate_not_after(&self.event_sink, self.certificates.provider, host, leaf);
        }
    }
}

impl ferric_core::Module for ExpiryReport {
    fn name(&self) -> &'static str {
        "tls-certificate-expiry"
    }

    fn start(
        &self,
        _runtime: &mut ferric_core::runtime::Runtime,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.emit();
        Ok(())
    }
}

/// Counts a TLS connection as active until the guard is dropped.
pub fn hold_active_connection(event_sink: &CompositeEventSink, host: &str) -> LevelGuard {
    // Clients choose the names, so nothing stays of one that is not in use.
    event_sink.hold_level(
        &CONNECTIONS_ACTIVE,
        vec![(
            "ferric.host",
            MetricAttributeValue::String(host.to_string()),
        )],
        1,
        LevelEnd::Gone,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keeps the hosts of the expiry metrics.
    #[derive(Default)]
    struct ReportedHosts(parking_lot::Mutex<Vec<String>>);

    impl ferric_observability::EventSink for ReportedHosts {
        fn emit(&self, event: Event) {
            if let Event::Metric(metric) = event
                && metric.name == METRIC_NAME
            {
                for (name, value) in metric.attributes {
                    if let ("ferric.host", MetricAttributeValue::String(host)) = (name, value) {
                        self.0.lock().push(host);
                    }
                }
            }
        }
    }

    // Requirement: each configuration reports the expiry of its certificates to
    // its own sinks, and not that of certificates it does not have.
    #[test]
    fn the_expiry_is_reported_for_each_configuration() {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        let chain = [certificate.der().clone()];
        let certificates = Arc::new(MountedCertificates::new(CertificateProvider::Manual));
        for hosts in [vec!["a.example", "b.example"], vec!["b.example"]] {
            certificates.begin_load();
            for host in &hosts {
                certificates.add((*host).to_string(), &chain);
            }
            certificates.add("no-certificate.example".to_string(), &[]);
            let reported = Arc::new(ReportedHosts::default());
            ExpiryReport {
                certificates: certificates.clone(),
                event_sink: Arc::new(CompositeEventSink::new(vec![reported.clone()])),
            }
            .emit();
            assert_eq!(*reported.0.lock(), hosts);
        }
    }

    // Requirement: dashboards select on these attribute values.
    #[test]
    fn metric_attribute_values_are_stable() {
        let providers = [
            CertificateProvider::Manual,
            CertificateProvider::Acme,
            CertificateProvider::Http,
            CertificateProvider::Local,
        ];
        assert_eq!(
            providers.map(CertificateProvider::as_str),
            ["manual", "acme", "http", "local"]
        );
        assert_eq!(
            [HandshakeResult::Success, HandshakeResult::Error].map(HandshakeResult::as_str),
            ["success", "error"]
        );
        assert_eq!(
            [
                EchOutcome::Accepted,
                EchOutcome::NotAccepted,
                EchOutcome::NotOffered
            ]
            .map(EchOutcome::as_str),
            ["accepted", "not_accepted", "not_offered"]
        );
    }
}
