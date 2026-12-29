//! Unified TLS observability helpers shared by every TLS provider.
//!
//! All certificate providers (`manual`, `acme`, `http`, `local`) emit a
//! single, consistent gauge once a certificate is mounted into the in-memory
//! `rustls` context. The metric name, attribute set, and value semantics are
//! owned by this module so providers do not need to know them.

use std::sync::Arc;
use std::time::Duration;

use ferric_observability::{
    CompositeEventSink, Event, Measurement, MetricAttributeValue, MetricEvent, MetricValue,
    SignedOrFloat, UnsignedOrFloat,
};
use num_bigint::ToBigInt;
use rustls_pki_types::CertificateDer;

/// Name of the unified certificate `notAfter` gauge emitted by every TLS
/// provider when a certificate is mounted into the in-memory context.
pub const METRIC_NAME: &str = "ferron.tls.certificate_not_after";

/// The TLS provider that mounted a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateProvider {
    Manual,
    Acme,
    Http,
    Local,
}

impl CertificateProvider {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Acme => "acme",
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

/// Emit a `ferron.tls.certificate_not_after` gauge for a freshly mounted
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
                "ferron.host",
                MetricAttributeValue::String(host.to_string()),
            ),
            (
                "ferron.tls.provider",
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

pub const HANDSHAKE_DURATION_METRIC: &str = "ferron.tls.handshake.duration";

pub const HANDSHAKE_TOTAL_METRIC: &str = "ferron.tls.handshake.total";

pub const CONNECTIONS_ACTIVE_METRIC: &str = "ferron.tls.connections.active";

/// Emit a `ferron.tls.handshake.duration` histogram for a TLS handshake.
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
                "ferron.host",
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
                "ferron.tls.handshake.result",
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

pub fn emit_handshake_total(event_sink: &CompositeEventSink, host: &str, result: HandshakeResult) {
    if event_sink.is_empty() {
        return;
    }

    event_sink.emit(Event::Metric(MetricEvent {
        name: HANDSHAKE_TOTAL_METRIC,
        attributes: vec![
            (
                "ferron.host",
                MetricAttributeValue::String(host.to_string()),
            ),
            (
                "ferron.tls.handshake.result",
                MetricAttributeValue::StaticStr(result.as_str()),
            ),
        ],
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some("{handshake}"),
        description: Some("Total TLS handshake attempts"),
        trace_context: None,
    }));
}

pub fn emit_connections_active(event_sink: &CompositeEventSink, host: &str, delta: i64) {
    if event_sink.is_empty() {
        return;
    }

    event_sink.emit(Event::Metric(MetricEvent {
        name: CONNECTIONS_ACTIVE_METRIC,
        attributes: vec![(
            "ferron.host",
            MetricAttributeValue::String(host.to_string()),
        )],
        measurement: Measurement::UpDownCounter(SignedOrFloat::I64(delta)),
        unit: Some("{connection}"),
        description: Some("Currently open TLS connections"),
        trace_context: None,
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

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
    }
}
