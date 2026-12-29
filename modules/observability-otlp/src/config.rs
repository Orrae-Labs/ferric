use std::fmt;
use std::num::NonZeroUsize;
use std::time::Duration;

use http::Uri;

use ferric_core::config::ServerConfigurationBlock;
use ferric_observability::baggage::{BaggageKeyPromotion, SignalSet};

/// The transports of the OTLP specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Protocol {
    Grpc,
    HttpProtobuf,
    HttpJson,
}

impl Protocol {
    /// The protocol with this name in the configuration.
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name {
            "grpc" => Some(Self::Grpc),
            "http/protobuf" => Some(Self::HttpProtobuf),
            "http/json" => Some(Self::HttpJson),
            _ => None,
        }
    }

    /// The protocol of an endpoint without a `protocol` directive.
    fn default_for(endpoint: &Uri) -> Self {
        if endpoint.port_u16() == Some(4317) {
            Self::Grpc
        } else {
            Self::HttpProtobuf
        }
    }
}

/// An endpoint that is not an `http` or `https` URL.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct InvalidEndpoint;

impl fmt::Display for InvalidEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("must be an `http` or `https` URL with a host")
    }
}

impl std::error::Error for InvalidEndpoint {}

/// Reads the endpoint of a signal.
///
/// # Errors
///
/// Returns an error if the text is not an `http` or `https` URL with a host.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_endpoint(endpoint: &str) -> Result<Uri, InvalidEndpoint> {
    let uri: Uri = endpoint.parse().map_err(|_| InvalidEndpoint)?;
    let is_http = matches!(uri.scheme_str(), Some("http" | "https"));
    let has_host = uri.host().is_some_and(|host| !host.is_empty());
    if is_http && has_host {
        Ok(uri)
    } else {
        Err(InvalidEndpoint)
    }
}

/// Per-host configuration for a single OTLP signal (logs, metrics, or traces)
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SignalConfig {
    pub endpoint: Uri,
    pub protocol: Protocol,
    pub authorization: Option<String>,
    /// Batch flush interval override for logs/traces (`export_interval`).
    pub export_interval: Option<Duration>,
    /// Batch size override for logs/traces (`export_batch_size`).
    pub export_batch_size: Option<NonZeroUsize>,
    /// Metrics collection interval override (`read_interval`).
    pub read_interval: Option<Duration>,
    /// Compress export requests with gzip (`gzip`).
    pub gzip: bool,
    /// Attach the last sampled measurement per series as an exemplar
    /// (`exemplars`; default `true`).
    pub exemplars: Option<bool>,
    /// Aggregate histograms with the exponential (native) layout
    /// (`native_histograms`; default `true`). When `false`, histograms use
    /// explicit bucket boundaries.
    pub native_histograms: Option<bool>,
}

/// Shared configuration for an OTLP backend instance
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct OtlpBackendConfig {
    pub service_name: String,
    pub no_verify: bool,
    pub logs: Option<SignalConfig>,
    pub metrics: Option<SignalConfig>,
    pub traces: Option<SignalConfig>,
    pub baggage_promotions: Vec<BaggageKeyPromotion>,
    pub authorization: Option<String>,
}

impl OtlpBackendConfig {
    #[inline]
    pub(crate) fn parse_config(config: &ServerConfigurationBlock) -> Self {
        let service_name = config
            .get_value("service_name")
            .and_then(|v| v.as_str())
            .unwrap_or("ferric")
            .to_string();

        let no_verify = config.get_flag("no_verification");

        let logs = SignalConfig::parse_config(config, "logs");
        let metrics = SignalConfig::parse_config(config, "metrics");
        let traces = SignalConfig::parse_config(config, "traces");
        let baggage_promotions = parse_baggage_promotions(config);
        let authorization = config
            .get_value("authorization")
            .and_then(|v| v.as_str())
            .map(std::string::ToString::to_string);

        Self {
            service_name,
            no_verify,
            logs,
            metrics,
            traces,
            baggage_promotions,
            authorization,
        }
    }
}

impl SignalConfig {
    #[inline]
    fn parse_config(parent: &ServerConfigurationBlock, signal_directive: &str) -> Option<Self> {
        let entries = parent.directives.get(signal_directive)?;
        let entry = entries.last()?;
        // Validation refuses a missing or invalid endpoint.
        let endpoint = parse_endpoint(entry.args.first()?.as_str()?).ok()?;
        let default_protocol = Protocol::default_for(&endpoint);

        let Some(children) = entry.children.as_ref() else {
            return Some(Self {
                endpoint,
                protocol: default_protocol,
                authorization: None,
                export_interval: None,
                export_batch_size: None,
                read_interval: None,
                gzip: false,
                exemplars: None,
                native_histograms: None,
            });
        };

        let protocol = children
            .get_value("protocol")
            .and_then(|v| v.as_str())
            .and_then(Protocol::from_name)
            .unwrap_or(default_protocol);

        let authorization = children
            .get_value("authorization")
            .and_then(|v| v.as_str())
            .map(|s: &str| s.to_string());

        let export_interval = children
            .get_value("export_interval")
            .and_then(ferric_core::config::ServerConfigurationValue::as_duration);

        let export_batch_size = children
            .get_value("export_batch_size")
            .and_then(ferric_core::config::ServerConfigurationValue::as_number)
            // A negative size, or one beyond `usize` on this target, saturates.
            .and_then(|n| usize::try_from(n).map_or(Some(NonZeroUsize::MAX), NonZeroUsize::new));

        let read_interval = children
            .get_value("read_interval")
            .and_then(ferric_core::config::ServerConfigurationValue::as_duration);

        let gzip = children.get_flag("gzip");

        let exemplars = children
            .directives
            .get("exemplars")
            .and_then(|entries| entries.last())
            .map(ferric_core::config::ServerConfigurationDirectiveEntry::get_flag);

        let native_histograms = children
            .directives
            .get("native_histograms")
            .and_then(|entries| entries.last())
            .map(ferric_core::config::ServerConfigurationDirectiveEntry::get_flag);

        Some(Self {
            endpoint,
            protocol,
            authorization,
            export_interval,
            export_batch_size,
            read_interval,
            gzip,
            exemplars,
            native_histograms,
        })
    }
}

/// Parse the `baggage` directive from the OTLP config block.
///
/// Expected format:
/// ```text
/// baggage {
///     key "tenant.id" {
///         attribute "tenant.id"
///         signals traces logs
///         max_distinct 1000
///     }
/// }
/// ```
#[inline]
fn parse_baggage_promotions(config: &ServerConfigurationBlock) -> Vec<BaggageKeyPromotion> {
    let Some(baggage_entries) = config.directives.get("baggage") else {
        return Vec::new();
    };
    let Some(baggage_block) = baggage_entries.last().and_then(|e| e.children.as_ref()) else {
        return Vec::new();
    };

    let Some(key_entries) = baggage_block.directives.get("key") else {
        return Vec::new();
    };

    let mut promotions = Vec::new();
    for key_entry in key_entries {
        let Some(baggage_key) = key_entry.args.first().and_then(|v| v.as_str()) else {
            continue;
        };

        let children = key_entry.children.as_ref();

        let attribute_name = children
            .and_then(|c| c.get_value("attribute"))
            .and_then(|v| v.as_str())
            .map(std::string::ToString::to_string);

        let signals = children.map_or(SignalSet::ALL, parse_signal_set);

        let max_distinct = BaggageKeyPromotion::parse_max_distinct(children);

        promotions.push(BaggageKeyPromotion {
            baggage_key: baggage_key.to_string(),
            attribute_name,
            signals,
            max_distinct,
        });
    }

    promotions
}

/// The signals that the arguments of a `signals` directive name, or every signal
/// if they name none.
#[inline]
fn parse_signal_set(children: &ServerConfigurationBlock) -> SignalSet {
    let named = children
        .directives
        .get("signals")
        .and_then(|entries| entries.last())
        .into_iter()
        .flat_map(|entry| &entry.args)
        .fold(SignalSet::empty(), |set, arg| match arg.as_str() {
            Some("traces") => set.insert(SignalSet::TRACES),
            Some("logs") => set.insert(SignalSet::LOGS),
            Some("metrics") => set.insert(SignalSet::METRICS),
            Some(_) | None => set,
        });
    if named == SignalSet::empty() {
        SignalSet::ALL
    } else {
        named
    }
}
