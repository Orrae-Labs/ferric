use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};

use ferric_core::config::validator::first_entry_span;
use ferric_core::config::{
    SecretError, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
    ServerConfigurationSpan,
};
use ferric_observability::baggage::{BaggageKeyPromotion, SignalSet};

const DEFAULT_LISTEN: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 8889);

/// How an endpoint writes its metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum EndpointFormat {
    /// The text format of `OpenMetrics`, which has no native histograms.
    Text,
    /// The delimited protobuf format of Prometheus.
    Protobuf { native_histograms: bool },
}

impl EndpointFormat {
    pub(crate) const fn has_native_histograms(self) -> bool {
        match self {
            Self::Text => false,
            Self::Protobuf { native_histograms } => native_histograms,
        }
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PrometheusBackendConfig {
    pub(crate) listen: SocketAddr,
    pub(crate) format: EndpointFormat,
    pub(crate) auth_token: Option<String>,
}

/// Why a `prometheus` block describes no endpoint.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum InvalidEndpoint {
    Listen,
    Format,
    NativeHistogramsInText,
    Token(SecretError),
}

impl InvalidEndpoint {
    const fn directive(&self) -> &'static str {
        match self {
            Self::Listen => "endpoint_listen",
            Self::Format => "endpoint_format",
            Self::NativeHistogramsInText => "endpoint_native_histograms",
            Self::Token(_) => "endpoint_auth_token",
        }
    }

    /// Where the directive is in the block that was parsed.
    pub(crate) fn span(&self, block: &ServerConfigurationBlock) -> Option<ServerConfigurationSpan> {
        first_entry_span(block, self.directive())
    }
}

impl fmt::Display for InvalidEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Invalid `{}` - ", self.directive())?;
        match self {
            Self::Listen => {
                f.write_str("must be an IP address with a port, such as `127.0.0.1:8889`")
            }
            Self::Format => f.write_str("must be `text` or `protobuf`"),
            Self::NativeHistogramsInText => f.write_str(
                "the text format has no native histograms; use `endpoint_format protobuf`",
            ),
            Self::Token(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for InvalidEndpoint {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Listen | Self::Format | Self::NativeHistogramsInText => None,
            Self::Token(error) => Some(error),
        }
    }
}

/// The text of a directive, `None` if the block does not have the directive, and
/// an empty text if its value is missing or no text.
fn text<'block>(block: &'block ServerConfigurationBlock, directive: &str) -> Option<&'block str> {
    let entry = block.directives.get(directive)?.last()?;
    let value = entry.get_value().and_then(|value| value.as_str());
    Some(value.unwrap_or_default())
}

/// The address of the endpoint that a `prometheus` block uses.
///
/// # Errors
///
/// Returns an error if `endpoint_listen` is no IP address with a port.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn listen_address(
    block: &ServerConfigurationBlock,
) -> Result<SocketAddr, InvalidEndpoint> {
    text(block, "endpoint_listen").map_or(Ok(DEFAULT_LISTEN), |address| {
        address.parse().map_err(|_| InvalidEndpoint::Listen)
    })
}

impl PrometheusBackendConfig {
    /// # Errors
    ///
    /// Returns an error if the endpoint could not do what the block says. This
    /// includes a missing or empty `endpoint_auth_token`, since the endpoint would
    /// be open to everyone.
    pub(crate) fn parse(block: &ServerConfigurationBlock) -> Result<Self, InvalidEndpoint> {
        let native_histograms = block.get_flag("endpoint_native_histograms");
        let format = match text(block, "endpoint_format") {
            None | Some("text") if native_histograms => {
                return Err(InvalidEndpoint::NativeHistogramsInText);
            }
            None | Some("text") => EndpointFormat::Text,
            Some("protobuf") => EndpointFormat::Protobuf { native_histograms },
            Some(_) => return Err(InvalidEndpoint::Format),
        };
        let auth_token = block
            .directives
            .get("endpoint_auth_token")
            .and_then(|entries| entries.last())
            .map(ServerConfigurationDirectiveEntry::get_secret)
            .transpose()
            .map_err(InvalidEndpoint::Token)?;
        Ok(Self {
            listen: listen_address(block)?,
            format,
            auth_token,
        })
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_baggage_promotions(
    config: &ServerConfigurationBlock,
) -> Vec<BaggageKeyPromotion> {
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

        let max_distinct = BaggageKeyPromotion::parse_max_distinct(children);

        promotions.push(BaggageKeyPromotion {
            baggage_key: baggage_key.to_string(),
            attribute_name,
            signals: SignalSet::METRICS,
            max_distinct,
        });
    }

    promotions
}
