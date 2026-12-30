use std::collections::HashMap;
use std::time::Duration;

use ferric_core::config::validator::{ConfigurationValidationError, first_entry_span};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationHostFilters, ServerConfigurationValue,
};
use ferric_tls::endpoint::{AskEndpoint, HttpEndpoint, InvalidEndpoint};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TlsHttpConfig {
    pub endpoint: CertEndpoint,
    pub mode: Mode,
}

#[derive(Clone, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CertEndpoint {
    pub url: HttpEndpoint,
    pub verification: Verification,
    pub refresh_interval: Duration,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Mode {
    Polled,
    OnDemand { ask: Option<AskSettings> },
}

/// The approval endpoint asked before an on-demand certificate is fetched.
#[derive(Clone, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AskSettings {
    pub endpoint: AskEndpoint,
    pub verification: Verification,
}

/// Whether the HTTPS client checks the server certificate of an endpoint.
#[derive(Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Verification {
    Enabled,
    Disabled,
}

impl Verification {
    fn from_no_verification_flag(config: &ServerConfigurationBlock, name: &str) -> Self {
        if config.get_flag(name) {
            Self::Disabled
        } else {
            Self::Enabled
        }
    }
}

const DEFAULT_REFRESH_INTERVAL: Duration = Duration::from_hours(1);

impl TlsHttpConfig {
    pub(crate) fn from_config(
        config: &ServerConfigurationBlock,
    ) -> Result<Self, InvalidTlsHttpConfig> {
        let url = HttpEndpoint::from_directive(config, "url")
            .map_err(InvalidTlsHttpConfig::Endpoint)?
            .ok_or(InvalidTlsHttpConfig::MissingUrl)?;
        let verification = Verification::from_no_verification_flag(config, "no_verification");
        // An unusable value is an error in polling mode too.
        let ask = AskEndpoint::from_config(config).map_err(InvalidTlsHttpConfig::Endpoint)?;
        let mode = if config.get_flag("on_demand") {
            Mode::OnDemand {
                ask: ask.map(|endpoint| AskSettings {
                    endpoint,
                    verification: Verification::from_no_verification_flag(
                        config,
                        "on_demand_ask_no_verification",
                    ),
                }),
            }
        } else {
            Mode::Polled
        };
        Ok(Self {
            endpoint: CertEndpoint {
                url,
                verification,
                refresh_interval: refresh_interval(config)?,
            },
            mode,
        })
    }
}

fn refresh_interval(config: &ServerConfigurationBlock) -> Result<Duration, InvalidTlsHttpConfig> {
    if !config.directives.contains_key("refresh_interval") {
        return Ok(DEFAULT_REFRESH_INTERVAL);
    }
    config
        .get_value("refresh_interval")
        .and_then(|value| {
            value.as_duration().or_else(|| {
                let text = value.as_string_with_interpolations(&HashMap::new())?;
                ServerConfigurationValue::String(text, None).as_duration()
            })
        })
        .filter(|interval| *interval >= Duration::from_secs(1))
        .ok_or(InvalidTlsHttpConfig::RefreshInterval)
}

/// Why the settings of the `http` provider cannot be used.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum InvalidTlsHttpConfig {
    MissingUrl,
    Endpoint(InvalidEndpoint),
    RefreshInterval,
}

impl InvalidTlsHttpConfig {
    /// Converts the error for a configuration validator, with the position of
    /// the directive in `config`.
    pub(crate) fn into_validation_error(
        self,
        config: &ServerConfigurationBlock,
    ) -> ConfigurationValidationError {
        let directive = match self {
            Self::Endpoint(error) => return error.into_validation_error(config),
            Self::MissingUrl => "provider",
            Self::RefreshInterval => "refresh_interval",
        };
        ConfigurationValidationError::from(self.to_string())
            .with_span(first_entry_span(config, directive))
    }
}

impl std::fmt::Display for InvalidTlsHttpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingUrl => f.write_str("Missing `url` - the `http` TLS provider requires it"),
            Self::Endpoint(error) => error.fmt(f),
            Self::RefreshInterval => f.write_str(
                "Invalid `refresh_interval` - expected a duration of at least one second, such as \
                 `30m`",
            ),
        }
    }
}

impl std::error::Error for InvalidTlsHttpConfig {}

#[derive(PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TlsHttpOnDemandConfigData {
    pub endpoint: CertEndpoint,
    pub ask: Option<AskSettings>,
    /// The host block that the settings belong to.
    pub filters: ServerConfigurationHostFilters,
    pub port: u16,
    pub is_ocsp_enabled: bool,
}
