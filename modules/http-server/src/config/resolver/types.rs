use std::fmt;
use std::net::IpAddr;

use ferric_core::config::ServerConfigurationMatcherExpr;
use ferric_core::config::layer::LayeredConfiguration;
use ferric_http::configuration_id::ConfigurationId;

#[derive(Debug, Clone, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ResolvedLocationPath {
    pub ip: Option<IpAddr>,
    /// In written order, so the top-level domain is last.
    pub hostname_segments: Vec<String>,
    pub path_segments: Vec<String>,
    pub conditionals: Vec<ServerConfigurationMatcherExpr>,
    /// The status code whose error handlers are layered in.
    pub error_key: Option<u16>,
}

impl fmt::Display for ResolvedLocationPath {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();

        if let Some(ip) = self.ip {
            parts.push(format!("ip={ip}"));
        }

        if !self.hostname_segments.is_empty() {
            parts.push(format!("host={}", self.hostname_segments.join(".")));
        }

        if !self.path_segments.is_empty() {
            parts.push(format!("path=/{}", self.path_segments.join("/")));
        }

        if !self.conditionals.is_empty() {
            parts.push(format!("conditionals={}", self.conditionals.len()));
        }

        if let Some(error_key) = &self.error_key {
            parts.push(format!("error={error_key}"));
        }

        if parts.is_empty() {
            write!(f, "root")
        } else {
            write!(f, "{}", parts.join(" > "))
        }
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ResolutionResult {
    pub configuration: LayeredConfiguration,
    pub configuration_id: ConfigurationId,
    pub location_path: ResolvedLocationPath,
    pub has_error_config: bool,
}

impl ResolutionResult {
    #[inline]
    #[must_use]
    pub(super) const fn new(
        configuration: LayeredConfiguration,
        configuration_id: ConfigurationId,
        location_path: ResolvedLocationPath,
        has_error_config: bool,
    ) -> Self {
        Self {
            configuration,
            configuration_id,
            location_path,
            has_error_config,
        }
    }
}
