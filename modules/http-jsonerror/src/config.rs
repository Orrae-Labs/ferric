//! Configuration parsing for the `json_errors` directive.

use std::fmt;
use std::str::FromStr;

use ferric_core::config::layer::LayeredConfiguration;

/// Output format for JSON error responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum JsonErrorFormat {
    /// RFC 9457 `application/problem+json` with `type`, `title`, `status`, `detail` fields.
    #[default]
    Problem,
    /// Simple `application/json` with `error`, `status`, `detail` fields.
    Simple,
}

impl JsonErrorFormat {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Problem => "problem",
            Self::Simple => "simple",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UnknownFormat;

impl fmt::Display for UnknownFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the format must be `problem` or `simple`")
    }
}

impl std::error::Error for UnknownFormat {}

impl FromStr for JsonErrorFormat {
    type Err = UnknownFormat;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        [Self::Problem, Self::Simple]
            .into_iter()
            .find(|format| format.as_str() == name)
            .ok_or(UnknownFormat)
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct JsonErrorConfig {
    /// Output format (RFC 9457 problem details or simple JSON).
    pub format: JsonErrorFormat,
    /// Base URI for the `type` field in RFC 9457 format. `{status}` is replaced with the HTTP status code.
    /// Default: `about:blank`
    pub type_uri: String,
    pub trace_id: bool,
}

impl Default for JsonErrorConfig {
    fn default() -> Self {
        Self {
            format: JsonErrorFormat::default(),
            type_uri: "about:blank".to_string(),
            trace_id: true,
        }
    }
}

impl JsonErrorConfig {
    /// Returns `None` when `json_errors` is absent or disabled.
    pub(crate) fn from_config(config: &LayeredConfiguration) -> Option<Self> {
        let mut result = Self::default();
        let mut enabled = false;

        let entries = config.get_entries_in_application_order("json_errors", true);

        for entry in &entries {
            enabled = entry.get_flag();

            if let Some(children) = &entry.children {
                // The validator refuses other formats.
                if let Some(format) = children
                    .get_value("format")
                    .and_then(|value| value.as_str())
                    .and_then(|format| format.parse().ok())
                {
                    result.format = format;
                }

                if let Some(type_uri) = children.get_value("type_uri").and_then(|v| v.as_str()) {
                    result.type_uri = type_uri.to_string();
                }

                if children.has_directive("trace_id") {
                    result.trace_id = children.get_flag("trace_id");
                }
            }
        }

        enabled.then_some(result)
    }
}
