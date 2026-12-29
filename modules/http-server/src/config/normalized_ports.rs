use std::ops::Deref;

use ferric_core::config::ServerConfigurationPort;
use ferric_core::config::validator::ConfigurationValidationError;

/// Host blocks with their hostnames as requests are looked up: in lowercase and
/// without a trailing dot.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct NormalizedPorts(Vec<ServerConfigurationPort>);

impl NormalizedPorts {
    /// # Errors
    ///
    /// Returns an error for a hostname with a `*` that is not the whole name or
    /// the whole first label.
    pub(crate) fn new(
        port_configs: &[ServerConfigurationPort],
    ) -> Result<Self, ConfigurationValidationError> {
        let mut port_configs = port_configs.to_vec();
        for port_config in &mut port_configs {
            for (filters, block) in &mut port_config.hosts {
                if let Some(host) = &mut filters.host {
                    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
                    if !is_supported_pattern(&normalized) {
                        return Err(ConfigurationValidationError::from(format!(
                            "Unsupported host `{host}`: a `*` can only be the whole name or the \
                             whole first label, as in `*.example.com`, which matches every name \
                             below `example.com`"
                        ))
                        .with_span(block.span.clone()));
                    }
                    *host = normalized;
                }
            }
        }
        Ok(Self(port_configs))
    }
}

/// Whether a normalized hostname is a plain name, `*.` and a plain name, or `*`.
fn is_supported_pattern(host: &str) -> bool {
    let name = host.strip_prefix("*.").unwrap_or(host);
    host == "*" || !name.contains('*')
}

impl Deref for NormalizedPorts {
    type Target = [ServerConfigurationPort];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: a `*` is only accepted where it matches what it says. The
    // JSON format can give names that `ferricconf` reads in another way.
    #[test]
    fn only_a_whole_leading_label_is_a_wildcard() {
        for (host, expected) in [
            ("*", true),
            ("*.example.test", true),
            ("example.test", true),
            ("", true),
            ("x.*.example.test", false),
            ("*.*", false),
            ("example.*", false),
            ("www*.example.test", false),
            ("*www.example.test", false),
            ("**", false),
        ] {
            assert_eq!(is_supported_pattern(host), expected, "{host}");
        }
    }
}
