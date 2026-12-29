use rustc_hash::FxHashMap;
use std::sync::Arc;

use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use ferric_tls::TlsContext;

#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum TlsAutoSelection {
    Local,
    Acme,
    None,
}

/// The provider that gives a host without a `tls` directive its certificate.
/// Without a `registry`, as during validation, every provider counts as
/// available.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn select_auto_tls_provider(
    registry: Option<&ferric_core::registry::Registry>,
    host: Option<&str>,
    ip: Option<&str>,
) -> TlsAutoSelection {
    let is_available = |provider| {
        registry.is_none_or(|registry| {
            registry
                .get_provider_registry::<TlsContext>()
                .is_some_and(|providers| providers.get(provider).is_some())
        })
    };
    let local_available = is_available("local");
    let acme_available = is_available("acme");

    let is_localhost = host.is_some_and(|h| h == "localhost")
        || ip.is_some_and(|i| i == "127.0.0.1" || i == "::1");

    if is_localhost {
        if local_available {
            TlsAutoSelection::Local
        } else {
            TlsAutoSelection::None
        }
    } else if (host.is_some() || ip.is_some()) && acme_available {
        TlsAutoSelection::Acme
    } else {
        TlsAutoSelection::None
    }
}

#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn create_synthetic_tls_directive(
    provider_name: &str,
) -> ServerConfigurationDirectiveEntry {
    let synthetic_children = ServerConfigurationBlock {
        directives: Arc::new(FxHashMap::from_iter([(
            "provider".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::String(
                    provider_name.to_string(),
                    None,
                )],
                ..Default::default()
            }],
        )])),
        matchers: FxHashMap::default(),
        span: None,
    };

    ServerConfigurationDirectiveEntry {
        args: vec![ServerConfigurationValue::Boolean(true, None)],
        children: Some(synthetic_children),
        span: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_core::registry::Registry;

    fn create_test_registry(local_available: bool, acme_available: bool) -> Registry {
        let registry = Registry::new();

        if local_available {
            registry.register_provider::<TlsContext, _>(|| {
                use ferric_core::providers::Provider;
                struct MockLocalProvider;
                impl Provider<TlsContext> for MockLocalProvider {
                    fn name(&self) -> &'static str {
                        "local"
                    }
                    fn execute(
                        &self,
                        _ctx: &mut TlsContext,
                    ) -> Result<(), Box<dyn std::error::Error>> {
                        Ok(())
                    }
                }
                Arc::new(MockLocalProvider)
            });
        }

        if acme_available {
            registry.register_provider::<TlsContext, _>(|| {
                use ferric_core::providers::Provider;
                struct MockAcmeProvider;
                impl Provider<TlsContext> for MockAcmeProvider {
                    fn name(&self) -> &'static str {
                        "acme"
                    }
                    fn execute(
                        &self,
                        _ctx: &mut TlsContext,
                    ) -> Result<(), Box<dyn std::error::Error>> {
                        Ok(())
                    }
                }
                Arc::new(MockAcmeProvider)
            });
        }

        registry
    }

    #[test]
    fn test_localhost_selects_local_when_available() {
        let registry = create_test_registry(true, false);

        // Test hostname localhost
        let selection = select_auto_tls_provider(Some(&registry), Some("localhost"), None);
        assert_eq!(selection, TlsAutoSelection::Local);

        // Test IP 127.0.0.1
        let selection = select_auto_tls_provider(Some(&registry), None, Some("127.0.0.1"));
        assert_eq!(selection, TlsAutoSelection::Local);

        // Test IP ::1
        let selection = select_auto_tls_provider(Some(&registry), None, Some("::1"));
        assert_eq!(selection, TlsAutoSelection::Local);
    }

    #[test]
    fn test_localhost_returns_none_when_local_not_available() {
        let registry = create_test_registry(false, true);

        let selection = select_auto_tls_provider(Some(&registry), Some("localhost"), None);
        assert_eq!(selection, TlsAutoSelection::None);
    }

    #[test]
    fn test_non_localhost_selects_acme_when_available() {
        let registry = create_test_registry(false, true);

        let selection = select_auto_tls_provider(Some(&registry), Some("example.com"), None);
        assert_eq!(selection, TlsAutoSelection::Acme);

        let selection = select_auto_tls_provider(Some(&registry), None, Some("192.168.1.1"));
        assert_eq!(selection, TlsAutoSelection::Acme);
    }

    #[test]
    fn test_non_localhost_returns_none_when_no_providers_available() {
        let registry = create_test_registry(false, false);

        let selection = select_auto_tls_provider(Some(&registry), Some("example.com"), None);
        assert_eq!(selection, TlsAutoSelection::None);
    }

    #[test]
    fn test_synthetic_tls_directive_creation() {
        let directive = create_synthetic_tls_directive("local");
        assert!(
            directive
                .args
                .iter()
                .any(|arg| matches!(arg, ServerConfigurationValue::Boolean(true, _)))
        );

        let children = directive.children.unwrap();
        let provider_directive = children.directives.get("provider").unwrap();
        let provider_entry = &provider_directive[0];

        assert_eq!(provider_entry.args.len(), 1);
        if let ServerConfigurationValue::String(provider_name, _) = &provider_entry.args[0] {
            assert_eq!(provider_name, "local");
        } else {
            panic!("Expected string provider name");
        }
    }
}
