//! Module loader implementation for HTTP Basic Authentication.

use std::collections::HashMap;
use std::sync::Arc;

use ferric_core::config::ServerConfigurationValue;
use ferric_core::loader::ModuleLoader;
use ferric_core::registry::RegistryBuilder;

use crate::stage::{BasicAuthStage, VerificationLimiter, VerificationSlots};
use crate::validator::BasicAuthValidator;

/// Concurrent password verifications without a `basic_auth_concurrency`
/// directive.
const DEFAULT_CONCURRENCY: i64 = 128;

#[derive(Default)]
pub struct HttpBasicAuthModuleLoader {
    verification_limiter: Arc<VerificationLimiter>,
}

impl ModuleLoader for HttpBasicAuthModuleLoader {
    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
    ) {
        registry.push(Box::new(BasicAuthValidator));
    }

    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "basic_auth",
                    usage: "basic_auth { ... } | basic_auth false",
                    description: "This directive configures HTTP basic authentication with realm and user credentials. `false` turns off the logins of outer blocks.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_basic_auth")),
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "basic_auth_concurrency",
                    usage: "basic_auth_concurrency <limit>",
                    description: "This directive sets the global limit for concurrent password verification tasks.",
                    applicable_protocols: Some(&["http"]),
                    global_only: true,
                    subblock_link: None,
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "realm",
                    usage: "realm <name>",
                    description: "This directive sets the authentication realm name for basic auth.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_basic_auth"),
            )
            .register(
                Directive {
                    name: "users",
                    usage: "users { <username> <hash> ... }",
                    description: "This directive maps usernames to hashed passwords for basic auth.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_basic_auth"),
            )
            .register(
                Directive {
                    name: "brute_force_protection",
                    usage: "brute_force_protection <{ max_attempts ...; lockout_duration ...; window ... }|false>",
                    description: "This directive configures IP-based brute force lockout protection for basic auth.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_basic_auth"),
            );
    }

    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut HashMap<
            &'static str,
            Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
        >,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(BasicAuthValidator));
    }

    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        let verification_limiter = Arc::clone(&self.verification_limiter);
        registry.with_stage::<ferric_http::HttpContext, _>(move || {
            Arc::new(BasicAuthStage::new(Arc::clone(&verification_limiter)))
        })
    }

    fn register_modules(
        &mut self,
        _registry: Arc<ferric_core::registry::Registry>,
        _modules: &mut Vec<Arc<dyn ferric_core::Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let configured = config.global_config.get_value("basic_auth_concurrency");
        let basic_auth_concurrency =
            if configured.and_then(ServerConfigurationValue::as_boolean) == Some(false) {
                None
            } else {
                let limit = configured
                    .and_then(ServerConfigurationValue::as_number)
                    .unwrap_or(DEFAULT_CONCURRENCY)
                    .max(1);
                Some(
                    usize::try_from(limit)
                        .unwrap_or(usize::MAX)
                        // `Semaphore::new` panics above this.
                        .min(tokio::sync::Semaphore::MAX_PERMITS),
                )
            };

        *self.verification_limiter.blocking_write() = basic_auth_concurrency
            .map(|basic_auth_concurrency| Arc::new(VerificationSlots::new(basic_auth_concurrency)));

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_core::config::{
        ServerConfiguration, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
    };

    fn config_with_concurrency(value: ServerConfigurationValue) -> Arc<ServerConfiguration> {
        let entry = ServerConfigurationDirectiveEntry {
            args: vec![value],
            children: None,
            span: None,
        };
        Arc::new(ServerConfiguration {
            global_config: Arc::new(ServerConfigurationBlock {
                directives: Arc::new(
                    std::iter::once(("basic_auth_concurrency".to_string(), vec![entry])).collect(),
                ),
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    #[test]
    fn verification_is_limited_unless_the_limit_is_disabled() {
        let mut loader = HttpBasicAuthModuleLoader::default();
        let registry = RegistryBuilder::new().build();
        let limiter = Arc::clone(&loader.verification_limiter);
        let mut load = |config| {
            loader
                .register_modules(Arc::clone(&registry), &mut Vec::new(), config)
                .unwrap();
            limiter
                .blocking_read()
                .as_ref()
                .map(|slots| slots.running.available_permits())
        };

        assert_eq!(load(Arc::new(ServerConfiguration::default())), Some(128));
        assert_eq!(
            load(config_with_concurrency(ServerConfigurationValue::Number(
                i64::MAX,
                None
            ))),
            Some(tokio::sync::Semaphore::MAX_PERMITS)
        );
    }

    #[test]
    fn each_configuration_load_replaces_the_verification_limit() {
        let mut loader = HttpBasicAuthModuleLoader::default();
        let registry = RegistryBuilder::new().build();
        // The slot a stage created before the first load holds.
        let limiter = Arc::clone(&loader.verification_limiter);
        let mut load = |value| {
            loader
                .register_modules(
                    Arc::clone(&registry),
                    &mut Vec::new(),
                    config_with_concurrency(value),
                )
                .unwrap();
            limiter
                .blocking_read()
                .as_ref()
                .map(|slots| slots.running.available_permits())
        };

        assert_eq!(load(ServerConfigurationValue::Number(3, None)), Some(3));
        assert_eq!(load(ServerConfigurationValue::Number(0, None)), Some(1));
        assert_eq!(load(ServerConfigurationValue::Boolean(false, None)), None);
    }
}
