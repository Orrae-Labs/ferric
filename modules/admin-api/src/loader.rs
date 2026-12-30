//! Admin API module loader implementation.

use std::sync::{Arc, LazyLock};

use ferric_core::admin::ADMIN_METRICS;
use ferric_core::config::validator::ConfigurationValidationError;
use ferric_core::listeners::{ListenAddress, bind_early};
use ferric_core::loader::ModuleLoader;

use crate::config::AdminConfig;
use crate::server::AdminApiModule;
use crate::validator::AdminConfigurationValidator;

/// The per-endpoint on/off directives inside `admin { ... }`, as
/// `(name, usage, description)`.
const ENDPOINT_TOGGLE_DIRECTIVES: [(&str, &str, &str); 6] = [
    (
        "health",
        "health [bool]",
        "This directive enables the /health endpoint for the admin API.",
    ),
    (
        "status",
        "status [bool]",
        "This directive enables the /status endpoint for the admin API.",
    ),
    (
        "config",
        "config [bool]",
        "This directive enables the /config endpoint for the admin API.",
    ),
    (
        "reload",
        "reload [bool]",
        "This directive enables the POST /reload endpoint to trigger configuration reloads.",
    ),
    (
        "reload_get",
        "reload_get [bool]",
        "This directive enables the GET /reload endpoint to retrieve reload status.",
    ),
    (
        "runtime",
        "runtime [bool]",
        "This directive enables the /runtime endpoint for runtime variable inspection.",
    ),
];

/// Reads the `admin {}` block from global configuration and creates the
/// `AdminApiModule`.
#[derive(Default)]
pub struct AdminApiModuleLoader;

impl ModuleLoader for AdminApiModuleLoader {
    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
    ) {
        registry.push(Box::new(AdminConfigurationValidator));
    }

    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "admin",
                    usage: "admin [bool] | admin { ... }",
                    description: "This directive enables or configures the admin API listener with endpoint-specific settings.",
                    applicable_protocols: None,
                    global_only: true,
                    subblock_link: Some(DirectiveSubblock::custom("admin")),
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "listen",
                    usage: "listen <address>",
                    description: "This directive specifies the listen address for the admin API.",
                    applicable_protocols: None,
                    global_only: true,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("admin"),
            )
            .register(
                Directive {
                    name: "auth_token",
                    usage: "auth_token <token>",
                    description: "This directive sets the authentication token for the admin API endpoints.",
                    applicable_protocols: None,
                    global_only: true,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("admin"),
            );

        for (name, usage, description) in ENDPOINT_TOGGLE_DIRECTIVES {
            registry.register(
                Directive {
                    name,
                    usage,
                    description,
                    applicable_protocols: None,
                    global_only: true,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("admin"),
            );
        }
    }

    fn listen_addresses(
        &self,
        config: &ferric_core::config::ServerConfiguration,
    ) -> Result<Vec<ListenAddress>, ConfigurationValidationError> {
        let admin = AdminConfig::from_global(&config.global_config)
            .map_err(|error| ConfigurationValidationError::from(error.to_string()))?;
        let listen = admin.map(|admin| ListenAddress {
            address: admin.listen,
            user: "the admin API",
        });
        Ok(listen.into_iter().collect())
    }

    fn prepare_configuration(
        &mut self,
        config: &ferric_core::config::ServerConfiguration,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if let Some(AdminConfig { listen, .. }) = AdminConfig::from_global(&config.global_config)? {
            bind_early(listen)
                .map_err(|error| format!("The admin API cannot listen on {listen}: {error}"))?;
        }
        Ok(())
    }

    fn register_modules(
        &mut self,
        registry: Arc<ferric_core::registry::Registry>,
        modules: &mut Vec<Arc<dyn ferric_core::Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        LazyLock::force(&ADMIN_METRICS);

        if let Some(admin_config) = AdminConfig::from_global(&config.global_config)? {
            let module = AdminApiModule::new(&registry, admin_config, config);
            modules.push(Arc::new(module));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use ferric_core::config::{
        ServerConfiguration, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
        ServerConfigurationValue,
    };

    use super::*;

    // Requirement: a configuration whose admin API cannot listen is refused.
    #[test]
    fn a_port_of_another_program_refuses_the_configuration() {
        let other_program = TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = other_program.local_addr().unwrap();
        let block = |name: &str, entry| ServerConfigurationBlock {
            directives: Arc::new(std::iter::once((name.to_string(), vec![entry])).collect()),
            ..ServerConfigurationBlock::default()
        };
        let listen_entry = ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::String(listen.to_string(), None)],
            ..ServerConfigurationDirectiveEntry::default()
        };
        let admin = ServerConfigurationDirectiveEntry {
            children: Some(block("listen", listen_entry)),
            ..ServerConfigurationDirectiveEntry::default()
        };
        let config = ServerConfiguration {
            global_config: Arc::new(block("admin", admin)),
            ..ServerConfiguration::default()
        };

        let mut loader = AdminApiModuleLoader;
        let error = loader
            .prepare_configuration(&config)
            .unwrap_err()
            .to_string();
        assert!(error.contains(&listen.to_string()), "{error}");
        drop(other_program);
        assert!(loader.prepare_configuration(&config).is_ok());
        assert!(TcpListener::bind(listen).is_err());
    }
}
