#![forbid(unsafe_code)]

mod client;
mod providers;
pub(crate) mod validator;

use ferric_core::loader::ModuleLoader;

pub struct StalwartDnsModuleLoader;

impl ModuleLoader for StalwartDnsModuleLoader {
    fn register_providers(
        &mut self,
        registry: ferric_core::registry::RegistryBuilder,
    ) -> ferric_core::registry::RegistryBuilder {
        providers::register_providers(registry)
    }

    fn register_scoped_configuration_validators(
        &mut self,
        registry: &mut std::collections::HashMap<
            ferric_core::config::validator::ConfigurationValidatorScopedKey,
            Box<dyn ferric_core::config::validator::ConfigurationValidator>,
        >,
    ) {
        use ferric_core::config_validator_scoped_key;

        for kind in validator::DnsProviderKind::ALL {
            registry.insert(
                config_validator_scoped_key!("dns", kind.name()),
                Box::new(validator::DnsStalwartConfigurationValidator),
            );
        }
    }
}
