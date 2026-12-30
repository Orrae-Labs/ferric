//! Module loader trait for runtime registration of modules and components.
//!
//! The [`ModuleLoader`] trait defines the extension points through which
//! modules register configuration adapters, validators, stages, providers,
//! and directives. All methods have default no-op implementations, so a
//! module only overrides the methods it needs.
//!
//! # Registration order
//!
//! The server calls [`ModuleLoader`] methods in this order during
//! initialization:
//!
//! 1. [`register_configuration_adapters`](ModuleLoader::register_configuration_adapters)
//! 2. [`register_per_protocol_configuration_blocks`](ModuleLoader::register_per_protocol_configuration_blocks)
//! 3. [`register_global_configuration_validators`](ModuleLoader::register_global_configuration_validators)
//! 4. [`register_per_protocol_configuration_validators`](ModuleLoader::register_per_protocol_configuration_validators)
//! 5. [`register_scoped_configuration_validators`](ModuleLoader::register_scoped_configuration_validators)
//! 6. [`register_stages`](ModuleLoader::register_stages)
//! 7. [`register_providers`](ModuleLoader::register_providers)
//! 8. [`register_directives`](ModuleLoader::register_directives)
//! 9. [`validate_configuration`](ModuleLoader::validate_configuration)
//! 10. [`prepare_configuration`](ModuleLoader::prepare_configuration), for
//!     every loader before the next step
//! 11. [`register_modules`](ModuleLoader::register_modules)
//!
//! # Example
//!
//! ```ignore
//! use ferric_core::loader::ModuleLoader;
//! use ferric_core::registry::RegistryBuilder;
//!
//! #[derive(Default)]
//! struct MyModuleLoader;
//!
//! impl ModuleLoader for MyModuleLoader {
//!     fn register_stages(
//!         &mut self,
//!         registry: RegistryBuilder,
//!     ) -> RegistryBuilder {
//!         registry.with_stage::<MyContext, _>(|| Arc::new(MyStage))
//!     }
//! }
//! ```

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::config::adapter::ConfigurationAdapter;
use crate::config::validator::ConfigurationValidatorScopedKey;
use crate::directives::DirectiveRegistry;

/// Extension point for registering a module's components and configuration.
///
/// Implement this trait on a `#[derive(Default)]` struct and override only
/// the methods your module needs. The server calls each method exactly once
/// during initialization (see [module-level docs](self) for the call order).
///
/// # Architecture
///
/// Modules do not depend on each other at compile time. Instead they
/// communicate through the [`Registry`](crate::registry::Registry): stages are executed in
/// topologically sorted order, and providers are discovered by type and name
/// at runtime. This means any module can use functionality exported by
/// another module without importing its crate.
///
/// # Example
///
/// ```ignore
/// use std::sync::Arc;
/// use ferric_core::loader::ModuleLoader;
/// use ferric_core::registry::RegistryBuilder;
///
/// #[derive(Default)]
/// struct CacheModuleLoader;
///
/// impl ModuleLoader for CacheModuleLoader {
///     fn register_stages(
///         &mut self,
///         registry: RegistryBuilder,
///     ) -> RegistryBuilder {
///         registry.with_stage::<MyContext, _>(|| Arc::new(CacheStage))
///     }
///
///     fn register_providers(
///         &mut self,
///         registry: RegistryBuilder,
///     ) -> RegistryBuilder {
///         registry.with_provider::<MyProvider, _>(|| Arc::new(MemoryCache))
///     }
/// }
/// ```
pub trait ModuleLoader: Send {
    /// Register configuration blocks for specific protocols.
    ///
    /// Maps protocol names (e.g. `"http"`, `"https"`) to their
    /// corresponding [`ServerConfigurationBlock`](crate::config::ServerConfigurationBlock)
    /// entries. The server calls this method once per registered module.
    ///
    /// Most modules do not need to override this method. It is primarily
    /// used by protocol-level modules that own a wire format.
    fn register_per_protocol_configuration_blocks<'a>(
        &mut self,
        _config: &'a crate::config::ServerConfiguration,
        _registry: &mut BTreeMap<
            &'static str,
            Vec<(String, &'a crate::config::ServerConfigurationBlock)>,
        >,
    ) {
    }

    /// Register global validation rules for configuration.
    ///
    /// Validators registered here run against the top-level (global)
    /// configuration block. Use this to enforce rules that apply
    /// regardless of protocol or host.
    fn register_global_configuration_validators(
        &mut self,
        _registry: &mut Vec<Box<dyn crate::config::validator::ConfigurationValidator>>,
    ) {
    }

    /// Register protocol-specific validation rules.
    ///
    /// Validators registered here run against configuration blocks scoped
    /// to a specific protocol. The `HashMap` keys are protocol names
    /// (e.g. `"http"`).
    fn register_per_protocol_configuration_validators(
        &mut self,
        _registry: &mut HashMap<
            &'static str,
            Vec<Box<dyn crate::config::validator::ConfigurationValidator>>,
        >,
    ) {
    }

    /// Validate the configuration as a whole.
    ///
    /// Runs after all validators have accepted their blocks, on load, on
    /// reload, and in `ferric validate` and `ferric doctor`. Use this for a
    /// rule that needs more than one block, such as two hosts that share a
    /// listener. Use a validator for everything else.
    ///
    /// Returns diagnostics about a configuration that can be used, such as
    /// warnings.
    ///
    /// # Errors
    ///
    /// Returns an error when the blocks do not fit together. The configuration
    /// is then refused.
    fn validate_configuration(
        &self,
        _config: &crate::config::ServerConfiguration,
    ) -> Result<
        Vec<crate::config::validator::ConfigurationValidatorDiagnostic>,
        crate::config::validator::ConfigurationValidationError,
    > {
        Ok(Vec::new())
    }

    /// The TCP addresses that the module listens on with this configuration.
    ///
    /// The server refuses a configuration in which two listeners need the same port of an
    /// address.
    ///
    /// # Errors
    ///
    /// Returns an error for an address that the module cannot use.
    fn listen_addresses(
        &self,
        _config: &crate::config::ServerConfiguration,
    ) -> Result<
        Vec<crate::listeners::ListenAddress>,
        crate::config::validator::ConfigurationValidationError,
    > {
        Ok(Vec::new())
    }

    /// Register scoped configuration validators for nested blocks.
    ///
    /// Scoped validators are keyed by
    /// [`ConfigurationValidatorScopedKey`],
    /// which combines a namespace (e.g. `"tls"`, `"observability"`) with a
    /// provider name (e.g. `"local"`, `"cloudflare"`). They are invoked
    /// when a configuration block selects a specific provider via a
    /// `provider` directive.
    fn register_scoped_configuration_validators(
        &mut self,
        _registry: &mut HashMap<
            ConfigurationValidatorScopedKey,
            Box<dyn crate::config::validator::ConfigurationValidator>,
        >,
    ) {
    }

    /// Register configuration adapters.
    ///
    /// Adapters load [`ServerConfiguration`](crate::config::ServerConfiguration)
    /// from a source (file, database, etc.) and produce a
    /// [`ConfigurationWatcher`](crate::config::adapter::ConfigurationWatcher)
    /// for change detection. The `HashMap` keys are adapter names (e.g.
    /// `"ferricconf"`).
    fn register_configuration_adapters(
        &mut self,
        _registry: &mut HashMap<&'static str, Box<dyn ConfigurationAdapter>>,
    ) {
    }

    /// Register pipeline stages with optional ordering constraints.
    ///
    /// Stages are [`Stage`](crate::pipeline::Stage) implementations that execute in
    /// topologically sorted order. Use
    /// [`RegistryBuilder::with_stage`](crate::registry::RegistryBuilder::with_stage)
    /// to register them. The generic type parameter (`C`) is the context
    /// type the stage operates on (e.g. `HttpContext`).
    ///
    /// The server calls this method once per module. Return the builder
    /// unchanged if your module does not register stages.
    fn register_stages(
        &mut self,
        registry: crate::registry::RegistryBuilder,
    ) -> crate::registry::RegistryBuilder {
        registry
    }

    /// Register typed providers for domain-specific functionality.
    ///
    /// Providers are [`Provider`](crate::providers::Provider) implementations discovered by
    /// type and name at runtime. Use
    /// [`RegistryBuilder::with_provider`](crate::registry::RegistryBuilder::with_provider)
    /// to register them. The generic type parameter (`C`) is the context
    /// type the provider operates on.
    ///
    /// Return the builder unchanged if your module does not register
    /// providers.
    fn register_providers(
        &mut self,
        registry: crate::registry::RegistryBuilder,
    ) -> crate::registry::RegistryBuilder {
        registry
    }

    /// Do the work of [`register_modules`](Self::register_modules) that can
    /// fail, such as reading the files that the configuration names.
    ///
    /// The server calls this for every loader, on start and on each reload,
    /// before it calls `register_modules` for any of them. A configuration that
    /// one module refuses here thus changes nothing in the others. Keep the
    /// result in the loader, and apply it in `register_modules`. Nothing that
    /// serves requests may change here, because another loader can still refuse
    /// the configuration.
    ///
    /// `ferric validate` does not call this, since it also runs on machines that
    /// do not have the files.
    ///
    /// # Errors
    ///
    /// Return `Err` to refuse the configuration. On a reload, the previous one
    /// stays in use.
    fn prepare_configuration(
        &mut self,
        _config: &crate::config::ServerConfiguration,
    ) -> Result<(), Box<dyn std::error::Error>> {
        Ok(())
    }

    /// Register module implementations and initialize resources.
    ///
    /// This is the final initialization hook. By the time it is called, all
    /// configuration adapters, validators, stages, providers, and directives
    /// have been registered. Use this method to:
    ///
    /// - Read finalized configuration from the [`ServerConfiguration`](crate::config::ServerConfiguration).
    /// - Set up global state (e.g. event sinks, caches).
    /// - Create [`Module`](crate::Module) instances and push them into `modules`.
    ///
    /// # Errors
    ///
    /// Return `Err` to abort server startup with an error message. On a reload,
    /// loaders that ran before have applied the new configuration already, so
    /// report what can go wrong in
    /// [`prepare_configuration`](Self::prepare_configuration) instead.
    fn register_modules(
        &mut self,
        _registry: Arc<crate::registry::Registry>,
        _modules: &mut Vec<Arc<dyn crate::Module>>,
        _config: Arc<crate::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        Ok(())
    }

    /// Register directives for the `ferric directives` subcommand.
    ///
    /// Directives are metadata that the CLI prints as JSON for editor
    /// support (autocomplete, validation). See the
    /// [`directives`](crate::directives) module for the registration API.
    ///
    /// A directive in the global block that is neither registered here nor used by a
    /// global validator is a configuration error.
    fn register_directives(&mut self, _registry: &mut DirectiveRegistry) {}
}
