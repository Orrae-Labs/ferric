//! HTTP dynamic compression module for Ferron.
//!
//! Provides a pipeline stage for on-the-fly response body compression
//! based on the client's `Accept-Encoding` header.
//!
//! Supported algorithms: gzip, brotli, deflate, zstd, and the RFC 9842
//! dictionary encodings `dcz` and `dcb` against configured dictionaries.

#![forbid(unsafe_code)]

#[expect(
    clippy::redundant_pub_crate,
    reason = "the stage and validator modules share these items; rustc's unreachable_pub rejects `pub` here"
)]
mod dictionary;
mod stage;
#[cfg(test)]
#[cfg(unix)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "test helpers shared by sibling test modules; rustc's unreachable_pub rejects `pub` here"
)]
mod test_support;
mod validator;

use std::sync::Arc;

use ferric_core::config::validator::ConfigurationValidator;
use ferric_core::loader::ModuleLoader;
use ferric_core::registry::RegistryBuilder;
use ferric_http::HttpContext;

use dictionary::{DictionaryTable, SharedDictionaries};
use stage::{DictionaryServingStage, DynamicCompressionStage};
use validator::DynamicCompressionConfigurationValidator;

#[derive(Default)]
pub struct HttpCompressionModuleLoader {
    dictionaries: SharedDictionaries,
    /// The dictionaries of the configuration that is being loaded.
    prepared: Arc<DictionaryTable>,
}

impl ModuleLoader for HttpCompressionModuleLoader {
    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ConfigurationValidator>>,
    ) {
        registry.push(Box::new(DynamicCompressionConfigurationValidator));
    }

    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry.register(
            Directive {
                name: "dynamic_compressed",
                usage: "dynamic_compressed [bool]",
                description: "This directive enables on-the-fly compression for dynamic responses using Zstandard, Brotli, gzip, or Deflate.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::default(),
        );
        registry.register(
            Directive {
                name: dictionary::DIRECTIVE,
                usage: "compression_dictionary <file> <match>",
                description: "This directive serves a file as an RFC 9842 compression dictionary for URLs matching the pattern, and compresses dynamic responses on those URLs against it for clients that hold it.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::default(),
        );
    }

    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut std::collections::HashMap<
            &'static str,
            Vec<Box<dyn ConfigurationValidator>>,
        >,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(DynamicCompressionConfigurationValidator));
    }

    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        let dictionaries = Arc::clone(&self.dictionaries);
        let serving = Arc::clone(&self.dictionaries);
        registry
            .with_stage::<HttpContext, _>(move || {
                Arc::new(DynamicCompressionStage::new(Arc::clone(&dictionaries)))
            })
            .with_stage::<HttpContext, _>(move || {
                Arc::new(DictionaryServingStage::new(Arc::clone(&serving)))
            })
    }

    fn prepare_configuration(
        &mut self,
        config: &ferric_core::config::ServerConfiguration,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.prepared = Arc::new(DictionaryTable::load(config)?);
        Ok(())
    }

    fn register_modules(
        &mut self,
        _registry: Arc<ferric_core::registry::Registry>,
        _modules: &mut Vec<Arc<dyn ferric_core::Module>>,
        _config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.dictionaries.store(Arc::clone(&self.prepared));
        Ok(())
    }
}
