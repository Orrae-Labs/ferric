#![forbid(unsafe_code)]

use std::collections::HashMap;

use anyhow::anyhow;
use ferric_core::config::adapter::{
    AdaptResult, ConfigurationAdapter, ConfigurationMetadata, ConfigurationSource, Unwatched,
    flag_param,
};
use ferric_core::config::file_source::FileSource;
use ferric_core::loader::ModuleLoader;

mod error;
mod translation;

use translation::{LoadedSource, load_configuration, translate_configuration};

struct FerricConfConfigurationAdapter;

impl FerricConfConfigurationAdapter {
    #[inline]
    const fn new() -> Self {
        Self
    }
}

impl ConfigurationAdapter for FerricConfConfigurationAdapter {
    fn adapt(&self, params: &HashMap<String, String>) -> AdaptResult {
        let filename = params.get("file").ok_or_else(|| {
            anyhow!("'file' parameter is required for 'ferricconf' configuration adapter")
        })?;
        let watch_enabled = flag_param(params, "watch", false)?;

        let LoadedSource {
            statements,
            files,
            hash,
            include_patterns,
            included,
        } = load_configuration(std::path::Path::new(filename))?;

        let source: Box<dyn ConfigurationSource> = if watch_enabled {
            Box::new(
                FileSource::new(files.clone())
                    .with_includes(included, move || Ok(include_patterns.find()?)),
            )
        } else {
            Box::new(Unwatched)
        };

        let metadata = ConfigurationMetadata {
            config_hash: format!("{hash:016x}"),
            config_files: files,
        };

        Ok((translate_configuration(&statements)?, source, metadata))
    }

    #[inline]
    fn file_extensions(&self) -> &'static [&'static str] {
        &["conf", "ferric"]
    }
}

pub struct FerricConfConfigurationAdapterModuleLoader;

impl ModuleLoader for FerricConfConfigurationAdapterModuleLoader {
    fn register_configuration_adapters(
        &mut self,
        registry: &mut HashMap<&'static str, Box<dyn ConfigurationAdapter>>,
    ) {
        registry.insert(
            "ferricconf",
            Box::new(FerricConfConfigurationAdapter::new()),
        );
    }
}

#[cfg(test)]
mod tests;
