#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::hash::Hasher;
use std::time::SystemTime;

use anyhow::anyhow;
use ferric_core::config::ServerConfiguration;
use ferric_core::config::adapter::{
    ConfigurationAdapter, ConfigurationAdapterError, ConfigurationMetadata,
};
use ferric_core::loader::ModuleLoader;

mod error;
mod translation;
mod watcher;

use translation::{LoadedSource, load_configuration, translate_configuration};
use watcher::{DisabledConfigurationWatcher, FerricConfConfigurationWatcher};

struct FerricConfConfigurationAdapter;

impl FerricConfConfigurationAdapter {
    #[inline]
    const fn new() -> Self {
        Self
    }
}

impl ConfigurationAdapter for FerricConfConfigurationAdapter {
    fn adapt(
        &self,
        params: &HashMap<String, String>,
    ) -> Result<
        (
            ServerConfiguration,
            Box<dyn ferric_core::config::adapter::ConfigurationWatcher>,
            ConfigurationMetadata,
        ),
        ConfigurationAdapterError,
    > {
        let filename = params.get("file").ok_or_else(|| {
            anyhow!("'file' parameter is required for 'ferricconf' configuration adapter")
        })?;

        let LoadedSource {
            statements,
            files: loaded_files,
        } = load_configuration(std::path::Path::new(filename))?;

        let mut hasher = xxhash_rust::xxh3::Xxh3::new();
        let mut latest_mtime = SystemTime::UNIX_EPOCH;
        for file_path in &loaded_files {
            let content = std::fs::read_to_string(file_path)?;
            hasher.update(content.as_bytes());
            if let Ok(metadata) = std::fs::metadata(file_path)
                && let Ok(mtime) = metadata.modified()
                && mtime > latest_mtime
            {
                latest_mtime = mtime;
            }
        }
        let config_hash = format!("{:016x}", hasher.finish());

        let watch_enabled = params.get("watch").is_some_and(|v| v == "true" || v == "1");

        let watcher: Box<dyn ferric_core::config::adapter::ConfigurationWatcher> = if watch_enabled
        {
            Box::new(FerricConfConfigurationWatcher::new(&loaded_files)?)
        } else {
            Box::new(DisabledConfigurationWatcher)
        };

        let metadata = ConfigurationMetadata {
            config_hash,
            config_mtime: latest_mtime,
            config_files: loaded_files,
        };

        Ok((translate_configuration(&statements)?, watcher, metadata))
    }

    #[inline]
    fn file_extensions(&self) -> &'static [&'static str] {
        &["conf", "ferron"]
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
