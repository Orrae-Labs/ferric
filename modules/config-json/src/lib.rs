#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::PathBuf;

use ferric_core::config::ServerConfigurationSpan;
use ferric_core::config::adapter::{
    AdaptResult, ConfigurationAdapter, ConfigurationAdapterError, ConfigurationMetadata,
    ConfigurationSource, Unwatched, flag_param,
};
use ferric_core::config::file_source::{ConfigurationFile, FileSource};
use ferric_core::loader::ModuleLoader;

struct JsonConfigurationAdapter;

impl ConfigurationAdapter for JsonConfigurationAdapter {
    fn adapt(&self, params: &HashMap<String, String>) -> AdaptResult {
        let filename = params.get("file").ok_or_else(|| {
            anyhow::anyhow!("'file' parameter is required for 'json' configuration adapter")
        })?;
        let watch_enabled = flag_param(params, "watch", false)?;

        // Absolute, as the watcher tells the absolute path of a change.
        let (file, text) = std::fs::canonicalize(PathBuf::from(filename))
            .and_then(ConfigurationFile::read)
            .map_err(|e| anyhow::anyhow!("Failed to read configuration file '{filename}': {e}"))?;
        let configuration = serde_json::from_str(&text).map_err(|e| ConfigurationAdapterError {
            inner: anyhow::anyhow!("Failed to parse configuration file '{filename}': {e}")
                .into_boxed_dyn_error(),
            span: Some(ServerConfigurationSpan {
                line: e.line(),
                column: e.column(),
                file: Some(filename.clone()),
            }),
        })?;

        let source: Box<dyn ConfigurationSource> = if watch_enabled {
            Box::new(FileSource::new(vec![file.clone()]))
        } else {
            Box::new(Unwatched)
        };
        let hash = xxhash_rust::xxh3::xxh3_64(text.as_bytes());
        let metadata = ConfigurationMetadata {
            config_hash: format!("{hash:016x}"),
            config_files: vec![file],
        };
        Ok((configuration, source, metadata))
    }

    #[inline]
    fn file_extensions(&self) -> &'static [&'static str] {
        &["json"]
    }
}

pub struct JsonConfigurationAdapterModuleLoader;

impl ModuleLoader for JsonConfigurationAdapterModuleLoader {
    fn register_configuration_adapters(
        &mut self,
        registry: &mut HashMap<&'static str, Box<dyn ConfigurationAdapter>>,
    ) {
        registry.insert("json", Box::new(JsonConfigurationAdapter));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: `watch` is on or off, so a value that is neither is an error.
    #[test]
    fn an_unknown_watch_value_is_refused() {
        let file = tempfile::NamedTempFile::with_suffix(".json").unwrap();
        std::fs::write(
            &file,
            r#"{"global_config":{"directives":{},"matchers":{},"span":null},"ports":{}}"#,
        )
        .unwrap();
        for (value, accepted) in [("1", true), ("false", true), ("on", false), ("True", false)] {
            let params = HashMap::from([
                ("file".to_string(), file.path().display().to_string()),
                ("watch".to_string(), value.to_string()),
            ]);
            let adapted = JsonConfigurationAdapter.adapt(&params);
            assert_eq!(adapted.is_ok(), accepted, "{value}");
        }
    }
}
