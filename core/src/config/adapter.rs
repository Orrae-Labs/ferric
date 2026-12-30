//! Configuration adapters and watchers for loading and monitoring configuration sources.
//!
//! An [`ConfigurationAdapter`] loads server configuration from a specific
//! source (file, database, API, etc.) and returns a
//! [`ConfigurationSource`] for detecting future changes. Adapters are
//! registered by name in
//! [`ModuleLoader::register_configuration_adapters`](crate::loader::ModuleLoader::register_configuration_adapters)
//! and selected by the user via the `--config-adapter` CLI flag.
//!
//! # Writing an adapter
//!
//! 1. Implement [`ConfigurationAdapter`]. Return a
//!    [`ServerConfiguration`], a boxed
//!    [`ConfigurationSource`], and [`ConfigurationMetadata`].
//!    For files, [`file_source`](super::file_source) has all of this.
//! 2. Register it in your [`ModuleLoader`](crate::loader::ModuleLoader) via
//!    `registry.insert("my_adapter", Box::new(MyAdapter))`.
//!
//! # Example
//!
//! ```ignore
//! use ferric_core::config::adapter::{ConfigurationAdapter, AdaptResult};
//!
//! struct JsonAdapter;
//!
//! impl ConfigurationAdapter for JsonAdapter {
//!     fn adapt(
//!         &self,
//!         params: &HashMap<String, String>,
//!     ) -> AdaptResult {
//!         let path = params.get("file").ok_or("missing 'file' param")?;
//!         let (file, text) = ConfigurationFile::read(path.into())?;
//!         let parsed: ServerConfiguration = serde_json::from_str(&text)?;
//!         // ... create source and metadata ...
//!         Ok((parsed, Box::new(source), metadata))
//!     }
//!
//!     fn file_extensions(&self) -> &'static [&'static str] {
//!         &["json"]
//!     }
//! }
//! ```

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::time::SystemTime;

use async_trait::async_trait;

use super::file_source::ConfigurationFile;
use super::validator::ConfigurationValidationError;
use crate::config::ServerConfiguration;

/// An error that occurred while adapting configuration from a source,
/// with an optional span.
pub type ConfigurationAdapterError = ConfigurationValidationError;

/// What a configuration was loaded from.
///
/// An adapter does not watch it yet, since a configuration can be loaded only to
/// check it, or in a process that still has to fork.
pub trait ConfigurationSource {
    /// Starts to watch for changes. A change since the configuration was loaded
    /// counts too.
    ///
    /// # Errors
    ///
    /// Returns an error if the source cannot be watched.
    fn watch(self: Box<Self>) -> Result<Box<dyn ConfigurationWatcher>, Box<dyn std::error::Error>>;
}

/// A source that is not watched, so its configuration changes only when a reload is
/// requested.
pub struct Unwatched;

impl ConfigurationSource for Unwatched {
    fn watch(self: Box<Self>) -> Result<Box<dyn ConfigurationWatcher>, Box<dyn std::error::Error>> {
        Ok(self)
    }
}

#[async_trait]
impl ConfigurationWatcher for Unwatched {
    async fn watch(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        std::future::pending().await
    }
}

/// Watches for changes in a configuration source.
///
/// Implement this trait to detect when the underlying configuration source
/// has changed (e.g. file modification, database update). The server calls
/// [`watch`](Self::watch) in a loop to block until a change is detected,
/// then triggers a configuration reload.
#[async_trait]
pub trait ConfigurationWatcher: Send + Sync {
    /// Wait until the configuration changes, then return.
    ///
    /// This function should block asynchronously until the configuration source
    /// has changed, indicating a reload is needed.
    ///
    /// # Errors
    ///
    /// Returns an error if watching fails (e.g., file deleted, permission denied).
    async fn watch(&mut self) -> Result<(), Box<dyn std::error::Error>>;
}

/// Metadata about a loaded configuration source.
///
/// Returned alongside the parsed configuration to enable drift detection
/// and observability without re-reading the source. The server stores
/// this metadata in [`AdminMetrics`](crate::admin::AdminMetrics) and uses
/// it for the `doctor` subcommand.
pub struct ConfigurationMetadata {
    /// Content hash of the configuration source (e.g., xxh3 hex of all loaded files).
    pub config_hash: String,
    /// Files that were loaded to produce this configuration.
    pub config_files: Vec<ConfigurationFile>,
}

impl ConfigurationMetadata {
    /// The last modification time of the files. `None` if there are no files, or if the
    /// system does not tell the time of one of them.
    #[must_use]
    pub fn modified(&self) -> Option<SystemTime> {
        let times: Option<Vec<SystemTime>> = self
            .config_files
            .iter()
            .map(ConfigurationFile::modified)
            .collect();
        times?.into_iter().max()
    }
}

/// The value of a parameter that is on or off, or `default` without it.
///
/// # Errors
///
/// Returns an error for a value other than `true`, `1`, `false` and `0`.
pub fn flag_param<S: BuildHasher>(
    params: &HashMap<String, String, S>,
    name: &str,
    default: bool,
) -> Result<bool, ConfigurationAdapterError> {
    match params.get(name).map(String::as_str) {
        None => Ok(default),
        Some("true" | "1") => Ok(true),
        Some("false" | "0") => Ok(false),
        Some(value) => Err(format!(
            "The configuration parameter '{name}' is '{value}', but has to be 'true', '1', \
             'false' or '0'"
        )
        .into()),
    }
}

/// Contains the parsed configuration, its source to watch for future changes,
/// and metadata about the configuration source.
pub type AdaptResult = Result<
    (
        ServerConfiguration,
        Box<dyn ConfigurationSource>,
        ConfigurationMetadata,
    ),
    ConfigurationAdapterError,
>;

/// Adapter for loading server configuration from a specific source.
///
/// Adapters are responsible for parsing configuration from their source
/// and producing a [`ServerConfiguration`].
/// They are registered by name in
/// [`ModuleLoader::register_configuration_adapters`](crate::loader::ModuleLoader::register_configuration_adapters)
/// and selected by the user via `--config-adapter <name>`.
///
/// # Arguments
///
/// The `params` `HashMap` contains source-specific parameters passed by the
/// user via `--config-params key=value`. For file-based adapters, the
/// `file` key is conventional.
///
/// # Example
///
/// ```ignore
/// struct YamlAdapter;
/// impl ConfigurationAdapter for YamlAdapter {
///     fn adapt(
///         &self,
///         params: &HashMap<String, String>,
///     ) -> AdaptResult {
///         let path = params.get("file").ok_or("missing 'file' param")?;
///         let (file, text) = ConfigurationFile::read(path.into())?;
///         let config = parse_yaml(&text)?;
///         let source = FileSource::new(vec![file]);
///         let metadata = ConfigurationMetadata { /* ... */ };
///         Ok((config, Box::new(source), metadata))
///     }
///
///     fn file_extensions(&self) -> &'static [&'static str] {
///         &["yaml", "yml"]
///     }
/// }
/// ```
pub trait ConfigurationAdapter {
    /// Load and adapt configuration from the source.
    ///
    /// # Arguments
    ///
    /// * `params` -- Source-specific parameters (e.g. file paths, database
    ///   URLs). Passed from the user via `--config-params`.
    ///
    /// # Returns
    ///
    /// A tuple of:
    ///
    /// 1. The parsed [`ServerConfiguration`].
    /// 2. The [`ConfigurationSource`] for detecting future changes.
    /// 3. [`ConfigurationMetadata`] with the content hash and the files.
    ///
    /// # Errors
    ///
    /// Returns an error when the source cannot be read or does not parse.
    fn adapt(&self, params: &HashMap<String, String>) -> AdaptResult;

    /// File extensions this adapter can handle.
    ///
    /// Used by file-based adapters to select the right adapter from a list
    /// of loaded files. Return an empty slice for non-file-based adapters.
    fn file_extensions(&self) -> &'static [&'static str] {
        &[]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: a value that is neither on nor off is an error, as it could be meant
    // either way.
    #[test]
    fn a_flag_parameter_takes_only_known_values() {
        for (value, expected) in [("true", true), ("1", true), ("false", false), ("0", false)] {
            let params = HashMap::from([("watch".to_string(), value.to_string())]);
            assert_eq!(flag_param(&params, "watch", !expected).unwrap(), expected);
        }
        for value in ["yes", "on", "TRUE", ""] {
            let params = HashMap::from([("watch".to_string(), value.to_string())]);
            let error = flag_param(&params, "watch", false).unwrap_err().to_string();
            assert!(error.contains(&format!("'watch' is '{value}'")), "{error}");
        }
        assert!(flag_param(&HashMap::new(), "watch", true).unwrap());
    }
}
