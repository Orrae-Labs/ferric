//! Converts Ferron 2 KDL configurations to Ferric 3 ones.

#![forbid(unsafe_code)]

mod access;
mod addresses;
mod client_certificates;
mod host_tls;
mod hosts;
mod inherited;
mod names;
mod read_kdl;
mod translate;

use std::path::Path;

use crate::read_kdl::read_kdl_file;
use crate::translate::{MigrationDiagnostics, translate};

/// A converted configuration.
#[derive(Debug)]
pub struct Conversion {
    /// The content of the `ferric.conf` file.
    pub config: String,
    /// What the operator has to look at.
    pub warnings: Vec<String>,
}

/// Converts the Ferron 2 configuration in the file `input`.
///
/// # Errors
///
/// Returns an error if the file, or one that it includes, cannot be read, or if
/// it has a setting that cannot be converted.
pub fn convert_file(input: &Path) -> anyhow::Result<Conversion> {
    let document = read_kdl_file(input)
        .map_err(|error| anyhow::anyhow!("Error reading the input KDL configuration: {error}"))?;
    let mut diagnostics = MigrationDiagnostics::new();
    let mut converted = translate(&document, input, &mut diagnostics)
        .map_err(|error| anyhow::anyhow!("Error converting the server configuration: {error}"))?;
    host_tls::apply_to_hosts(&mut converted, &mut diagnostics);
    names::check(&converted.statements)
        .map_err(|error| anyhow::anyhow!("Error converting the server configuration: {error}"))?;

    let mut config = String::new();
    for todo in diagnostics.todos {
        config.push_str("# TODO(ferric-kdl2ferric): ");
        config.push_str(&todo);
        config.push('\n');
    }
    if !config.is_empty() {
        config.push('\n');
    }
    config.push_str(&converted.to_string());
    Ok(Conversion {
        config,
        warnings: diagnostics.warnings,
    })
}
