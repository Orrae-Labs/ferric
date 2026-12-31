use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::Deserialize;

use crate::process::{command, output};

#[derive(Deserialize)]
pub(crate) struct Workspace {
    packages: Vec<Package>,
    #[serde(rename = "workspace_default_members")]
    default_members: Vec<String>,
    pub(crate) target_directory: PathBuf,
}

#[derive(Deserialize)]
pub(crate) struct Package {
    id: String,
    pub(crate) name: String,
    version: String,
    manifest_path: PathBuf,
    pub(crate) features: BTreeMap<String, Vec<String>>,
}

impl Workspace {
    pub(crate) fn load(root: &Path) -> anyhow::Result<Self> {
        let metadata = output(command("cargo", root).args([
            "metadata",
            "--locked",
            "--no-deps",
            "--format-version",
            "1",
        ]))?;
        serde_json::from_str(&metadata).context("cannot read the output of cargo metadata")
    }

    pub(crate) fn packages(&self) -> &[Package] {
        &self.packages
    }

    /// The version of Ferric.
    pub(crate) fn version(&self) -> anyhow::Result<&str> {
        self.packages
            .iter()
            .find(|package| package.name == "ferric-entrypoint")
            .map(|package| package.version.as_str())
            .context("the workspace has no package ferric-entrypoint")
    }

    /// The packages that are part of Ferric, which `xtask` is not.
    pub(crate) fn shipped_packages(&self) -> impl Iterator<Item = &Package> {
        self.packages
            .iter()
            .filter(|package| self.default_members.contains(&package.id))
    }
}

impl Package {
    pub(crate) fn directory(&self) -> anyhow::Result<&Path> {
        self.manifest_path
            .parent()
            .with_context(|| format!("the manifest of {} has no directory", self.name))
    }
}
