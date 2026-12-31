use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Context;

use super::{Release, archive};
use crate::process::{command, run};
use crate::workspace::Workspace;

pub(crate) fn build(release: &Release, workspace: &Workspace) -> anyhow::Result<PathBuf> {
    remove_boms(workspace)?;
    for format in ["json", "xml"] {
        let mut cyclonedx = command("cargo", &release.root);
        cyclonedx
            .args(["cyclonedx", "--describe", "binaries", "--format", format])
            .args(["--target", &release.triple]);
        if release.fips {
            cyclonedx.args(["--features", "fips"]);
        }
        run(&mut cyclonedx)?;
    }

    let staging = release.staging()?;
    for package in workspace.shipped_packages() {
        for file in boms_in(package.directory()?)? {
            let name = file.file_name().context("the SBOM has no name")?;
            fs::copy(&file, staging.path().join(name))?;
        }
    }
    let file = archive::compress(
        release,
        staging.path(),
        &format!("{}-sbom", release.file_stem()),
    )?;
    remove_boms(workspace)?;
    Ok(file)
}

fn remove_boms(workspace: &Workspace) -> anyhow::Result<()> {
    for package in workspace.packages() {
        for file in boms_in(package.directory()?)? {
            fs::remove_file(file)?;
        }
    }
    Ok(())
}

fn boms_in(directory: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        let is_bom = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".cdx.json") || name.ends_with(".cdx.xml"));
        if is_bom {
            found.push(path);
        }
    }
    Ok(found)
}
