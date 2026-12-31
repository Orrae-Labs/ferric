//! Packages of the programs that `cargo build --release` has built.

mod archive;
mod deb;
mod rpm;
mod sbom;
mod windows;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use clap::{Args, ValueEnum};
use tempfile::TempDir;

use crate::process::{command, output};
use crate::workspace::Workspace;

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Format {
    /// `.tar.gz`, or `.zip` for Windows. The installer for Linux takes this one.
    Archive,
    /// Debian package. Uses Docker if `dpkg-deb` is not installed.
    Deb,
    /// RPM package. Uses Docker if `rpmbuild` is not installed.
    Rpm,
    /// Software bill of materials. Needs `cargo-cyclonedx`.
    Sbom,
    /// Installer for Windows. Needs Windows and Inno Setup.
    Windows,
}

#[derive(Args)]
pub(crate) struct Options {
    format: Format,
    /// The target that Ferric was built for with `--target`. The host if it is missing.
    #[arg(long)]
    target: Option<String>,
    /// Name the package as one that was built with `--features fips`
    #[arg(long)]
    fips: bool,
}

struct Release {
    root: PathBuf,
    triple: String,
    version: String,
    programs: PathBuf,
    fips: bool,
}

pub(crate) fn package(root: &Path, options: Options) -> anyhow::Result<()> {
    let workspace = Workspace::load(root)?;
    let target = root.join("target");
    let (triple, target) = match options.target {
        Some(triple) => {
            let target = target.join(&triple);
            (triple, target)
        }
        None => (host_triple(root)?, target),
    };
    let release = Release {
        root: root.to_owned(),
        triple,
        version: workspace.version()?.to_owned(),
        programs: target.join("release"),
        fips: options.fips,
    };

    fs::create_dir_all(release.dist())?;
    let file = match options.format {
        Format::Archive => archive::build(&release),
        Format::Deb => deb::build(&release),
        Format::Rpm => rpm::build(&release),
        Format::Sbom => sbom::build(&release, &workspace),
        Format::Windows => windows::build(&release),
    }?;
    eprintln!("created {}", file.display());
    Ok(())
}

pub(crate) fn host_triple(root: &Path) -> anyhow::Result<String> {
    let triple = output(command("rustc", root).args(["--print", "host-tuple"]))?;
    Ok(triple.trim_end().to_owned())
}

impl Release {
    fn dist(&self) -> PathBuf {
        self.root.join("dist")
    }

    /// `ferric-<version>-<triple>`, the start of the names that are not for one distribution.
    fn file_stem(&self) -> String {
        let name = if self.fips { "ferric+fips" } else { "ferric" };
        format!("{name}-{}-{}", self.version, self.triple)
    }

    const fn linux_package_name(&self) -> &'static str {
        if self.fips { "ferric3-fips" } else { "ferric3" }
    }

    /// The version for package managers, which sort `~` before the end: `3.0.0~rc.1` is older
    /// than `3.0.0`.
    fn linux_package_version(&self) -> String {
        self.version.replace('-', "~")
    }

    /// A directory inside the repository, which a container can see.
    fn staging(&self) -> anyhow::Result<TempDir> {
        let target = self.root.join("target");
        fs::create_dir_all(&target)?;
        tempfile::Builder::new()
            .prefix("package-")
            .tempdir_in(&target)
            .with_context(|| format!("cannot create a directory in {}", target.display()))
    }

    /// Copies the programs and libraries. A custom build can have any names.
    fn copy_programs(&self, to: &Path) -> anyhow::Result<()> {
        let entries = fs::read_dir(&self.programs).with_context(|| {
            format!(
                "cannot read {}, build Ferric with `cargo build --release` first",
                self.programs.display()
            )
        })?;
        fs::create_dir_all(to)?;
        let mut found = false;
        for entry in entries {
            let path = entry?.path();
            if let Some(name) = path.file_name()
                && path.is_file()
                && is_program(&path)
            {
                fs::copy(&path, to.join(name))?;
                found = true;
            }
        }
        if !found {
            bail!("{} has no programs", self.programs.display());
        }
        Ok(())
    }

    /// The files that the Debian and the RPM package install.
    fn copy_linux_tree(&self, to: &Path) -> anyhow::Result<()> {
        self.copy_programs(&to.join("usr/sbin"))?;
        copy_tree(
            &self.root.join("wwwroot"),
            &to.join("usr/share/ferric/wwwroot"),
        )?;
        copy_file(
            &self.root.join("packaging/linux/ferric.service"),
            &to.join("usr/lib/systemd/system/ferric.service"),
        )?;
        copy_file(
            &self.root.join("configs/ferric.pkgunix.conf"),
            &to.join("etc/ferric/ferric.conf"),
        )?;
        for directory in ["var/lib/ferric", "var/log/ferric", "run/ferric"] {
            fs::create_dir_all(to.join(directory))?;
        }
        Ok(())
    }
}

fn is_program(path: &Path) -> bool {
    path.extension().is_none_or(|extension| {
        ["exe", "dll", "dylib", "so"]
            .iter()
            .any(|known| extension == *known)
    })
}

fn copy_file(from: &Path, to: &Path) -> anyhow::Result<()> {
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(from, to).with_context(|| format!("cannot copy {}", from.display()))?;
    Ok(())
}

fn copy_tree(from: &Path, to: &Path) -> anyhow::Result<()> {
    for path in files(from)? {
        copy_file(&path, &to.join(path.strip_prefix(from)?))?;
    }
    Ok(())
}

/// All files below a directory, in a fixed order.
pub(crate) fn files(directory: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut entries = fs::read_dir(directory)
        .with_context(|| format!("cannot read {}", directory.display()))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    entries.sort();

    let mut found = Vec::new();
    for path in entries {
        if path.is_dir() {
            found.extend(files(&path)?);
        } else {
            found.push(path);
        }
    }
    Ok(found)
}
