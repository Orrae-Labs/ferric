use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};

use super::{Release, copy_file, copy_tree};
use crate::process::{command, run};

const COMPILERS: [&str; 2] = [
    r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    r"C:\Program Files\Inno Setup 6\ISCC.exe",
];

pub(crate) fn build(release: &Release) -> anyhow::Result<PathBuf> {
    if !release.triple.contains("windows") {
        bail!("{} is not a target for Windows", release.triple);
    }
    let directory = release.root.join("packaging/windows");
    let staging = directory.join("staging");
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    release.copy_programs(&staging)?;
    copy_file(
        &release.root.join("configs/ferric.pkgwin.conf"),
        &staging.join("ferric.conf"),
    )?;
    copy_tree(&release.root.join("wwwroot"), &staging.join("wwwroot"))?;

    let compiler = COMPILERS
        .into_iter()
        .find(|path| Path::new(path).exists())
        .unwrap_or("iscc.exe");
    let script = if release.fips {
        "ferric-fips.iss"
    } else {
        "ferric.iss"
    };
    run(command(compiler, &directory)
        .arg(format!("/DMyAppTargetTriple={}", release.triple))
        .arg(format!("/DMyAppVersion={}", release.version))
        .arg(script))
    .context("cannot compile the installer with Inno Setup")?;
    fs::remove_dir_all(&staging)?;
    Ok(release
        .dist()
        .join(format!("{}-setup.exe", release.file_stem())))
}
