use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::Context;

use crate::package::files;

const DIRECTORY: &str = "$FERRIC_INSTALLER_EXTRACT_DIR";

/// Puts the files of the installer into one script, which writes them to a temporary directory
/// and starts the installer there.
pub(crate) fn build(root: &Path) -> anyhow::Result<()> {
    let source = root.join("installer/src");
    let mut script = String::from("#!/bin/sh\nFERRIC_INSTALLER_EXTRACT_DIR=$(mktemp -d)\n");
    for path in files(&source)? {
        let name = path
            .strip_prefix(&source)?
            .to_str()
            .context("a file of the installer has a name that is not UTF-8")?;
        add_file(&mut script, name, &fs::read_to_string(&path)?)?;
    }
    let config = fs::read_to_string(root.join("configs/ferric.pkgunix.conf"))?;
    add_file(&mut script, "ferric.conf", &config)?;
    writeln!(script, ". \"{DIRECTORY}/main.sh\"")?;

    let dist = root.join("dist");
    fs::create_dir_all(&dist)?;
    let file = dist.join("install.sh");
    fs::write(&file, script)?;
    make_executable(&file)?;
    eprintln!("created {}", file.display());
    Ok(())
}

/// Each line starts with `X`, so that none can end the here-document.
fn add_file(script: &mut String, name: &str, content: &str) -> anyhow::Result<()> {
    if let Some((directory, _name)) = name.rsplit_once('/') {
        writeln!(script, "mkdir -p \"{DIRECTORY}/{directory}\"")?;
    }
    writeln!(script, "sed 's/^X//' > \"{DIRECTORY}/{name}\" << 'EOF'")?;
    for line in content.lines() {
        writeln!(script, "X{line}")?;
    }
    writeln!(script, "EOF")?;
    Ok(())
}

#[cfg(unix)]
fn make_executable(file: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(file, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(not(unix))]
fn make_executable(_file: &Path) -> anyhow::Result<()> {
    anyhow::bail!("build the installer on Linux, this system cannot mark it as a program")
}
