//! Runs the tests that need IPv6 in a machine that has it.
//!
//! A container shares the kernel of its host, which can lack IPv6, as that of many build services
//! does. So the container emulates a machine, which has a kernel of its own.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, bail};
use serde::Deserialize;

use crate::process::{command, output, run};

const IMAGE: &str = "ferric-ipv6-test";
const INIT: &str = include_str!("ipv6/init");
/// What `init` writes at the end if no test failed.
const PASSED: &str = "ALL-TESTS-PASSED";
const PACKAGES: [&str; 2] = ["quinn", "quinn-udp"];

/// Puts the files into the memory of the machine and starts it.
const START: &str = r#"set -e
cp -r /files /root/files
cd /root/files
mkdir -p bin dev proc sys tmp
cp "$(command -v busybox)" bin/
find . | cpio --create --format newc --quiet | gzip -1 > /initrd.gz
exec timeout 300 qemu-system-x86_64 -accel tcg,thread=multi -cpu max -smp 4 -m 3G \
    -nographic -no-reboot -kernel /boot/vmlinuz-* -initrd /initrd.gz \
    -append 'console=ttyS0 quiet panic=-1 rdinit=/init'
"#;

/// A line that Cargo writes about a target it built.
#[derive(Deserialize)]
struct Artifact {
    executable: Option<PathBuf>,
}

pub(crate) fn test(root: &Path) -> anyhow::Result<()> {
    let files = tempfile::tempdir().context("cannot create a temporary directory")?;
    for executable in build_tests(root)? {
        add_test(files.path(), &executable)
            .with_context(|| format!("cannot copy {}", executable.display()))?;
    }
    add_file(files.path(), Path::new("/etc/hosts"), |path| {
        std::fs::write(path, "127.0.0.1 localhost\n::1 localhost\n")
    })?;
    let init = files.path().join("init");
    std::fs::write(&init, INIT)?;
    run(command("chmod", root).arg("755").arg(&init))?;

    run(command("docker", root).args(["build", "-t", IMAGE, "xtask/src/ipv6"]))?;
    let mut machine = command("docker", root)
        .args(["run", "--rm", "--volume"])
        .arg(format!("{}:/files:ro", files.path().display()))
        .args([IMAGE, "sh", "-c", START])
        .stdout(Stdio::piped())
        .spawn()
        .context("cannot run docker")?;
    let console = machine.stdout.take().context("docker has no output")?;
    let has_passed = show_console(BufReader::new(console))?;
    let status = machine.wait()?;
    if !status.success() || !has_passed {
        bail!("a test failed, or the machine did not get to the end ({status})");
    }
    Ok(())
}

/// Builds the tests, and returns their executables.
fn build_tests(root: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let packages = PACKAGES.map(|package| format!("--package={package}"));
    let messages = output(
        command("cargo", root)
            .args(["test", "--locked", "--no-run", "--message-format=json"])
            .args(packages)
            .stderr(Stdio::inherit()),
    )?;
    let mut executables = Vec::new();
    for message in messages.lines() {
        let artifact: Artifact =
            serde_json::from_str(message).context("cannot read the output of cargo test")?;
        executables.extend(artifact.executable);
    }
    Ok(executables)
}

/// Adds an executable without its debug information, and the libraries that it loads.
fn add_test(files: &Path, executable: &Path) -> anyhow::Result<()> {
    let name = executable.file_name().context("it has no name")?;
    add_file(files, &Path::new("/tests").join(name), |path| {
        std::fs::copy(executable, path).map(drop)
    })?;
    run(command("strip", files).arg(Path::new("tests").join(name)))?;

    let libraries = output(command("ldd", files).arg(executable))?;
    let libraries: BTreeSet<&str> = libraries
        .split_whitespace()
        .filter(|word| word.starts_with('/'))
        .collect();
    for library in libraries {
        add_file(files, Path::new(library), |path| {
            std::fs::copy(library, path).map(drop)
        })?;
    }
    Ok(())
}

/// Lets `write` create the file for `path` in the machine.
fn add_file(
    files: &Path,
    path: &Path,
    write: impl FnOnce(&Path) -> std::io::Result<()>,
) -> anyhow::Result<()> {
    let path = files.join(path.strip_prefix("/")?);
    if let Some(directory) = path.parent() {
        std::fs::create_dir_all(directory)?;
    }
    write(&path).with_context(|| format!("cannot write {}", path.display()))
}

/// Shows what the machine writes, and returns whether all tests passed.
fn show_console(mut console: impl BufRead) -> anyhow::Result<bool> {
    let mut has_passed = false;
    let mut line = Vec::new();
    while console.read_until(b'\n', &mut line)? > 0 {
        has_passed |= String::from_utf8_lossy(&line).trim_end() == PASSED;
        std::io::stderr().write_all(&line)?;
        line.clear();
    }
    Ok(has_passed)
}
