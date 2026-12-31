//! Runs tests that need something of the kernel in a machine that has it.
//!
//! A container shares the kernel of its host, which can lack IPv6 or TLS, as those of many build
//! services do. So the container emulates a machine, which has a kernel of its own.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, bail};
use serde::Deserialize;

use crate::process::{command, output, run};

const IMAGE: &str = "ferric-test-machine";
const INIT: &str = include_str!("machine/init");
/// What `init` writes at the end if no test failed.
const PASSED: &str = "ALL-TESTS-PASSED";
/// The directory of the executables in the machine, apart from the programs that a test starts by
/// the path that they have here.
const TESTS: &str = "/tests";

/// Puts the files into the memory of the machine and starts it.
const START: &str = r#"set -e
cp -r /files /root/files
cd /root/files
mkdir -p bin dev proc sys tmp lib/modules
cp -r /lib/modules/. lib/modules/
cp "$(command -v busybox)" bin/
find . | cpio --create --format newc --quiet | gzip -1 > /initrd.gz
exec timeout 600 qemu-system-x86_64 -accel tcg,thread=multi -cpu max -smp 4 -m 3G \
    -nographic -no-reboot -kernel /boot/vmlinuz-* -initrd /initrd.gz \
    -append 'console=ttyS0 quiet panic=-1 rdinit=/init'
"#;

/// A line that Cargo writes about a target it built.
#[derive(Deserialize)]
struct Artifact {
    executable: Option<PathBuf>,
    #[serde(default)]
    profile: Profile,
}

#[derive(Default, Deserialize)]
struct Profile {
    test: bool,
}

/// Which tests to run in the machine.
struct Tests {
    /// Selects the packages and targets for `cargo test`.
    targets: &'static [&'static str],
    /// Arguments for the tests, such as parts of their names.
    arguments: &'static str,
    /// Parts of names. A test with each must have passed.
    required: &'static str,
}

/// Runs the tests that need IPv6.
pub(crate) fn test_ipv6(root: &Path) -> anyhow::Result<()> {
    // The other tests also run without IPv6, and the emulation is too slow for the time limits of
    // some.
    let names = "v6 dualstack endpoint::local_addr";
    test(
        root,
        &Tests {
            targets: &["--package=quinn", "--package=quinn-udp"],
            arguments: names,
            required: names,
        },
    )
}

/// Runs the tests that need TLS in the kernel, which are ignored elsewhere.
pub(crate) fn test_kernel_tls(root: &Path) -> anyhow::Result<()> {
    test(
        root,
        &Tests {
            targets: &[
                "--package=ferric",
                "--package=ferric-http-server",
                "--package=zincio",
                "--lib",
                "--test=mtls",
            ],
            arguments: "kernel_tls --include-ignored --test-threads=1",
            required: "server::kernel_tls net::kernel_tls ^test.kernel_tls",
        },
    )
}

fn test(root: &Path, tests: &Tests) -> anyhow::Result<()> {
    let files = tempfile::tempdir().context("cannot create a temporary directory")?;
    for artifact in build_tests(root, tests.targets)? {
        let Some(executable) = artifact.executable else {
            continue;
        };
        add_executable(files.path(), &executable, artifact.profile.test)
            .with_context(|| format!("cannot copy {}", executable.display()))?;
    }
    for (name, content) in [("arguments", tests.arguments), ("required", tests.required)] {
        std::fs::write(files.path().join(name), format!("{content}\n"))?;
    }
    add_file(files.path(), Path::new("/etc/hosts"), |path| {
        std::fs::write(path, "127.0.0.1 localhost\n::1 localhost\n")
    })?;
    let init = files.path().join("init");
    std::fs::write(&init, INIT)?;
    run(command("chmod", root).arg("755").arg(&init))?;

    run(command("docker", root).args(["build", "-t", IMAGE, "xtask/src/machine"]))?;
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

/// Builds the tests, and the programs that they start.
fn build_tests(root: &Path, targets: &[&str]) -> anyhow::Result<Vec<Artifact>> {
    let messages = output(
        command("cargo", root)
            .args(["test", "--locked", "--no-run", "--message-format=json"])
            .args(targets)
            .stderr(Stdio::inherit()),
    )?;
    messages
        .lines()
        .map(|message| {
            serde_json::from_str(message).context("cannot read the output of cargo test")
        })
        .collect()
}

/// Adds an executable without its debug information, and the libraries that it loads.
fn add_executable(files: &Path, executable: &Path, is_test: bool) -> anyhow::Result<()> {
    let target = if is_test {
        let name = executable.file_name().context("it has no name")?;
        Path::new(TESTS).join(name)
    } else {
        executable.to_owned()
    };
    add_file(files, &target, |path| {
        std::fs::copy(executable, path).map(drop)
    })?;
    run(command("strip", files).arg(target.strip_prefix("/")?))?;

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
