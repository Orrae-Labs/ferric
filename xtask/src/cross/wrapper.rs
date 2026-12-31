//! Build scripts want the path of a compiler, without arguments. So the compiler is a link to
//! this program, which adds the arguments for the sysroot and starts Clang.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::Context;

pub(crate) fn directory(sysroot: &Path) -> PathBuf {
    sysroot.join("bin")
}

/// Creates `<sysroot>/bin/<name>`, and next to it a file with the program and its arguments.
pub(crate) fn create(
    sysroot: &Path,
    name: &str,
    program: &str,
    args: &[String],
) -> anyhow::Result<PathBuf> {
    let directory = directory(sysroot);
    fs::create_dir_all(&directory)?;
    let link = directory.join(name);
    if link.is_symlink() {
        fs::remove_file(&link)?;
    }
    link_file(&env::current_exe()?, &link)?;
    fs::write(
        link.with_extension("args"),
        format!("{program}\n{}\n", args.join("\n")),
    )?;
    Ok(link)
}

/// Runs the compiler if this program was started through a link of `create`.
pub(crate) fn run_if_called() -> Option<anyhow::Result<ExitCode>> {
    let mut args = env::args_os();
    let called = PathBuf::from(args.next()?);
    let config = called.with_extension("args");
    (called.is_symlink() && config.is_file()).then(|| compile(&config, args))
}

fn compile(config: &Path, args: impl Iterator<Item = OsString>) -> anyhow::Result<ExitCode> {
    let config = fs::read_to_string(config)?;
    let (program, sysroot_args) = config
        .split_once('\n')
        .context("the file with the arguments is empty")?;

    // The profile is of the Rust code alone: CMake cannot link its tests with these options
    let args: Vec<_> = args
        .filter(|arg| !arg.to_str().is_some_and(is_profile_option))
        .collect();
    let links = !args.iter().any(|arg| {
        arg.to_str()
            .is_some_and(|arg| matches!(arg, "-c" | "-E" | "-S") || arg.starts_with("-M"))
    });
    let mut command = Command::new(program);
    command.args(sysroot_args.lines());
    if links {
        command.arg("-fuse-ld=lld");
    }
    let status = command
        .args(args)
        .status()
        .with_context(|| format!("cannot run {program}"))?;
    let code = status.code().and_then(|code| u8::try_from(code).ok());
    Ok(ExitCode::from(code.unwrap_or(1)))
}

fn is_profile_option(arg: &str) -> bool {
    ["-fprofile-generate", "-fprofile-use", "-fprofile-instr-"]
        .iter()
        .any(|option| arg.starts_with(option))
}

#[cfg(unix)]
fn link_file(from: &Path, to: &Path) -> anyhow::Result<()> {
    std::os::unix::fs::symlink(from, to).with_context(|| format!("cannot create {}", to.display()))
}

#[cfg(not(unix))]
fn link_file(_from: &Path, _to: &Path) -> anyhow::Result<()> {
    anyhow::bail!("a build with a sysroot needs Linux")
}
