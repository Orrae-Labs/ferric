//! The tasks of this repository, as `cargo xtask <command>`.

#![forbid(unsafe_code)]
#![expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]

mod cross;
mod installer;
mod machine;
mod nix;
mod package;
mod process;
mod steps;
mod workspace;

use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand, ValueEnum};

use crate::steps::Step;

#[derive(Parser)]
#[command(name = "cargo xtask", about = "Run the tasks of this repository")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run everything that must pass before a push, apart from the end-to-end tests
    Check {
        /// The steps to run. All of them if there are none.
        steps: Vec<Step>,
    },
    /// Build the test image and run the end-to-end tests. Needs Docker and `protoc`.
    E2e {
        /// Arguments for `cargo test`, such as `--test acme`
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run the tests that need IPv6 in an emulated machine that has it. Needs Docker and Linux on
    /// x86-64.
    Ipv6,
    /// Run the tests that need TLS in the kernel in an emulated machine that has it. Needs Docker
    /// and Linux on x86-64.
    KernelTls,
    /// Put a release build into a package in `dist`
    Package(package::Options),
    /// Build the installer for Linux, `dist/install.sh`
    Installer,
    /// Create the sysroots for `cross-build` from packages of Debian and Alpine Linux
    Sysroot(cross::SysrootOptions),
    /// Build Ferric for a Linux target, with the libraries of a sysroot
    CrossBuild(cross::BuildOptions),
    /// Set the pins of the Git submodules in `nix/package.nix`. Needs Nix.
    NixPins,
}

fn main() -> ExitCode {
    let result = cross::wrapper::run_if_called()
        .unwrap_or_else(|| execute(Cli::parse().command).map(|()| ExitCode::SUCCESS));
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn execute(command: Command) -> anyhow::Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("the xtask crate has no parent directory")?;
    match command {
        Command::Check { steps } => check(root, &steps),
        Command::E2e { args } => steps::run_e2e(root, &args),
        Command::Ipv6 => machine::test_ipv6(root),
        Command::KernelTls => machine::test_kernel_tls(root),
        Command::Package(options) => package::package(root, options),
        Command::Installer => installer::build(root),
        Command::Sysroot(options) => cross::prepare_sysroots(root, &options),
        Command::CrossBuild(options) => cross::build(root, &options),
        Command::NixPins => nix::update_pins(root),
    }
}

/// Runs all steps, also after one has failed, and names the failed ones at the end.
fn check(root: &Path, steps: &[Step]) -> anyhow::Result<()> {
    let steps = if steps.is_empty() {
        Step::value_variants()
    } else {
        steps
    };

    let mut failed = Vec::new();
    for step in steps {
        eprintln!("\n=== {step}");
        if let Err(error) = step.run(root) {
            eprintln!("{step}: {error:#}");
            failed.push(step.to_string());
        }
    }

    eprintln!(
        "\n{} of {} steps passed",
        steps.len() - failed.len(),
        steps.len()
    );
    if !failed.is_empty() {
        bail!("failed: {}", failed.join(", "));
    }
    Ok(())
}
