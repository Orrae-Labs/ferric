//! The checks of this repository, as `cargo xtask <command>`.
//!
//! Building and packaging is in the `Justfile`.

#![forbid(unsafe_code)]

mod steps;

use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand, ValueEnum};

use crate::steps::Step;

#[derive(Parser)]
#[command(name = "cargo xtask", about = "Run the checks of this repository")]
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
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Check { steps } => check(&steps),
        Command::E2e { args } => root().and_then(|root| steps::run_e2e(root, &args)),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

/// Runs all steps, also after one has failed, and names the failed ones at the end.
fn check(steps: &[Step]) -> anyhow::Result<()> {
    let root = root()?;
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

fn root() -> anyhow::Result<&'static Path> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("the xtask crate has no parent directory")
}
