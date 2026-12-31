use std::fmt;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, bail};
use clap::ValueEnum;
use serde_json::Value;

const REPOSITORY_URL: &str = "https://github.com/Orrae-Labs/ferric";
const WINDOWS_TARGET: &str = "x86_64-pc-windows-gnu";
const E2E_IMAGE: &str = "e2e-test-ferric:latest";

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Step {
    /// Formatting of the Rust code
    Fmt,
    /// Clippy with the default features
    Clippy,
    /// Clippy with all features
    ClippyAllFeatures,
    /// Clippy for Windows. Needs the target `x86_64-pc-windows-gnu` and MinGW.
    ClippyWindows,
    /// Unit and integration tests. Needs `cargo-nextest`.
    Test,
    /// Tests in the documentation of the Rust code, which `cargo-nextest` cannot run
    DocTest,
    /// Documentation of the Rust code
    Rustdoc,
    /// Unused dependencies. Needs `cargo-shear`.
    Shear,
    /// Clippy for the fuzz targets
    Fuzz,
    /// The configurations in `docs`
    Configs,
    /// Format of the Markdown files in `docs`. Needs `rumdl`.
    Markdown,
    /// Links between files of this repository. Needs `lychee`.
    Links,
    /// Signs of careless generated code. Needs `npx`.
    Aislop,
}

impl fmt::Display for Step {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.to_possible_value()
            .map_or(Ok(()), |value| formatter.write_str(value.get_name()))
    }
}

impl Step {
    pub(crate) fn run(self, root: &Path) -> anyhow::Result<()> {
        match self {
            Self::Fmt => cargo(root, &["fmt", "--all", "--check"]),
            Self::Clippy => clippy(root, &["--locked", "--workspace"]),
            Self::ClippyAllFeatures => clippy(root, &["--locked", "--workspace", "--all-features"]),
            Self::ClippyWindows => {
                let features = features_for_windows(root)?;
                clippy(
                    root,
                    &[
                        "--locked",
                        "--workspace",
                        "--target",
                        WINDOWS_TARGET,
                        "--features",
                        &features,
                    ],
                )
            }
            Self::Test => cargo(
                root,
                &[
                    "nextest",
                    "run",
                    "--locked",
                    "--workspace",
                    "--no-fail-fast",
                ],
            ),
            Self::DocTest => cargo(
                root,
                &["test", "--locked", "--workspace", "--doc", "--no-fail-fast"],
            ),
            Self::Rustdoc => run(command("cargo", root)
                .args(["doc", "--locked", "--workspace", "--no-deps"])
                .env("RUSTDOCFLAGS", "-D warnings")),
            Self::Shear => cargo(root, &["shear"]),
            Self::Fuzz => clippy(root, &["--manifest-path", "fuzz/Cargo.toml"]),
            Self::Configs => {
                let manifest = ["--locked", "--manifest-path", "doctest/Cargo.toml"];
                clippy(root, &manifest)?;
                cargo(root, &["build", "--locked", "--package", "ferric"])?;
                run(command("cargo", root).arg("run").args(manifest))
            }
            Self::Markdown => {
                run(command("rumdl", root).args(["fmt", "--check", "docs"]))?;
                run(command("rumdl", root).args(["check", "docs"]))
            }
            Self::Links => check_links(root),
            Self::Aislop => run(command("npx", root).args(["--yes", "aislop", "scan"])),
        }
    }
}

/// Runs the end-to-end tests with `cargo test`: the tests of a file share their images, and
/// `cargo-nextest` would build them again for each test.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn run_e2e(root: &Path, args: &[String]) -> anyhow::Result<()> {
    run(command("docker", root).args([
        "build",
        "-f",
        "e2e/Dockerfile.test",
        "-t",
        E2E_IMAGE,
        ".",
    ]))?;
    run(command("cargo", &root.join("e2e")).arg("test").args(args))
}

/// Checks the links between files, also those that go through GitHub, without the network.
fn check_links(root: &Path) -> anyhow::Result<()> {
    let root_url = format!("file://{}", root.display());
    run(command("lychee", root)
        .args(["--offline", "--no-progress", "--include-fragments"])
        // The links in `docs` start at the root of the repository and have no extension
        .arg("--root-dir")
        .arg(root)
        .args(["--fallback-extensions", "md"])
        .arg("--remap")
        .arg(format!(
            "{REPOSITORY_URL}/(?:blob|tree)/main/(.*) {root_url}/$1"
        ))
        .args([
            "docs/**/*.md",
            "*.md",
            "e2e/README.md",
            "cross-build/README.md",
        ]))
}

/// All features of the workspace that build with MinGW, which the FIPS module does not.
fn features_for_windows(root: &Path) -> anyhow::Result<String> {
    let output = command("cargo", root)
        .args(["metadata", "--locked", "--no-deps", "--format-version", "1"])
        .output()
        .context("cannot run cargo metadata")?;
    if !output.status.success() {
        bail!("{}", String::from_utf8_lossy(&output.stderr));
    }
    let metadata: Value = serde_json::from_slice(&output.stdout)?;
    let packages = metadata
        .get("packages")
        .and_then(Value::as_array)
        .context("cargo metadata names no packages")?;
    Ok(packages
        .iter()
        .filter_map(|package| {
            let name = package.get("name")?.as_str()?;
            let features = package.get("features")?.as_object()?;
            Some(
                features
                    .keys()
                    .filter(|feature| *feature != "fips" && *feature != "default")
                    .map(move |feature| format!("{name}/{feature}")),
            )
        })
        .flatten()
        .collect::<Vec<_>>()
        .join(","))
}

fn clippy(root: &Path, args: &[&str]) -> anyhow::Result<()> {
    run(command("cargo", root).arg("clippy").args(args).args([
        "--all-targets",
        "--",
        "-D",
        "warnings",
    ]))
}

fn cargo(root: &Path, args: &[&str]) -> anyhow::Result<()> {
    run(command("cargo", root).args(args))
}

fn command(program: &str, directory: &Path) -> Command {
    let mut command = Command::new(program);
    command.current_dir(directory);
    command
}

fn run(command: &mut Command) -> anyhow::Result<()> {
    let program = command.get_program().to_string_lossy().into_owned();
    let status = command
        .status()
        .with_context(|| format!("cannot run {program}"))?;
    if !status.success() {
        bail!("{program} ended with {status}");
    }
    Ok(())
}
