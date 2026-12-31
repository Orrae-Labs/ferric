use std::fmt;
use std::path::Path;

use clap::ValueEnum;

use crate::process::{cargo, command, run};
use crate::workspace::Workspace;

const REPOSITORY_URL: &str = "https://github.com/Orrae-Labs/ferric";
const WINDOWS_TARGET: &str = "x86_64-pc-windows-gnu";
const E2E_IMAGE: &str = "e2e-test-ferric:latest";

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
                let ferric = Workspace::load(root)?.target_directory.join("debug/ferric");
                run(command("cargo", root)
                    .arg("run")
                    .args(manifest)
                    .arg("--")
                    .arg(ferric))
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
    Ok(Workspace::load(root)?
        .packages()
        .iter()
        .flat_map(|package| {
            package
                .features
                .keys()
                .filter(|feature| *feature != "fips" && *feature != "default")
                .map(|feature| format!("{}/{feature}", package.name))
        })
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
