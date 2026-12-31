use std::fs;
use std::path::Path;

use anyhow::{Context, bail};
use serde::Deserialize;

use crate::process::{command, output};

#[derive(Deserialize)]
struct Prefetched {
    hash: String,
}

/// `nix/package.nix` fetches the Git submodules itself, because a flake does not contain them.
pub(crate) fn update_pins(root: &Path) -> anyhow::Result<()> {
    let file = root.join("nix/package.nix");
    let old = fs::read_to_string(&file)?;
    let mut package = old.clone();

    let submodules = output(command("git", root).args([
        "config",
        "--file",
        ".gitmodules",
        "--get-regexp",
        r"^submodule\..*\.path$",
    ]))?;
    for line in submodules.lines() {
        let (key, path) = line
            .split_once(' ')
            .with_context(|| format!("cannot read `{line}` in .gitmodules"))?;
        let url_key = format!("{}.url", key.trim_end_matches(".path"));
        let url = output(command("git", root).args([
            "config",
            "--file",
            ".gitmodules",
            "--get",
            &url_key,
        ]))?;
        let (owner, repo) = url
            .trim_end()
            .strip_prefix("https://github.com/")
            .map(|name| name.trim_end_matches(".git"))
            .and_then(|name| name.split_once('/'))
            .with_context(|| format!("{path} is not from GitHub"))?;
        let revision = output(command("git", root).args(["rev-parse", &format!("HEAD:{path}")]))?;
        let revision = revision.trim_end();
        let prefetched = output(command("nix", root).args([
            "--extra-experimental-features",
            "nix-command flakes",
            "flake",
            "prefetch",
            "--json",
            &format!("github:{owner}/{repo}/{revision}"),
        ]))?;
        let Prefetched { hash } = serde_json::from_str(&prefetched)?;
        package = set_pin(&package, repo, revision, &hash)?;
    }

    if package == old {
        eprintln!("the pins are up to date");
    } else {
        fs::write(&file, package)?;
        eprintln!("changed {}", file.display());
    }
    Ok(())
}

/// Sets `rev` and `hash`, which follow the line `repo = "<repo>";`.
fn set_pin(package: &str, repo: &str, revision: &str, hash: &str) -> anyhow::Result<String> {
    let repo_line = format!("repo = \"{repo}\";");
    let (before, after) = package
        .split_once(&repo_line)
        .with_context(|| format!("nix/package.nix does not fetch {repo}"))?;
    let Some((pins, rest)) = after.split_once("};") else {
        bail!("nix/package.nix does not end the block of {repo}");
    };
    let pins = set_value(pins, "rev", revision)?;
    let pins = set_value(&pins, "hash", hash)?;
    Ok(format!("{before}{repo_line}{pins}}};{rest}"))
}

fn set_value(block: &str, name: &str, value: &str) -> anyhow::Result<String> {
    let start = format!("{name} = \"");
    let (before, after) = block
        .split_once(&start)
        .with_context(|| format!("nix/package.nix has no `{name}` for a submodule"))?;
    let (_old, rest) = after
        .split_once('"')
        .with_context(|| format!("nix/package.nix does not end the value of `{name}`"))?;
    Ok(format!("{before}{start}{value}\"{rest}"))
}

#[cfg(test)]
mod tests {
    use super::set_pin;

    const PACKAGE: &str = r#"
  first = fetchFromGitHub {
    owner = "a";
    repo = "first";
    rev = "1";
    hash = "sha256-1";
  };
  second = fetchFromGitHub {
    owner = "b";
    repo = "second";
    rev = "2";
    hash = "sha256-2";
  };
"#;

    // Requirement: only the revision and the hash of the named repository change.
    #[test]
    fn sets_the_pin_of_one_repository() {
        let expected = PACKAGE
            .replace("rev = \"2\"", "rev = \"3\"")
            .replace("sha256-2", "sha256-3");
        assert_eq!(
            set_pin(PACKAGE, "second", "3", "sha256-3").unwrap(),
            expected
        );
    }

    // Requirement: a submodule that the Nix package does not fetch is an error, because the
    // package would miss its files.
    #[test]
    fn refuses_a_repository_that_is_not_fetched() {
        let error = set_pin(PACKAGE, "third", "3", "sha256-3").unwrap_err();
        assert_eq!(error.to_string(), "nix/package.nix does not fetch third");
    }
}
