use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, bail};
use flate2::read::MultiGzDecoder;
use tempfile::TempDir;

use super::target::{Libc, Target};
use crate::process::{command, output, run};

const DEBIAN: &str = "https://deb.debian.org/debian";
const ALPINE: &str = "https://dl-cdn.alpinelinux.org/alpine/v3.24/main";

pub(crate) fn create(target: &Target, directory: &Path) -> anyhow::Result<()> {
    eprintln!("creating {}", directory.display());
    let parent = directory
        .parent()
        .context("the sysroot has no parent directory")?;
    fs::create_dir_all(parent)?;
    let new = TempDir::with_prefix_in("new-", parent)?;
    let downloads = TempDir::with_prefix_in("download-", parent)?;
    match target.libc {
        Libc::Gnu {
            debian_architecture,
            suite,
            gcc,
        } => create_gnu(
            new.path(),
            downloads.path(),
            debian_architecture,
            suite,
            gcc,
        )?,
        Libc::Musl {
            alpine_architecture,
        } => create_musl(new.path(), downloads.path(), alpine_architecture)?,
    }
    if directory.exists() {
        fs::remove_dir_all(directory)?;
    }
    fs::rename(new.keep(), directory)?;
    Ok(())
}

/// The directory with the startup objects, such as `usr/lib/gcc/i686-linux-gnu/10`.
pub(crate) fn gnu_gcc_directory(sysroot: &Path, gcc: &str) -> anyhow::Result<PathBuf> {
    for entry in fs::read_dir(sysroot.join("usr/lib/gcc"))? {
        let directory = entry?.path().join(gcc);
        if directory.join("crtbeginS.o").exists() {
            return Ok(directory);
        }
    }
    bail!("{} has no GCC {gcc}", sysroot.display())
}

fn create_gnu(
    sysroot: &Path,
    downloads: &Path,
    architecture: &str,
    suite: &str,
    gcc: &str,
) -> anyhow::Result<()> {
    let index = downloads.join("Packages.xz");
    download(
        &format!("{DEBIAN}/dists/{suite}/main/binary-{architecture}/Packages.xz"),
        &index,
    )?;
    let index = output(
        command("xz", downloads)
            .args(["--decompress", "--stdout"])
            .arg(&index),
    )?;

    for name in [
        "libc6",
        "libc6-dev",
        "linux-libc-dev",
        "libgcc-s1",
        &format!("libgcc-{gcc}-dev"),
        "libstdc++6",
        &format!("libstdc++-{gcc}-dev"),
    ] {
        let file = field(&index, "Package: ", name, "Filename: ")
            .with_context(|| format!("Debian {suite} has no {name} for {architecture}"))?;
        let package = downloads.join("package.deb");
        download(&format!("{DEBIAN}/{file}"), &package)?;
        run(command("ar", downloads)
            .arg("x")
            .arg(&package)
            .arg("data.tar.xz"))?;
        run(command("xz", downloads).args(["--decompress", "--force", "data.tar.xz"]))?;
        unpack(File::open(downloads.join("data.tar"))?, sysroot)
            .with_context(|| format!("cannot unpack {name}"))?;
    }

    // Newer releases have all files in `/usr`, and `base-files` has the links to them
    for name in ["lib", "lib64"] {
        let merged = Path::new("usr").join(name);
        if !sysroot.join(name).exists() && sysroot.join(&merged).exists() {
            link(&merged, &sysroot.join(name))?;
        }
    }
    gnu_gcc_directory(sysroot, gcc)?;
    Ok(())
}

/// Unpacks an archive. A link to `/lib` becomes one to `lib` in the same directory, and a link to
/// anything outside of the directory is an error.
fn unpack(archive: impl Read, directory: &Path) -> anyhow::Result<()> {
    let mut archive = tar::Archive::new(archive);
    // An APK has 3 archives in one file
    archive.set_ignore_zeros(true);
    for entry in archive.entries()? {
        let mut entry = entry?;
        if entry.header().entry_type().is_symlink() {
            let path = entry.path()?;
            let target = entry.link_name()?.context("a link has no target")?;
            let target = link_inside(&path, &target)
                .with_context(|| format!("{} links to {}", path.display(), target.display()))?;
            let path = directory.join(&path);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            link(&target, &path)?;
            continue;
        }
        entry.unpack_in(directory)?;
    }
    Ok(())
}

/// The target of the link at `path`, relative to the link. `None` if one of them is outside.
fn link_inside(path: &Path, target: &Path) -> Option<PathBuf> {
    let mut depth: usize = 0;
    for component in path.parent()?.components() {
        depth = match component {
            Component::Normal(_) => depth.checked_add(1)?,
            Component::CurDir => depth,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        };
    }
    if let Ok(target) = target.strip_prefix("/") {
        let up: PathBuf = std::iter::repeat_n("..", depth).collect();
        return Some(up.join(target));
    }
    for component in target.components() {
        depth = match component {
            Component::ParentDir => depth.checked_sub(1)?,
            Component::Normal(_) => depth.checked_add(1)?,
            Component::CurDir => depth,
            Component::RootDir | Component::Prefix(_) => return None,
        };
    }
    Some(target.to_owned())
}

fn create_musl(sysroot: &Path, downloads: &Path, architecture: &str) -> anyhow::Result<()> {
    let repository = format!("{ALPINE}/{architecture}");
    let index_file = downloads.join("APKINDEX.tar.gz");
    download(&format!("{repository}/APKINDEX.tar.gz"), &index_file)?;
    let mut index = Vec::new();
    MultiGzDecoder::new(File::open(&index_file)?).read_to_end(&mut index)?;
    let index = String::from_utf8_lossy(&index);

    let packages = downloads.join("packages");
    fs::create_dir(&packages)?;
    for name in [
        "musl-dev",
        "linux-headers",
        "libc++-dev",
        "libc++-static",
        "libgcc-static",
        "gcc",
    ] {
        let version = field(&index, "P:", name, "V:")
            .with_context(|| format!("Alpine Linux has no {name} for {architecture}"))?;
        let package = downloads.join("package.apk");
        download(&format!("{repository}/{name}-{version}.apk"), &package)?;
        unpack(MultiGzDecoder::new(File::open(&package)?), &packages)
            .with_context(|| format!("cannot unpack {name}"))?;
    }

    let libraries = sysroot.join("lib");
    fs::create_dir(&libraries)?;
    fs::rename(packages.join("usr/include"), sysroot.join("include"))?;
    let gcc = packages.join("usr/lib/gcc");
    for path in crate::package::files(&packages.join("usr/lib"))? {
        let Some(name) = path.file_name() else {
            continue;
        };
        let is_library = path.parent() == Some(&packages.join("usr/lib"))
            && path
                .extension()
                .is_some_and(|extension| extension == "a" || extension == "o");
        let is_startup_object = path.starts_with(&gcc)
            && [
                "crtbeginS.o",
                "crtendS.o",
                "crtbeginT.o",
                "crtend.o",
                "libgcc.a",
            ]
            .iter()
            .any(|known| name == *known);
        if is_library || is_startup_object {
            fs::copy(&path, libraries.join(name))?;
        }
    }
    Ok(())
}

/// Finds a field in an index of packages, where an empty line ends each package.
fn field<'a>(index: &'a str, name_field: &str, name: &str, wanted_field: &str) -> Option<&'a str> {
    index
        .split("\n\n")
        .find(|package| {
            package
                .lines()
                .any(|line| line.strip_prefix(name_field) == Some(name))
        })?
        .lines()
        .find_map(|line| line.strip_prefix(wanted_field))
}

fn download(url: &str, file: &Path) -> anyhow::Result<()> {
    run(command("curl", Path::new("."))
        .args(["--fail", "--silent", "--show-error", "--location"])
        .args(["--retry", "3", "--output"])
        .arg(file)
        .arg(url))
    .with_context(|| format!("cannot download {url}"))
}

#[cfg(unix)]
fn link(target: &Path, link: &Path) -> anyhow::Result<()> {
    std::os::unix::fs::symlink(target, link)
        .with_context(|| format!("cannot create {}", link.display()))
}

#[cfg(not(unix))]
fn link(_target: &Path, _link: &Path) -> anyhow::Result<()> {
    bail!("a sysroot needs Linux")
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{field, link_inside};

    // Requirement: the field belongs to the package with exactly this name, wherever the field is
    // in the entry.
    #[test]
    fn finds_the_field_of_the_named_package() {
        let index = "P:musl-dev\nV:1\n\nV:2\nP:musl\n\nP:gcc\nV:3\n";
        assert_eq!(field(index, "P:", "musl", "V:"), Some("2"));
        assert_eq!(field(index, "P:", "gcc", "V:"), Some("3"));
        assert_eq!(field(index, "P:", "clang", "V:"), None);
    }

    // Requirement: no link leads out of the directory, and links to the root of the system lead to
    // the root of the directory.
    #[test]
    fn links_stay_inside() {
        let inside = |path: &str, target: &str| {
            link_inside(Path::new(path), Path::new(target))
                .map(|target| target.display().to_string())
        };
        assert_eq!(
            inside("./usr/lib/a/libm.so", "/lib/a/libm.so.6").as_deref(),
            Some("../../../lib/a/libm.so.6")
        );
        assert_eq!(
            inside("usr/lib/libm.so", "../../lib/libm.so.6").as_deref(),
            Some("../../lib/libm.so.6")
        );
        assert_eq!(inside("usr/lib/libm.so", "../../../etc/passwd"), None);
        assert_eq!(inside("../libm.so", "libm.so.6"), None);
    }
}
