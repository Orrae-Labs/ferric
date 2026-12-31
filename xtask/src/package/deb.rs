use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, bail};
use md5::{Digest, Md5};

use super::{Release, copy_tree, files};
use crate::process::{command, is_installed, run};

const IMAGE: &str = "debian:trixie";

pub(crate) fn build(release: &Release) -> anyhow::Result<PathBuf> {
    let architecture = architecture(&release.triple)?;
    let version = release.linux_package_version();
    let staging = release.staging()?;
    let tree = staging.path().join("tree");
    release.copy_linux_tree(&tree)?;

    let mut checksums = String::new();
    for path in files(&tree)? {
        let digest = Md5::digest(fs::read(&path)?);
        for byte in digest {
            write!(checksums, "{byte:02x}")?;
        }
        writeln!(checksums, "  {}", path.strip_prefix(&tree)?.display())?;
    }

    let control = tree.join("DEBIAN");
    copy_tree(&release.root.join("packaging/deb/debian"), &control)?;
    fs::write(control.join("md5sums"), checksums)?;
    let fips_control = control.join("control.fips");
    if release.fips {
        fs::rename(&fips_control, control.join("control"))?;
    } else {
        fs::remove_file(&fips_control)?;
    }
    let description = fs::read_to_string(control.join("control"))?
        .replace("$VERSION", &version)
        .replace("$ARCHITECTURE", architecture);
    fs::write(control.join("control"), description)?;

    let name = format!(
        "{}_{version}_{architecture}.deb",
        release.linux_package_name()
    );
    let mut build = if is_installed("dpkg-deb") {
        command("dpkg-deb", &release.root)
    } else {
        let mut docker = command("docker", &release.root);
        docker
            .args(["run", "--rm", "--volume"])
            .arg(format!("{}:/ferric", release.root.display()))
            .args(["--workdir", "/ferric", IMAGE, "dpkg-deb"]);
        docker
    };
    run(build
        .args(["--root-owner-group", "--build"])
        .arg(tree.strip_prefix(&release.root)?)
        .arg(format!("dist/{name}")))
    .context("cannot build the Debian package")?;
    Ok(release.dist().join(name))
}

fn architecture(triple: &str) -> anyhow::Result<&'static str> {
    Ok(match triple {
        "aarch64-unknown-linux-gnu" => "arm64",
        "armv7-unknown-linux-gnueabihf" => "armhf",
        "x86_64-unknown-linux-gnu" => "amd64",
        "i686-unknown-linux-gnu" => "i386",
        "powerpc64le-unknown-linux-gnu" => "ppc64el",
        "riscv64gc-unknown-linux-gnu" => "riscv64",
        "loongarch64-unknown-linux-gnu" => "loong64",
        "s390x-unknown-linux-gnu" => "s390x",
        _ => bail!("Debian has no architecture for {triple}"),
    })
}
