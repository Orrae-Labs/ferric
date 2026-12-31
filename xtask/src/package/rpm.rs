use std::fs;
use std::path::PathBuf;

use anyhow::{Context, bail};

use super::{Release, files};
use crate::process::{command, is_installed, run};

const IMAGE: &str = "fedora";

pub(crate) fn build(release: &Release) -> anyhow::Result<PathBuf> {
    let architecture = architecture(&release.triple)?;
    let staging = release.staging()?;
    release.copy_linux_tree(&staging.path().join("data"))?;

    let template = if release.fips {
        "ferric-template-fips.spec"
    } else {
        "ferric-template.spec"
    };
    let spec = fs::read_to_string(release.root.join("packaging/rpm").join(template))?
        .replace("$VERSION", &release.linux_package_version());
    fs::write(staging.path().join("ferric.spec"), spec)?;

    let topdir = staging.path().join("rpm");
    let rpmbuild = ["-bb", "--build-in-place", "--target", architecture];
    if is_installed("rpmbuild") {
        run(command("rpmbuild", staging.path())
            .args(rpmbuild)
            .arg("--define")
            .arg(format!("_topdir {}", topdir.display()))
            .arg("ferric.spec"))
    } else {
        // The owner of the files must be able to delete them
        let script = format!(
            "dnf install -y rpm-build systemd-rpm-macros && \
             rpmbuild {} --define '_topdir /package/rpm' ferric.spec && \
             chown -R --reference=/package/ferric.spec /package/rpm",
            rpmbuild.join(" ")
        );
        run(command("docker", &release.root)
            .args(["run", "--rm", "--volume"])
            .arg(format!("{}:/package", staging.path().display()))
            .args(["--workdir", "/package", IMAGE, "sh", "-c", &script]))
    }
    .context("cannot build the RPM package")?;

    let packages = files(&topdir.join("RPMS").join(architecture))?;
    let [package] = packages.as_slice() else {
        bail!("rpmbuild created {} packages, not 1", packages.len());
    };
    let name = package.file_name().context("the package has no name")?;
    let file = release.dist().join(name);
    fs::copy(package, &file)?;
    Ok(file)
}

fn architecture(triple: &str) -> anyhow::Result<&'static str> {
    Ok(match triple {
        "aarch64-unknown-linux-gnu" => "aarch64",
        "armv7-unknown-linux-gnueabihf" => "armv7hl",
        "x86_64-unknown-linux-gnu" => "x86_64",
        "i686-unknown-linux-gnu" => "i686",
        "powerpc64le-unknown-linux-gnu" => "ppc64le",
        "riscv64gc-unknown-linux-gnu" => "riscv64",
        "loongarch64-unknown-linux-gnu" => "loongarch64",
        "s390x-unknown-linux-gnu" => "s390x",
        _ => bail!("Fedora has no architecture for {triple}"),
    })
}
