use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::Context;
use flate2::Compression;
use flate2::write::GzEncoder;
use zip::write::SimpleFileOptions;

use super::{Release, copy_file, copy_tree, files};

pub(crate) fn build(release: &Release) -> anyhow::Result<PathBuf> {
    let staging = release.staging()?;
    release.copy_programs(staging.path())?;
    copy_file(
        &release.root.join("configs/ferric.release.conf"),
        &staging.path().join("ferric.conf"),
    )?;
    copy_tree(
        &release.root.join("wwwroot"),
        &staging.path().join("wwwroot"),
    )?;
    compress(release, staging.path(), &release.file_stem())
}

/// Puts a directory into `dist`, in the format that is usual for the target.
pub(crate) fn compress(release: &Release, directory: &Path, stem: &str) -> anyhow::Result<PathBuf> {
    if release.triple.contains("windows") {
        let file = release.dist().join(format!("{stem}.zip"));
        write_zip(directory, &file)?;
        Ok(file)
    } else {
        let file = release.dist().join(format!("{stem}.tar.gz"));
        write_tar_gz(directory, &file)?;
        Ok(file)
    }
}

fn write_tar_gz(directory: &Path, file: &Path) -> anyhow::Result<()> {
    let encoder = GzEncoder::new(File::create(file)?, Compression::best());
    let mut archive = tar::Builder::new(encoder);
    for path in files(directory)? {
        archive.append_path_with_name(&path, path.strip_prefix(directory)?)?;
    }
    archive.into_inner()?.finish()?.sync_all()?;
    Ok(())
}

fn write_zip(directory: &Path, file: &Path) -> anyhow::Result<()> {
    let mut archive = zip::ZipWriter::new(File::create(file)?);
    let options = SimpleFileOptions::default().unix_permissions(0o644);
    for path in files(directory)? {
        let name = path
            .strip_prefix(directory)?
            .components()
            .map(|component| component.as_os_str().to_str())
            .collect::<Option<Vec<_>>>()
            .with_context(|| format!("the name of {} is not UTF-8", path.display()))?
            .join("/");
        archive.start_file(name, options)?;
        io::copy(&mut File::open(&path)?, &mut archive)?;
    }
    archive.finish()?.sync_all()?;
    Ok(())
}
