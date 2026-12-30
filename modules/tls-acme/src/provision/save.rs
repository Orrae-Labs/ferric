//! Replaces the certificate and key files of the `save` directive.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

/// What a saved file contains, which decides who can read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Content {
    Certificate,
    PrivateKey,
}

/// The new content of a file, ready to take the place of the old one.
pub(super) struct Replacement<'a> {
    target: Target,
    pem: &'a str,
}

enum Target {
    /// The complete new file, in the directory of the old one.
    Rename { new: NamedTempFile, path: PathBuf },
    /// An opened file that cannot be replaced, with its old content.
    InPlace(File),
}

impl<'a> Replacement<'a> {
    /// Prepares the new content of `path`, and leaves the old one as it is.
    ///
    /// The replacement of an existing file has its owner, group and permissions,
    /// as they can be set up for another program that reads it. Users other than
    /// the owner and the group get no access to a key.
    ///
    /// A file is written in place when only that works: it is not a regular file,
    /// or this process may write it but not create one with its owner next to it.
    pub(super) fn prepare(path: &Path, content: Content, pem: &'a str) -> std::io::Result<Self> {
        let target = match new_file(path, content, pem) {
            Ok(Some((new, path))) => Target::Rename { new, path },
            Ok(None) => Target::InPlace(open_in_place(path, content)?),
            Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                Target::InPlace(open_in_place(path, content)?)
            }
            Err(error) => return Err(error),
        };
        Ok(Self { target, pem })
    }

    pub(super) fn commit(self, content: Content) -> std::io::Result<()> {
        match self.target {
            Target::Rename { new, path } => match new.persist(&path) {
                Ok(_) => Ok(()),
                // The file is a mount point, for example in a container.
                Err(error) if error.error.kind() == ErrorKind::ResourceBusy => {
                    write_in_place(open_in_place(&path, content)?, self.pem)
                }
                Err(error) => Err(error.error),
            },
            Target::InPlace(file) => write_in_place(file, self.pem),
        }
    }
}

/// Writes `pem` to a temporary file that can replace `path`. Returns `None` when
/// `path` is not a file that a rename can replace.
#[cfg_attr(
    not(unix),
    expect(
        unused_variables,
        reason = "`content` decides the mode; elsewhere the directory decides the access"
    )
)]
fn new_file(
    path: &Path,
    content: Content,
    pem: &str,
) -> std::io::Result<Option<(NamedTempFile, PathBuf)>> {
    // A symbolic link stays, and its target is replaced.
    let old = match path.canonicalize() {
        Ok(path) => {
            let metadata = std::fs::metadata(&path)?;
            if !metadata.is_file() {
                return Ok(None);
            }
            Some((path, metadata))
        }
        // The target of a link that is there does not exist yet.
        Err(error) if error.kind() == ErrorKind::NotFound && path.is_symlink() => return Ok(None),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let path = old
        .as_ref()
        .map_or_else(|| path.to_path_buf(), |(path, _)| path.clone());
    let directory = match path.parent() {
        Some(directory) if !directory.as_os_str().is_empty() => directory,
        Some(_) | None => Path::new("."),
    };

    let mut builder = tempfile::Builder::new();
    builder.prefix(".ferric-save-");
    #[cfg(unix)]
    if content == Content::Certificate && old.is_none() {
        use std::os::unix::fs::PermissionsExt;

        builder.permissions(std::fs::Permissions::from_mode(0o644));
    }
    let mut new = builder.tempfile_in(directory)?;
    #[cfg(unix)]
    if let Some((_, old)) = &old {
        keep_access(new.as_file(), old, content)?;
    }
    new.write_all(pem.as_bytes())?;
    new.as_file().sync_all()?;
    Ok(Some((new, path)))
}

/// Gives `new` the owner, the group and the permissions of `old`.
#[cfg(unix)]
fn keep_access(new: &File, old: &std::fs::Metadata, content: Content) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let metadata = new.metadata()?;
    let uid = (metadata.uid() != old.uid()).then_some(old.uid());
    let gid = (metadata.gid() != old.gid()).then_some(old.gid());
    if uid.is_some() || gid.is_some() {
        std::os::unix::fs::fchown(new, uid, gid)?;
    }
    let mode = old.permissions().mode() & allowed_mode(content);
    new.set_permissions(std::fs::Permissions::from_mode(mode))
}

#[cfg(unix)]
const fn allowed_mode(content: Content) -> u32 {
    match content {
        Content::Certificate => 0o777,
        Content::PrivateKey => 0o770,
    }
}

#[cfg_attr(
    not(unix),
    expect(
        unused_variables,
        reason = "`content` decides the mode; elsewhere the directory decides the access"
    )
)]
fn open_in_place(path: &Path, content: Content) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    // `write_in_place` truncates, so the old content stays if the permissions
    // are refused.
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        options.mode(match content {
            Content::Certificate => 0o644,
            Content::PrivateKey => 0o600,
        });
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let metadata = file.metadata()?;
        let mode = metadata.permissions().mode() & 0o777;
        if metadata.is_file() && mode & !allowed_mode(content) != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(
                mode & allowed_mode(content),
            ))?;
        }
    }
    Ok(file)
}

fn write_in_place(mut file: File, pem: &str) -> std::io::Result<()> {
    let is_file = file.metadata()?.is_file();
    if is_file {
        file.set_len(0)?;
    }
    file.write_all(pem.as_bytes())?;
    if is_file { file.sync_all() } else { Ok(()) }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;

    fn save(path: &Path, content: Content, pem: &str) -> std::io::Result<()> {
        Replacement::prepare(path, content, pem)?.commit(content)
    }

    // Requirement: other users cannot read a saved key, whatever permissions the
    // file had. The access of a group and symbolic links stay.
    #[test]
    fn saved_keys_are_not_readable_by_others() {
        let dir = tempfile::tempdir().unwrap();
        for (before, after) in [
            (None, 0o600),
            (Some(0o644), 0o640),
            (Some(0o666), 0o660),
            (Some(0o640), 0o640),
            (Some(0o600), 0o600),
        ] {
            let target = dir.path().join(format!("{before:?}.key"));
            let link = dir.path().join(format!("{before:?}.link"));
            if let Some(before) = before {
                std::fs::write(&target, "a longer old key").unwrap();
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(before)).unwrap();
            }
            std::os::unix::fs::symlink(&target, &link).unwrap();

            save(&link, Content::PrivateKey, "new key").unwrap();

            assert!(link.is_symlink());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "new key");
            let mode = std::fs::metadata(&target).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, after);
        }
        let new = dir.path().join("new.key");
        save(&new, Content::PrivateKey, "new key").unwrap();
        let mode = std::fs::metadata(&new).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // Requirement: a program that reads the file gets the old or the new content
    // and never a part of it, so the file is replaced and not written.
    #[test]
    fn a_saved_file_is_replaced_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("example.com.pem");
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let inode = std::fs::metadata(&path).unwrap().ino();

        let replacement = Replacement::prepare(&path, Content::Certificate, "new").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old");
        replacement.commit(Content::Certificate).unwrap();

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        let metadata = std::fs::metadata(&path).unwrap();
        assert_ne!(metadata.ino(), inode);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o644);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
