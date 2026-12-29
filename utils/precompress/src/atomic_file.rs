//! Files that appear under their name only when they are complete.

use std::fs;
use std::io;
use std::mem::DropGuard;
use std::path::{Path, PathBuf};

use crate::dictionary::PathError;

/// Writes to a temporary file in the same directory, then renames it, so a
/// server never reads a half-written file and an interrupted run leaves none.
///
/// Each call creates its own temporary file (`.tmp-<pid>-<attempt>`, the
/// first attempt number not already taken), so two workers writing the
/// same file, as when overlapping inputs list one asset twice, never
/// rename each other's file away. The last rename wins, and both write the
/// same bytes.
///
/// # Errors
///
/// Returns the error of `write` or of the file system. The file at `path` is then
/// as before.
pub fn write_atomically(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> Result<(), PathError> {
    let mut attempt = 0_u64;
    let (temporary, mut file) = loop {
        let mut temporary_name = path.as_os_str().to_owned();
        temporary_name.push(format!(".tmp-{}-{attempt}", std::process::id()));
        attempt += 1;
        let temporary = PathBuf::from(temporary_name);
        // `create_new` makes the file this call's alone: a name taken by
        // another worker, or left by an earlier run that had the same
        // process ID, moves on to the next attempt.
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
        {
            Ok(file) => {
                // The error that led here is the one reported. A temporary
                // file left behind is skipped by later runs, which ignore
                // `.tmp-` files.
                let remove_on_failure = DropGuard::new(temporary, |temporary| {
                    let _earlier_error_is_reported = fs::remove_file(&temporary);
                });
                break (remove_on_failure, file);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(PathError::new(&temporary, error)),
        }
    };
    let written = write(&mut file).and_then(|()| file.sync_all());
    drop(file);
    written.map_err(|source| PathError::new(path, source))?;
    fs::rename(&*temporary, path).map_err(|source| PathError::new(path, source))?;
    let _renamed_away = DropGuard::dismiss(temporary);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    #[test]
    fn concurrent_writers_of_one_delta_do_not_collide() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("app.3f9a1c2b.js.aa.dcz");
        for _ in 0..50 {
            std::thread::scope(|scope| {
                let writers: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| write_atomically(&path, |file| file.write_all(b"delta")))
                    })
                    .collect();
                for writer in writers {
                    assert!(writer.join().expect("joined").is_ok());
                }
            });
        }
        assert_eq!(fs::read(&path).expect("read"), b"delta");
        let left: Vec<_> = fs::read_dir(directory.path())
            .expect("listed")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(left, [path.file_name().expect("name")]);
    }

    #[test]
    fn a_failed_rename_leaves_no_temporary_file() {
        let directory = tempfile::tempdir().expect("tempdir");
        // A file cannot be renamed over a directory.
        let path = directory.path().join("app.3f9a1c2b.js.aa.dcz");
        fs::create_dir(&path).expect("mkdir");

        let error = write_atomically(&path, |file| file.write_all(b"delta")).expect_err("refused");
        assert_eq!(error.path, path);
        let left: Vec<_> = fs::read_dir(directory.path())
            .expect("listed")
            .map(|entry| entry.expect("entry").path())
            .collect();
        assert_eq!(left, [path]);
    }

    #[test]
    fn a_failed_write_keeps_the_file_of_the_last_run() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("app.js.br");
        fs::write(&path, "last run").expect("write");
        let error = write_atomically(&path, |file| {
            file.write_all(b"half")?;
            Err(io::Error::other("the disk is full"))
        })
        .expect_err("refused");
        assert_eq!(error.path, path);
        assert_eq!(fs::read(&path).expect("read"), b"last run");
        assert_eq!(fs::read_dir(directory.path()).expect("listed").count(), 1);
    }
}
