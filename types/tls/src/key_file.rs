//! Files with keys that several servers can share.

use std::collections::HashSet;
use std::fs::{self, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use parking_lot::Mutex;

fn directory_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        Some(_) | None => Path::new("."),
    }
}

/// The file that `path` stands for, which is `path` itself unless it is a
/// symbolic link. The file does not have to exist.
fn link_target(path: &Path) -> std::io::Result<PathBuf> {
    // As many as Linux follows.
    const MAX_LINKS: usize = 40;

    let mut path = path.to_path_buf();
    for _ in 0..=MAX_LINKS {
        let Ok(target) = fs::read_link(&path) else {
            return Ok(path);
        };
        // A relative target starts at the directory of the link.
        path.pop();
        path.push(target);
    }
    Err(std::io::Error::other(
        "the key file has too many levels of symbolic links",
    ))
}

/// Takes the lock that everyone who changes or creates the keys in `filename`
/// holds from reading the file until it is replaced. Dropping the result releases it.
///
/// The lock is on a file of its own, as the key file is a new one after each
/// change and network file systems cannot lock a directory.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn lock_key_file(filename: &str) -> Result<fs::File, TryLockError> {
    let path = link_target(Path::new(filename)).map_err(TryLockError::Error)?;
    fs::create_dir_all(directory_of(&path)).map_err(TryLockError::Error)?;
    let mut path = path.into_os_string();
    path.push(".lock");
    let mut options = fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    // Whoever can open the file can keep the keys from being rotated.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(path).map_err(TryLockError::Error)?;
    file.try_lock()?;
    Ok(file)
}

/// The key files whose lock was not released in time during one start or reload.
/// Other hosts with the same file do not wait for it again.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AbandonedLocks(Mutex<HashSet<PathBuf>>);

/// Runs `create`, which has to create the key file, unless the file exists or
/// another instance creates it first. Waits for the lock for `patience`. `what`
/// names the kind of file in a log message.
///
/// # Errors
///
/// Returns the error of `create`, or an error if another instance holds the lock
/// for longer without creating the file.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn create_key_file_once(
    filename: &str,
    what: &str,
    abandoned: &AbandonedLocks,
    patience: Duration,
    create: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<()> {
    let path = link_target(Path::new(filename))?;
    // The directory can be read-only then, so that the lock would fail.
    if path.exists() {
        return Ok(());
    }
    let start = Instant::now();
    let _lock = loop {
        match lock_key_file(filename) {
            Ok(lock) => break Some(lock),
            // The file appears with all keys in it, so the lock no longer matters.
            Err(TryLockError::WouldBlock) if path.exists() => return Ok(()),
            Err(TryLockError::WouldBlock)
                if start.elapsed() < patience && !abandoned.0.lock().contains(&path) =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(TryLockError::WouldBlock) => {
                abandoned.0.lock().insert(path);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("another process holds the lock {filename}.lock"),
                ));
            }
            Err(TryLockError::Error(error)) => {
                ferric_core::log_warn!(
                    "Cannot lock the {what} {filename}: {error}. If another \
                     server creates it at the same time, the servers can have different keys"
                );
                break None;
            }
        }
    };
    if path.exists() {
        return Ok(());
    }
    create()
}

/// Replaces the file that `path` stands for with one that holds `data`. A
/// symbolic link stays, so that others who use its target get the keys too. The
/// name of the temporary file starts with `temporary_prefix`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn write_key_file(
    path: &Path,
    data: &[u8],
    temporary_prefix: &str,
) -> std::io::Result<()> {
    let path = &link_target(path)?;
    let directory = directory_of(path);
    fs::create_dir_all(directory)?;

    // Several hosts and servers can write the same file at the same time, so
    // each writer has a temporary file of its own. On Unix, it is created with
    // mode 0600, so that nobody else can open it before the keys are in it.
    let mut file = tempfile::Builder::new()
        .prefix(temporary_prefix)
        .suffix(".tmp")
        .tempfile_in(directory)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;

    // Without this, a power failure can undo the rename. Not every platform and
    // file system can sync a directory.
    if let Ok(directory) = fs::File::open(directory) {
        directory.sync_all().ok();
    }
    Ok(())
}
