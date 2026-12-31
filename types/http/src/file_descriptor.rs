//! File descriptor reuse pool and symlink-safe path resolution.
//!
//! This module provides [`ReusedFile`], a file handle that is returned to a
//! per-thread pool on drop for reuse by subsequent requests. This avoids
//! redundant `open` syscalls while maintaining correctness (the cursor is
//! always rewound to the beginning).
//!
//! The [`SymlinkMode`] enum controls how symbolic links are handled during
//! path traversal to prevent path-traversal attacks.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
#[cfg(windows)]
use std::io::Seek;
use std::ops::Deref;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use ferric_core::config::ServerConfigurationValue;
use std::collections::HashMap;

/// Symlink handling mode for path resolution.
///
/// Controls how the file-serving stage handles symbolic links during
/// path traversal. This mitigates path-traversal attacks that use
/// symlinks to escape the document root.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum SymlinkMode {
    /// Allow all symlinks without restriction.
    Off,
    /// Reject all symlinks encountered during traversal (default).
    #[default]
    On,
    /// Allow symlinks only if owned by the same UID as the target (Unix only).
    /// On non-Unix platforms, behaves like `On`.
    IfNotOwner,
}

/// A `disable_symlinks` value that names no [`SymlinkMode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidSymlinkMode {
    value: String,
}

impl std::fmt::Display for InvalidSymlinkMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "invalid disable_symlinks value: \
             '{}'. Expected 'false', 'true', or 'if_not_owner'",
            self.value
        )
    }
}

impl std::error::Error for InvalidSymlinkMode {}

impl SymlinkMode {
    /// # Errors
    ///
    /// Returns an error for a string other than `if_not_owner`.
    #[inline]
    pub fn from_config_value(value: &ServerConfigurationValue) -> Result<Self, InvalidSymlinkMode> {
        match (
            value.as_boolean(),
            value.as_string_with_interpolations(&HashMap::new()),
        ) {
            (Some(true), _) | (None, None) => Ok(Self::On),
            (Some(false), _) => Ok(Self::Off),
            (None, Some(text)) if text.eq_ignore_ascii_case("if_not_owner") => Ok(Self::IfNotOwner),
            (None, Some(value)) => Err(InvalidSymlinkMode { value }),
        }
    }
}

/// TTL for pooled file handles (200ms).
const FD_CACHE_TTL: Duration = Duration::from_millis(200);

/// Maximum number of paths, and of pooled file handles across all paths.
const FD_CACHE_MAX_ENTRIES_PREEMPTIVE: usize = 256;

/// A pooled file handle with insertion timestamp for TTL-based eviction.
struct PooledHandle {
    file: zincio::fs::File,
    /// When this handle was returned to the pool.
    pooled_at: Instant,
}

struct PooledError {
    error: std::io::Error,
    pooled_at: Instant,
}

#[derive(Default)]
struct FdPoolItem {
    handles: Vec<PooledHandle>,
    error: Option<PooledError>,
}

/// A path together with what was checked before it was opened. The result of a
/// check for one root says nothing about another root, which can have a symlink
/// between it and the first one.
#[derive(Debug, Default, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PoolKey {
    path: PathBuf,
    /// Empty with [`SymlinkMode::Off`], which checks nothing.
    root: PathBuf,
    symlink_mode: SymlinkMode,
}

impl PoolKey {
    fn new(path: &Path, root: &Path, symlink_mode: SymlinkMode) -> Self {
        Self {
            path: path.to_path_buf(),
            root: match symlink_mode {
                SymlinkMode::Off => PathBuf::new(),
                SymlinkMode::On | SymlinkMode::IfNotOwner => root.to_path_buf(),
            },
            symlink_mode,
        }
    }
}

/// Per-thread file descriptor reuse pool with expired eviction.
struct FdPool {
    /// The pooled handles, or a recent error, of each file.
    entries: BTreeMap<PoolKey, FdPoolItem>,
}

impl FdPool {
    #[inline]
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    #[inline]
    fn total_handles(&self) -> usize {
        self.entries.values().map(|v| v.handles.len()).sum()
    }

    /// Whether the pool holds the maximum number of paths or handles.
    #[inline]
    fn is_full(&self) -> bool {
        self.entries.len() >= FD_CACHE_MAX_ENTRIES_PREEMPTIVE
            || self.total_handles() >= FD_CACHE_MAX_ENTRIES_PREEMPTIVE
    }

    /// Evict expired handles and errors from the pool.
    #[inline]
    fn evict_if_full(&mut self) {
        if !self.is_full() {
            return;
        }

        self.entries.retain(|_, item| {
            item.handles
                .retain(|h| h.pooled_at.elapsed() < FD_CACHE_TTL);
            item.error
                .take_if(|error| error.pooled_at.elapsed() >= FD_CACHE_TTL);
            !item.handles.is_empty() || item.error.is_some()
        });
    }

    /// Caches the error of opening a file, unless the pool is full of recent
    /// entries. Clients choose the paths, so their number has to be bounded.
    #[inline]
    fn cache_error(&mut self, key: PoolKey, error: io::Error) {
        self.evict_if_full();
        if self.is_full() {
            return;
        }
        self.entries.entry(key).or_default().error = Some(PooledError {
            error,
            pooled_at: Instant::now(),
        });
    }
}

impl Default for FdPool {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// A copy of an I/O error, keeping the OS error code when there is one.
fn clone_io_error(error: &io::Error) -> io::Error {
    error.raw_os_error().map_or_else(
        || io::Error::new(error.kind(), error.to_string()),
        io::Error::from_raw_os_error,
    )
}

thread_local! {
    static FD_REUSE_CACHE: RefCell<FdPool> = const { RefCell::new(FdPool::new()) };
}

/// A file handle that is reused from a per-thread pool.
///
/// On drop, the underlying file handle is rewound and returned to the pool
/// for reuse by subsequent requests. This avoids redundant open syscalls
/// while maintaining correctness (the cursor is always reset to the beginning).
pub struct ReusedFile {
    inner: Option<zincio::fs::File>,
    metadata: Result<zincio::fs::Metadata, std::io::Error>,
    key: PoolKey,
    dont_rewind: bool,
}

impl ReusedFile {
    /// Open a file, reusing a pooled handle if available.
    ///
    /// # Errors
    ///
    /// Returns the error from opening the file, or a forbidden symlink.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "zincio files belong to one thread-per-core runtime and never move between threads"
    )]
    pub async fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with_symlink_mode(path, Path::new(""), SymlinkMode::Off).await
    }

    /// Open a file, reusing a pooled handle if available, with symlink mode.
    ///
    /// # Errors
    ///
    /// Returns the error from opening the file, or a forbidden symlink. A
    /// recent failure for the same path, root and mode is returned from the
    /// cache.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "zincio files belong to one thread-per-core runtime and never move between threads"
    )]
    pub async fn open_with_symlink_mode(
        path: impl AsRef<Path>,
        root_path: impl AsRef<Path>,
        symlink_mode: SymlinkMode,
    ) -> io::Result<Self> {
        let key = PoolKey::new(path.as_ref(), root_path.as_ref(), symlink_mode);
        let cached_error = FD_REUSE_CACHE.with(|c| {
            let mut cache = c.borrow_mut();
            let ent = cache.entries.get_mut(&key)?;
            let err = ent.error.as_ref()?;
            if err.pooled_at.elapsed() < FD_CACHE_TTL {
                Some(clone_io_error(&err.error))
            } else {
                ent.error = None;
                None
            }
        });
        if let Some(e) = cached_error {
            return Err(e);
        }

        let pooled = FD_REUSE_CACHE.with(|c| {
            let mut cache = c.borrow_mut();
            let item = cache.entries.get_mut(&key)?;
            let recent = std::iter::from_fn(|| item.handles.pop())
                .find(|handle| handle.pooled_at.elapsed() < FD_CACHE_TTL);
            if item.handles.is_empty() {
                cache.entries.remove(&key);
            }
            recent
        });

        if let Some(pooled) = pooled {
            let file = pooled.file;
            let metadata = file.metadata().await;
            return Ok(Self {
                inner: Some(file),
                metadata,
                key,
                dont_rewind: false,
            });
        }

        let file = match Self::open_with_symlink_mode_nocache(
            path.as_ref(),
            root_path.as_ref(),
            symlink_mode,
        )
        .await
        {
            Ok(file) => file,
            Err(e) => {
                let e2 = clone_io_error(&e);
                FD_REUSE_CACHE.with(|c| c.borrow_mut().cache_error(key, e2));
                return Err(e);
            }
        };
        let metadata = file.metadata().await;
        Ok(Self {
            inner: Some(file),
            metadata,
            key,
            dont_rewind: false,
        })
    }

    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "zincio files belong to one thread-per-core runtime and never move between threads"
    )]
    async fn open_with_symlink_mode_nocache(
        path: &Path,
        root: &Path,
        mode: SymlinkMode,
    ) -> io::Result<zincio::fs::File> {
        check_symlinks_in_path(path, root, mode).await?;

        let file_result = zincio::fs::File::open(path).await;
        #[cfg(windows)]
        let file_result = open_directory_fallback(path, file_result);
        file_result
    }

    #[inline]
    fn return_handle_to_pool(inner: zincio::fs::File, key: PoolKey) {
        FD_REUSE_CACHE.with(move |c| {
            let mut cache = c.borrow_mut();
            cache.evict_if_full();
            if cache.is_full() {
                // Closes the file.
                return;
            }
            cache
                .entries
                .entry(key)
                .or_default()
                .handles
                .push(PooledHandle {
                    file: inner,
                    pooled_at: Instant::now(),
                });
        });
    }

    /// Get cached metadata directly from the file descriptor (not the path).
    ///
    /// On Linux, this uses `statx` with `AT_EMPTY_PATH`, which retrieves
    /// metadata from the open file descriptor without following the path.
    /// This mitigates TOCTOU vulnerabilities.
    ///
    /// # Errors
    ///
    /// Returns a copy of the error from reading the metadata at open time.
    #[inline]
    pub fn metadata(&self) -> io::Result<zincio::fs::Metadata> {
        self.metadata.as_ref().map_err(clone_io_error).cloned()
    }

    #[inline]
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.inner.is_some()
    }

    #[inline]
    #[must_use]
    pub const fn symlink_mode(&self) -> SymlinkMode {
        self.key.symlink_mode
    }

    /// Marks the file as not needing to be rewound after reading.
    ///
    /// Call this only when the file operations do not move the file pointer.
    /// For example, pread does not move it, but read does. Otherwise the next
    /// user of the pooled handle starts at the wrong offset.
    #[inline]
    pub const fn dont_rewind(&mut self) {
        self.dont_rewind = true;
    }
}

impl Deref for ReusedFile {
    type Target = zincio::fs::File;

    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "`inner` is Some from construction until Drop takes it"
    )]
    fn deref(&self) -> &Self::Target {
        self.inner.as_ref().expect("invalid reused file state")
    }
}

#[cfg(unix)]
impl AsRawFd for ReusedFile {
    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "`inner` is Some from construction until Drop takes it"
    )]
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.inner
            .as_ref()
            .expect("invalid reused file state")
            .as_raw_fd()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsRawHandle for ReusedFile {
    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "`inner` is Some from construction until Drop takes it"
    )]
    fn as_raw_handle(&self) -> std::os::windows::io::RawHandle {
        self.inner
            .as_ref()
            .expect("invalid reused file state")
            .as_raw_handle()
    }
}

impl Drop for ReusedFile {
    #[inline]
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            if !self.dont_rewind {
                // Rewind the file cursor to the beginning so the next user
                // of this pooled handle starts at offset 0.
                //
                // `zincio` doesn't currently expose `rewind` for `zincio::fs::File`,
                // but we can work around that by borrowing an fd, wrapping it in a
                // `std::fs::File`, and then rewinding that, and discarding the file
                // without closing the underlying fd.
                #[cfg(unix)]
                {
                    // A failed rewind leaves the offset where it was; the next
                    // user reads with pread or seeks first, so nothing is lost.
                    let _rewind_failure_is_harmless =
                        nix::unistd::lseek(&inner, 0, nix::unistd::Whence::SeekSet);
                }
                #[cfg(windows)]
                {
                    use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle};
                    let handle = inner.as_raw_handle();
                    #[expect(
                        unsafe_code,
                        reason = "zincio's Windows File exposes only a raw handle; there is no safe borrow to seek through"
                    )]
                    // SAFETY: `handle` belongs to `inner`, which outlives
                    // `std_inner`; `into_raw_handle` gives it back unclosed.
                    let mut std_inner = unsafe { std::fs::File::from_raw_handle(handle) };
                    let _rewind_failure_is_harmless = std_inner.rewind();
                    let _handle_stays_owned_by_inner = std_inner.into_raw_handle();
                }
            }

            Self::return_handle_to_pool(inner, std::mem::take(&mut self.key));
        }
    }
}

/// On Windows, `zincio::fs::File::open` is basically `std::fs::File::open`,
/// which is denied for a directory. Retry with `CreateFileW` and
/// `FILE_FLAG_BACKUP_SEMANTICS`, which can open one.
#[cfg(windows)]
fn open_directory_fallback(
    path: &Path,
    file_result: io::Result<zincio::fs::File>,
) -> io::Result<zincio::fs::File> {
    if file_result
        .as_ref()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
    {
        let filename_hstring = windows::core::HSTRING::from(path);
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        // SAFETY: `filename_hstring` is a valid NUL-terminated path that
        // outlives the call; the remaining arguments are plain flags.
        let h_dir_result = unsafe {
            windows::Win32::Storage::FileSystem::CreateFileW(
                &filename_hstring,
                windows::Win32::Storage::FileSystem::FILE_LIST_DIRECTORY.0,
                windows::Win32::Storage::FileSystem::FILE_SHARE_READ
                    | windows::Win32::Storage::FileSystem::FILE_SHARE_WRITE
                    | windows::Win32::Storage::FileSystem::FILE_SHARE_DELETE,
                None,
                windows::Win32::Storage::FileSystem::OPEN_EXISTING,
                windows::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        };
        if let Ok(h_dir) = h_dir_result {
            use std::os::windows::io::FromRawHandle;

            #[expect(
                unsafe_code,
                reason = "CreateFileW returns a raw handle; taking ownership has no safe form"
            )]
            // SAFETY: h_dir.0 is a valid just-opened handle that nothing else owns.
            let std_file = unsafe { std::fs::File::from_raw_handle(h_dir.0) };
            // Directory handles can be used with IOCP
            // (and zincio::fs::File on Windows would use IOCP as well)
            return zincio::fs::File::from_std(std_file);
        }
    }
    file_result
}

/// Whether the user that owns the symlink `path` also owns its target, as with
/// `disable_symlinks if_not_owner` of NGINX.
#[cfg(unix)]
#[expect(
    clippy::future_not_send,
    reason = "zincio filesystem calls run on one thread-per-core runtime and never move between threads"
)]
async fn has_owner_of_target(path: &Path, symlink: &zincio::fs::Metadata) -> bool {
    zincio::fs::metadata(path)
        .await
        .is_ok_and(|target| symlink.uid() == target.uid())
}

/// Files have no owner to compare here, so no symlink is allowed.
#[cfg(not(unix))]
fn has_owner_of_target(_path: &Path, _symlink: &zincio::fs::Metadata) -> std::future::Ready<bool> {
    std::future::ready(false)
}

/// Checks every component of `path` below `root` for symlinks, unless `mode`
/// allows them all.
///
/// # Errors
///
/// Returns an error for a forbidden symlink, for a path that is not below
/// `root`, and for a component that cannot be examined.
#[expect(
    clippy::future_not_send,
    reason = "zincio filesystem calls run on one thread-per-core runtime and never move between threads"
)]
async fn check_symlinks_in_path(path: &Path, root: &Path, mode: SymlinkMode) -> io::Result<()> {
    if mode == SymlinkMode::Off {
        return Ok(());
    }

    let outside_root = || io::Error::new(io::ErrorKind::PermissionDenied, "path outside the root");
    let below_root = path.strip_prefix(root).map_err(|_| outside_root())?;
    let mut current = root.to_path_buf();

    for component in below_root.components() {
        match component {
            Component::Normal(name) => current.push(name),
            Component::CurDir => continue,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(outside_root());
            }
        }

        // The errors are those that opening the file would give.
        let metadata = zincio::fs::symlink_metadata(&current).await?;
        if !metadata.is_symlink() {
            continue;
        }
        match mode {
            SymlinkMode::On => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "symlinks not allowed",
                ));
            }
            SymlinkMode::IfNotOwner => {
                if !has_owner_of_target(&current, &metadata).await {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "different-owner symlinks not allowed",
                    ));
                }
            }
            SymlinkMode::Off => {} // Already checked above
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: requests for files that do not exist must not grow the
    // cache without a bound.
    #[test]
    fn cached_errors_are_bounded_and_expire() {
        let mut pool = FdPool::new();
        let key = |i: usize| {
            let path = PathBuf::from(format!("/missing/{i}"));
            PoolKey::new(&path, Path::new(""), SymlinkMode::Off)
        };
        let not_found = || io::Error::from(io::ErrorKind::NotFound);

        for i in 0..FD_CACHE_MAX_ENTRIES_PREEMPTIVE * 2 {
            pool.cache_error(key(i), not_found());
        }
        assert_eq!(pool.entries.len(), FD_CACHE_MAX_ENTRIES_PREEMPTIVE);

        let expired = Instant::now().checked_sub(FD_CACHE_TTL).unwrap();
        for item in pool.entries.values_mut() {
            item.error.as_mut().unwrap().pooled_at = expired;
        }
        pool.cache_error(key(usize::MAX), not_found());
        assert_eq!(pool.entries.keys().collect::<Vec<_>>(), [&key(usize::MAX)]);
    }

    // Requirement: eviction from a full pool removes the expired handles and
    // keeps every other one.
    #[test]
    fn pool_eviction_removes_expired() {
        let dir = tempfile::tempdir().unwrap();
        let mut pool = FdPool::new();
        let mut add = |name: String, pooled_at: Instant| {
            let path = dir.path().join(name);
            let file = std::fs::File::create_new(&path).unwrap();
            let key = PoolKey::new(&path, dir.path(), SymlinkMode::default());
            pool.entries
                .entry(key.clone())
                .or_default()
                .handles
                .push(PooledHandle {
                    file: zincio::fs::File::from_std(file).unwrap(),
                    pooled_at,
                });
            key
        };

        // Handles from the future stay recent, however slow the host is.
        let recent = Instant::now() + Duration::from_hours(1);
        for i in 0..FD_CACHE_MAX_ENTRIES_PREEMPTIVE {
            add(format!("file_{i}.txt"), recent);
        }
        let expired = Instant::now().checked_sub(FD_CACHE_TTL).unwrap();
        let expired_key = add("expired.txt".to_string(), expired);
        assert_eq!(pool.total_handles(), FD_CACHE_MAX_ENTRIES_PREEMPTIVE + 1);

        pool.evict_if_full();

        assert_eq!(pool.total_handles(), FD_CACHE_MAX_ENTRIES_PREEMPTIVE);
        assert!(!pool.entries.contains_key(&expired_key));
    }

    fn block_on<T: 'static>(future: impl Future<Output = T> + 'static) -> T {
        zincio::RuntimeBuilder::new()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[cfg(unix)]
    #[expect(
        clippy::future_not_send,
        reason = "zincio files belong to one thread-per-core runtime and never move between threads"
    )]
    async fn open_kind(path: &Path, root: &Path, mode: SymlinkMode) -> Result<(), io::ErrorKind> {
        ReusedFile::open_with_symlink_mode(path, root, mode)
            .await
            .map(drop)
            .map_err(|error| error.kind())
    }

    // Requirement: what was checked for one root does not count for another one,
    // in both directions.
    #[cfg(unix)]
    #[test]
    fn pooled_files_and_errors_belong_to_one_root() {
        let dir = tempfile::tempdir().unwrap();
        let outer = dir.path().join("outer");
        std::fs::create_dir_all(outer.join("real")).unwrap();
        std::fs::write(outer.join("real/f"), "content").unwrap();
        std::os::unix::fs::symlink("real", outer.join("link")).unwrap();
        let inner = outer.join("link");
        let file = inner.join("f");
        block_on(async move {
            for _ in 0..2 {
                assert_eq!(open_kind(&file, &inner, SymlinkMode::On).await, Ok(()));
                assert_eq!(
                    open_kind(&file, &outer, SymlinkMode::On).await,
                    Err(io::ErrorKind::PermissionDenied)
                );
            }
        });
    }

    // Requirement: what cannot be checked is not opened.
    #[cfg(unix)]
    #[test]
    fn unchecked_paths_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("f"), "content").unwrap();
        std::fs::write(dir.path().join("outside"), "secret").unwrap();
        block_on(async move {
            for path in [dir.path().join("outside"), root.join("../outside")] {
                for mode in [SymlinkMode::On, SymlinkMode::IfNotOwner] {
                    assert_eq!(
                        open_kind(&path, &root, mode).await,
                        Err(io::ErrorKind::PermissionDenied),
                        "{}",
                        path.display()
                    );
                }
                assert_eq!(open_kind(&path, &root, SymlinkMode::Off).await, Ok(()));
            }
            assert_eq!(
                open_kind(&root.join("f"), &root, SymlinkMode::On).await,
                Ok(())
            );

            // The errors that decide between 404, 403 and a path info.
            for (path, kind) in [
                (root.join("missing"), io::ErrorKind::NotFound),
                (root.join("missing/f"), io::ErrorKind::NotFound),
                (root.join("f/info"), io::ErrorKind::NotADirectory),
                (root.join("a".repeat(300)), io::ErrorKind::InvalidFilename),
            ] {
                for mode in [SymlinkMode::On, SymlinkMode::Off] {
                    assert_eq!(open_kind(&path, &root, mode).await, Err(kind), "{mode:?}");
                }
            }
        });
    }

    // Requirement: a check that fails is not taken for "no symlink".
    #[test]
    fn an_error_of_the_symlink_check_is_returned() {
        let checked = block_on(async {
            let root = Path::new("root");
            check_symlinks_in_path(&root.join("nul\0byte"), root, SymlinkMode::On).await
        });
        assert_eq!(checked.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    // Requirement: `if_not_owner` allows a symlink whose target has the same
    // owner on Unix, and none on other platforms.
    #[test]
    fn if_not_owner_allows_symlinks_only_where_owners_can_be_compared() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::write(root.join("f"), "content").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("f", root.join("link")).unwrap();
        // Needs the privilege to create symlinks, which not every user has.
        #[cfg(windows)]
        if std::os::windows::fs::symlink_file("f", root.join("link")).is_err() {
            return;
        }
        let allowed = block_on(async move {
            check_symlinks_in_path(&root.join("link"), &root, SymlinkMode::IfNotOwner)
                .await
                .is_ok()
        });
        assert_eq!(allowed, cfg!(unix));
    }

    // Requirement: files that are closed at the same time do not keep more
    // descriptors open than the pool allows.
    #[test]
    fn the_pool_keeps_a_limited_number_of_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, "content").unwrap();
        block_on(async move {
            let mut files = Vec::new();
            for _ in 0..FD_CACHE_MAX_ENTRIES_PREEMPTIVE + 10 {
                files.push(ReusedFile::open(&path).await.unwrap());
            }
            drop(files);
        });
        let pooled = FD_REUSE_CACHE.with(|cache| cache.borrow().total_handles());
        assert_eq!(pooled, FD_CACHE_MAX_ENTRIES_PREEMPTIVE);
    }
}
