//! Distributed lockfiles for ACME provisioning.
//!
//! When `cache` points at a shared filesystem, only one node may create an
//! ACME order for a given certificate at a time. Coordination uses lockfiles
//! in the same directory with no extension:
//! - `lock_certificate_<hash>` pairs with `certificate_<hash>`
//! - `lock_account_<hash>` pairs with `account_<hash>`
//! - `lock_hostname_<hash>` pairs with `hostname_<hash>` (on-demand)
//!
//! Mechanism (NFS-safe, no `flock` which needs `lockd`):
//! - Acquire with atomic `O_CREAT|O_EXCL` (`create_new`). Exactly one node wins.
//! - Lock content is JSON `{owner, started_at_unix, heartbeat_at_unix, ...}`.
//! - Holder rewrites `heartbeat_at_unix` every [`HEARTBEAT_SECS`].
//! - Peers treat a lock as stale when `now - heartbeat_at > LEASE_SECS` and
//!   break it (rename + check + remove + retry). Crashes/deadlocks therefore self-heal within
//!   one lease instead of wedging forever.
//! - Release only removes the file when it still holds our `owner` token, so a
//!   node never deletes a peer's fresh lock (prevents stealing/deadlock).
//! - Dropping a guard without releasing it (a cancelled order) removes the
//!   file the same way, so a reload never leaves a lock to wait out.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ferric_observability::CompositeEventSink;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use crate::cache::{AcmeCache, is_valid_key};

/// Lease after which a lock without heartbeat is considered stale/dead.
pub const LOCK_LEASE_SECS: u64 = 300;
/// Interval at which the holder refreshes the heartbeat.
pub const HEARTBEAT_SECS: u64 = 30;
/// How long to wait between acquire retries (plus small deterministic jitter).
pub const RETRY_DELAY_MS: u64 = 500;
/// Files younger than this with unreadable content are treated as contended
/// (a peer is mid-write), not stale.
pub const UNPARSEABLE_GRACE_SECS: u64 = 30;
/// Clock-skew tolerance: headers dated this far in the future are never stale.
pub const FUTURE_SKEW_TOLERANCE_SECS: u64 = 300;

/// Lockfile payload.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct LockHeader {
    /// Unique owner token (`host-pid-nanos`), used to avoid deleting peers' locks.
    pub owner: String,
    pub started_at_unix: u64,
    pub heartbeat_at_unix: u64,
    /// Human label for logs (e.g. domains or `contact;directory`).
    pub label: String,
    /// ACME directory URL, for debugging which provider the holder uses.
    pub directory: String,
}

/// Outcome of a non-blocking acquire attempt.
#[derive(Debug)]
pub enum TryAcquireOutcome {
    /// This node now holds the lock.
    Acquired(DistributedLockGuard),
    /// A live peer holds the lock.
    Contended { owner: String, age_secs: u64 },
    /// The lockfile is younger than [`UNPARSEABLE_GRACE_SECS`] and does not
    /// parse yet, so a peer is likely still writing it.
    MidWrite { age_secs: u64 },
    /// A dead lock was removed. `previous_owner` is `None` when its content
    /// did not parse. The path is free for the next attempt.
    StaleBroken {
        previous_owner: Option<String>,
        age_secs: u64,
    },
    /// Acquisition failed for an I/O reason.
    Error(std::io::Error),
}

/// Result of [`acquire_with_timeout`]. `stale_broken` reports whether a dead
/// lock was removed while waiting.
#[derive(Debug)]
pub enum LockAcquisition {
    /// This node now holds the lock.
    Acquired {
        guard: DistributedLockGuard,
        stale_broken: bool,
    },
    /// A peer still held the lock when the deadline passed.
    TimedOut { stale_broken: bool },
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

/// Builds a unique owner token for this acquisition.
#[must_use]
pub fn owner_token() -> String {
    let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "ferric".to_string());
    let host: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    format!("{}-{}-{}", host, std::process::id(), now_nanos())
}

/// Returns true when `header` should be considered stale/dead at `now`.
#[must_use]
pub const fn is_stale(header: &LockHeader, now: u64) -> bool {
    // Peer clock ahead of us: never break, avoid false stale during skew.
    if header.heartbeat_at_unix > now.saturating_add(FUTURE_SKEW_TOLERANCE_SECS) {
        return false;
    }
    now.saturating_sub(header.heartbeat_at_unix) > LOCK_LEASE_SECS
}

async fn file_age_secs(path: &Path) -> Option<u64> {
    let meta = tokio::fs::metadata(path).await.ok()?;
    let modified = meta.modified().ok()?;
    SystemTime::now()
        .duration_since(modified)
        .map(|d| d.as_secs())
        .ok()
}

/// RAII guard for a held distributed lock.
///
/// Call [`DistributedLockGuard::release`] to stop the heartbeat and remove the
/// lockfile (only if it still holds our token). Dropping the guard does the
/// same in the background, for orders cancelled before they could release.
pub struct DistributedLockGuard {
    lock: HeldLock,
    heartbeat: Option<Heartbeat>,
}

/// Identifies one acquisition of a lockfile.
#[derive(Clone, Debug)]
struct HeldLock {
    dir: PathBuf,
    key: String,
    owner: String,
    started_at_unix: u64,
}

/// The task that refreshes a held lock.
struct Heartbeat {
    /// Ends the task between two refreshes. An aborted refresh could still
    /// finish its write later, and create a removed lockfile again.
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Heartbeat {
    async fn stop(&mut self) {
        self.stop.cancel();
        // Only a panic makes this an error, and the task has ended then too.
        let _ended = (&mut self.task).await;
    }
}

impl std::fmt::Debug for DistributedLockGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DistributedLockGuard")
            .field("lock", &self.lock)
            .finish_non_exhaustive()
    }
}

impl DistributedLockGuard {
    /// Stops the heartbeat, and releases the lock if it still holds our token.
    pub async fn release(mut self) {
        if let Some(heartbeat) = &mut self.heartbeat {
            heartbeat.stop().await;
        }
        self.lock.remove().await;
        // Released: `Drop` has nothing left to do. Until here, a cancelled
        // `release()` still leaves the heartbeat for `Drop` to clean up after.
        self.heartbeat = None;
    }
}

impl Drop for DistributedLockGuard {
    fn drop(&mut self) {
        // Dropped without `release()`, e.g. when a configuration reload
        // cancels an in-flight order. Remove our lockfile, or the restarted
        // ACME task would treat it as a live peer's lock until the lease
        // expires; its acquire retries far longer than the removal takes.
        // The lease remains the backstop for crashed holders.
        if let Some(mut heartbeat) = self.heartbeat.take() {
            heartbeat.stop.cancel();
            // Without a runtime, the heartbeat has ended with it.
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let lock = self.lock.clone();
                drop(runtime.spawn(async move {
                    heartbeat.stop().await;
                    lock.remove().await;
                }));
            }
        }
    }
}

impl HeldLock {
    fn path(&self) -> PathBuf {
        self.dir.join(&self.key)
    }

    fn is_held_by(&self, header: &LockHeader) -> bool {
        header.owner == self.owner && header.started_at_unix == self.started_at_unix
    }

    /// Removes the lockfile, unless a peer took the lock over after our lease.
    async fn remove(&self) {
        let path = self.path();
        let ours = tokio::fs::read(&path).await.is_ok_and(|bytes| {
            serde_json::from_slice::<LockHeader>(&bytes)
                .is_ok_and(|header| self.is_held_by(&header))
        });
        if ours {
            let _best_effort_removal = tokio::fs::remove_file(&path).await;
        }
    }

    /// Renews the lease. Returns `false` when a peer has taken the lock over.
    async fn refresh(&self) -> std::io::Result<bool> {
        let header: LockHeader = serde_json::from_slice(&tokio::fs::read(self.path()).await?)?;
        // Checked before every write, so that a former holder does not
        // overwrite the lock of the new one.
        if !self.is_held_by(&header) {
            return Ok(false);
        }
        let refreshed = LockHeader {
            heartbeat_at_unix: now_unix(),
            ..header
        };
        AcmeCache::File(self.dir.clone())
            .set(&self.key, serde_json::to_vec(&refreshed)?)
            .await?;
        Ok(true)
    }

    fn spawn_heartbeat(&self, event_sink: Arc<CompositeEventSink>) -> Heartbeat {
        let stop = CancellationToken::new();
        let (lock, stopped) = (self.clone(), stop.clone());
        let task = tokio::spawn(async move {
            let interval = std::time::Duration::from_secs(HEARTBEAT_SECS);
            let mut has_failed = false;
            while stopped
                .run_until_cancelled(tokio::time::sleep(interval))
                .await
                .is_some()
            {
                match lock.refresh().await {
                    Ok(true) => has_failed = false,
                    Ok(false) => return,
                    // The next refresh can succeed long before the lease ends.
                    Err(error) => {
                        if !has_failed {
                            lock.log_failed_refresh(&event_sink, &error);
                        }
                        has_failed = true;
                    }
                }
            }
        });
        Heartbeat { stop, task }
    }

    fn log_failed_refresh(&self, event_sink: &Arc<CompositeEventSink>, error: &std::io::Error) {
        crate::emit_log(
            event_sink,
            ferric_observability::LogLevel::Warn,
            "ACME lock refresh failed",
            &format!(
                "Failed to refresh the ACME lock \"{}\". Other servers can take it over \
                 {LOCK_LEASE_SECS} seconds after the last refresh: {error}",
                self.path().display()
            ),
            "ferric-tls-acme",
            vec![(
                "error.message",
                ferric_observability::LogAttributeValue::String(error.to_string()),
            )],
        );
    }
}

/// Attempts once to acquire `lock_key` in `dir` (non-blocking).
///
/// Stale locks are broken (removed) and reported as `StaleBroken` so the
/// caller can retry or skip this cycle; the next attempt will then race
/// fairly via `create_new`.
pub async fn try_acquire(
    dir: &Path,
    lock_key: &str,
    label: &str,
    directory: &str,
    event_sink: &Arc<CompositeEventSink>,
) -> TryAcquireOutcome {
    if !is_valid_key(lock_key) || !lock_key.starts_with("lock_") {
        return TryAcquireOutcome::Error(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid lock key: {lock_key:?}"),
        ));
    }
    if let Err(e) = tokio::fs::create_dir_all(dir).await {
        return TryAcquireOutcome::Error(e);
    }
    let path = dir.join(lock_key);
    let now = now_unix();

    match tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .await
    {
        Ok(file) => {
            let lock = HeldLock {
                dir: dir.to_path_buf(),
                key: lock_key.to_string(),
                owner: owner_token(),
                started_at_unix: now,
            };
            let header = LockHeader {
                owner: lock.owner.clone(),
                started_at_unix: now,
                heartbeat_at_unix: now,
                label: label.to_string(),
                directory: directory.to_string(),
            };
            if let Err(e) = write_header(file, &header).await {
                let _best_effort_removal = tokio::fs::remove_file(&path).await;
                return TryAcquireOutcome::Error(e);
            }
            let heartbeat = lock.spawn_heartbeat(Arc::clone(event_sink));
            TryAcquireOutcome::Acquired(DistributedLockGuard {
                lock,
                heartbeat: Some(heartbeat),
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => inspect_existing(&path)
            .await
            .unwrap_or_else(TryAcquireOutcome::Error),
        Err(e) => TryAcquireOutcome::Error(e),
    }
}

/// Writes a new lockfile. `write_all` can return before the write reaches the
/// file, so only the flush reports an error such as a full disk.
async fn write_header(mut file: tokio::fs::File, header: &LockHeader) -> std::io::Result<()> {
    file.write_all(&serde_json::to_vec(header)?).await?;
    file.flush().await?;
    file.sync_all().await
}

/// Finds out who holds the lockfile at `path`, and breaks it when it is stale.
async fn inspect_existing(path: &Path) -> std::io::Result<TryAcquireOutcome> {
    let content = match tokio::fs::read(path).await {
        Ok(content) => content,
        // Released since the attempt to create it.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(TryAcquireOutcome::MidWrite { age_secs: 0 });
        }
        Err(error) => return Err(error),
    };
    let Ok(header) = serde_json::from_slice::<LockHeader>(&content) else {
        // Unparseable (peer mid-write or crashed mid-write).
        let age_secs = file_age_secs(path).await.unwrap_or(0);
        let is_dead = age_secs > UNPARSEABLE_GRACE_SECS;
        return Ok(if is_dead && remove_unchanged(path, &content).await? {
            TryAcquireOutcome::StaleBroken {
                previous_owner: None,
                age_secs,
            }
        } else {
            TryAcquireOutcome::MidWrite { age_secs }
        });
    };
    let now = now_unix();
    let age_secs = now.saturating_sub(header.heartbeat_at_unix);
    Ok(
        if is_stale(&header, now) && remove_unchanged(path, &content).await? {
            TryAcquireOutcome::StaleBroken {
                previous_owner: Some(header.owner),
                age_secs,
            }
        } else {
            TryAcquireOutcome::Contended {
                owner: header.owner,
                age_secs,
            }
        },
    )
}

/// Removes the lockfile at `path` if it still has `content`. Returns whether it
/// did.
///
/// Another node can break the same stale lock and take it between our read and
/// our removal. The file is therefore renamed first, which only one node can
/// do, and put back when it turns out to be a new lock.
async fn remove_unchanged(path: &Path, content: &[u8]) -> std::io::Result<bool> {
    static BROKEN_COUNTER: AtomicU64 = AtomicU64::new(0);

    let key = path.file_name().unwrap_or_default().to_string_lossy();
    let aside = path.with_file_name(format!(
        ".{key}.broken.{}-{}",
        owner_token(),
        BROKEN_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    match tokio::fs::rename(path, &aside).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    }
    let is_unchanged = tokio::fs::read(&aside).await? == content;
    if !is_unchanged {
        // Unlike a rename, a link does not replace a lock created meanwhile.
        match tokio::fs::hard_link(&aside, path).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    // Directory scans ignore a leftover, because its name starts with a dot.
    let _best_effort_removal = tokio::fs::remove_file(&aside).await;
    Ok(is_unchanged)
}

/// Tries to acquire the lock until `deadline`, with backoff + jitter.
///
/// I/O errors, also when a stale lock cannot be removed, abort early with the
/// error.
///
/// # Errors
///
/// Returns the I/O error when creating, writing or inspecting the lockfile
/// fails for a reason other than the lock being held.
pub async fn acquire_with_timeout(
    dir: &Path,
    lock_key: &str,
    label: &str,
    directory: &str,
    deadline: std::time::Duration,
    event_sink: &Arc<CompositeEventSink>,
) -> Result<LockAcquisition, std::io::Error> {
    let start = std::time::Instant::now();
    let mut stale_broken = false;
    let mut attempt: u64 = 0;
    loop {
        match try_acquire(dir, lock_key, label, directory, event_sink).await {
            TryAcquireOutcome::Acquired(guard) => {
                return Ok(LockAcquisition::Acquired {
                    guard,
                    stale_broken,
                });
            }
            TryAcquireOutcome::Error(e) => return Err(e),
            TryAcquireOutcome::StaleBroken { .. } => {
                stale_broken = true;
                // Retry immediately: the path is now free and create_new decides fairly.
            }
            TryAcquireOutcome::Contended { .. } | TryAcquireOutcome::MidWrite { .. } => {
                if start.elapsed() >= deadline {
                    return Ok(LockAcquisition::TimedOut { stale_broken });
                }
                attempt += 1;
                // Deterministic jitter from time+pid so restarted peers desynchronize
                // without needing a `rand` dependency (thundering-herd damping).
                let jitter = (now_nanos() % 250) as u64 + (u64::from(std::process::id()) % 100);
                let backoff = RETRY_DELAY_MS
                    .saturating_mul(attempt.min(4))
                    .saturating_add(jitter)
                    .min(2000);
                // Don't oversleep past the deadline.
                let remaining = deadline.saturating_sub(start.elapsed());
                let sleep_ms =
                    backoff.min(u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX));
                if sleep_ms > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(sleep_ms)).await;
                }
            }
        }
        if start.elapsed() >= deadline {
            return Ok(LockAcquisition::TimedOut { stale_broken });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn sink() -> Arc<CompositeEventSink> {
        Arc::new(CompositeEventSink::new(vec![]))
    }

    /// The guard and stale-break flag of an acquisition that must succeed.
    fn acquired(acquisition: LockAcquisition) -> (DistributedLockGuard, bool) {
        match acquisition {
            LockAcquisition::Acquired {
                guard,
                stale_broken,
            } => (guard, stale_broken),
            LockAcquisition::TimedOut { .. } => panic!("lock acquisition timed out"),
        }
    }

    /// Waits until the background removal of a dropped guard has removed `path`.
    async fn wait_until_removed(path: &Path) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while path.exists() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }

    fn header(owner: &str, heartbeat_at_unix: u64) -> LockHeader {
        LockHeader {
            owner: owner.into(),
            started_at_unix: 1,
            heartbeat_at_unix,
            label: "example.com".into(),
            directory: "dir".into(),
        }
    }

    // Requirement: a lock is only acquired when its header is on the disk.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_failed_header_write_is_an_error() {
        // Every write to this device fails with "no space left on device".
        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .await
            .unwrap();
        let error = write_header(file, &header("a", 1)).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::StorageFull);
    }

    // Requirement: a lock that a peer took after it was found stale stays.
    #[tokio::test]
    async fn only_the_lock_that_was_found_stale_is_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("lock_certificate_race");
        let [stale, taken] = [header("dead", 1), header("peer", now_unix())]
            .map(|it| serde_json::to_vec(&it).unwrap());

        std::fs::write(&path, &taken).unwrap();
        assert!(!remove_unchanged(&path, &stale).await.unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), taken);

        std::fs::write(&path, &stale).unwrap();
        assert!(remove_unchanged(&path, &stale).await.unwrap());
        // Another node has removed it already.
        assert!(!remove_unchanged(&path, &stale).await.unwrap());
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    // Requirement: a lockfile that cannot be read or removed is an error at once,
    // so that the caller can report it. A directory stands in for one.
    #[tokio::test]
    async fn an_unreadable_lock_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let key = "lock_certificate_unreadable";
        std::fs::create_dir(tmp.path().join(key)).unwrap();
        let timeout = Duration::from_secs(5);
        assert!(
            acquire_with_timeout(tmp.path(), key, "x", "dir", timeout, &sink())
                .await
                .is_err()
        );
    }

    // Requirement: a failed refresh is tried again, and does not end the
    // heartbeat. The paused clock skips the time between two refreshes.
    #[tokio::test(start_paused = true)]
    async fn the_heartbeat_goes_on_after_a_failed_refresh() {
        let tmp = tempfile::tempdir().unwrap();
        let key = "lock_certificate_heartbeat";
        let path = tmp.path().join(key);
        let (guard, _) = acquired(
            acquire_with_timeout(tmp.path(), key, "x", "dir", Duration::from_secs(5), &sink())
                .await
                .unwrap(),
        );
        let written: LockHeader = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let interval = Duration::from_secs(HEARTBEAT_SECS);

        std::fs::write(&path, "unreadable").unwrap();
        tokio::time::sleep(interval + interval / 2).await;
        assert_eq!(std::fs::read(&path).unwrap(), b"unreadable");

        let old = LockHeader {
            heartbeat_at_unix: 1,
            ..written
        };
        std::fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        tokio::time::sleep(interval).await;
        let refreshed: LockHeader = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(refreshed.heartbeat_at_unix > 1);

        // The lock of a peer stays as it is, also after more intervals.
        let peer = serde_json::to_vec(&header("peer", 1)).unwrap();
        std::fs::write(&path, &peer).unwrap();
        tokio::time::sleep(interval * 3).await;
        assert_eq!(std::fs::read(&path).unwrap(), peer);
        guard.release().await;
        assert_eq!(std::fs::read(&path).unwrap(), peer);
    }

    #[test]
    fn test_is_stale_logic() {
        let fresh = LockHeader {
            owner: "a".into(),
            started_at_unix: 1000,
            heartbeat_at_unix: 1000,
            label: String::new(),
            directory: String::new(),
        };
        assert!(!is_stale(&fresh, 1000 + LOCK_LEASE_SECS));
        assert!(is_stale(&fresh, 1000 + LOCK_LEASE_SECS + 1));
        // Far-future heartbeat (clock skew) is never stale.
        let future = LockHeader {
            heartbeat_at_unix: 10_000,
            ..fresh
        };
        assert!(!is_stale(&future, 100));
    }

    #[tokio::test]
    async fn test_acquire_contend_release_cycle() {
        let tmp = tempfile::tempdir().unwrap();
        // Requirement: the first acquire on a fresh shared cache creates the
        // lock directory.
        let dir = &tmp.path().join("locks");
        let key = "lock_certificate_test1";
        let (guard, _) = acquired(
            acquire_with_timeout(
                dir,
                key,
                "example.com",
                "dir",
                Duration::from_secs(5),
                &sink(),
            )
            .await
            .unwrap(),
        );
        // Second acquire while held times out.
        std::assert_matches!(
            acquire_with_timeout(
                dir,
                key,
                "example.com",
                "dir",
                Duration::from_millis(600),
                &sink()
            )
            .await
            .unwrap(),
            LockAcquisition::TimedOut {
                stale_broken: false
            }
        );
        // Release frees the path for the next acquirer.
        guard.release().await;
        let (third, _) = acquired(
            acquire_with_timeout(
                dir,
                key,
                "example.com",
                "dir",
                Duration::from_secs(5),
                &sink(),
            )
            .await
            .unwrap(),
        );
        third.release().await;
    }

    #[tokio::test]
    async fn test_stale_lock_is_broken() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let key = "lock_certificate_stale1";
        let dead = LockHeader {
            owner: "dead-peer".into(),
            started_at_unix: 1,
            heartbeat_at_unix: 1, // ancient → stale
            label: "example.com".into(),
            directory: "dir".into(),
        };
        tokio::fs::write(dir.join(key), serde_json::to_vec(&dead).unwrap())
            .await
            .unwrap();
        let (guard, stale_broken) = acquired(
            acquire_with_timeout(
                dir,
                key,
                "example.com",
                "dir",
                Duration::from_secs(5),
                &sink(),
            )
            .await
            .unwrap(),
        );
        assert!(stale_broken);
        guard.release().await;
    }

    // Requirement: an unparseable lockfile younger than the grace period is a
    // peer still writing it; an older one is dead and is removed.
    #[tokio::test]
    async fn test_unparseable_lock_is_mid_write_then_stale() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let key = "lock_certificate_unparseable1";
        let path = dir.join(key);
        std::fs::write(&path, b"{\"owner\":").unwrap();
        std::assert_matches!(
            try_acquire(dir, key, "example.com", "dir", &sink()).await,
            TryAcquireOutcome::MidWrite { .. }
        );
        assert!(path.exists());

        let past = SystemTime::now() - std::time::Duration::from_secs(UNPARSEABLE_GRACE_SECS + 10);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(past)
            .unwrap();
        std::assert_matches!(
            try_acquire(dir, key, "example.com", "dir", &sink()).await,
            TryAcquireOutcome::StaleBroken {
                previous_owner: None,
                ..
            }
        );
        assert!(!path.exists());
    }

    // Requirement: a lock whose heartbeat is older than the lease is removed,
    // and the outcome names its previous owner.
    #[tokio::test]
    async fn test_stale_lock_reports_previous_owner() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let key = "lock_certificate_staleowner1";
        let dead = LockHeader {
            owner: "dead-peer".into(),
            started_at_unix: 1,
            heartbeat_at_unix: 1,
            label: "example.com".into(),
            directory: "dir".into(),
        };
        tokio::fs::write(dir.join(key), serde_json::to_vec(&dead).unwrap())
            .await
            .unwrap();
        std::assert_matches!(
            try_acquire(dir, key, "example.com", "dir", &sink()).await,
            TryAcquireOutcome::StaleBroken {
                previous_owner: Some(owner),
                ..
            } if owner == "dead-peer"
        );
        assert!(!dir.join(key).exists());
    }

    #[tokio::test]
    async fn test_release_never_deletes_peer_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let key = "lock_certificate_peer1";
        let (guard, _) = acquired(
            acquire_with_timeout(
                dir,
                key,
                "example.com",
                "dir",
                Duration::from_secs(5),
                &sink(),
            )
            .await
            .unwrap(),
        );
        // Simulate a peer taking over (e.g. our lease expired): overwrite file.
        let peer = LockHeader {
            owner: "peer-owner".into(),
            started_at_unix: now_unix(),
            heartbeat_at_unix: now_unix(),
            label: "example.com".into(),
            directory: "dir".into(),
        };
        tokio::fs::write(dir.join(key), serde_json::to_vec(&peer).unwrap())
            .await
            .unwrap();
        guard.release().await;
        // Peer's lock must survive our release.
        assert!(tokio::fs::try_exists(dir.join(key)).await.unwrap());
    }

    // Requirement: a guard dropped without release (a cancelled order)
    // removes its own lockfile, so the next acquirer gets the lock without
    // waiting out the lease or breaking a stale lock.
    #[tokio::test]
    async fn test_dropped_guard_removes_own_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let key = "lock_certificate_drop1";
        let (guard, _) = acquired(
            acquire_with_timeout(
                dir,
                key,
                "example.com",
                "dir",
                Duration::from_secs(5),
                &sink(),
            )
            .await
            .unwrap(),
        );
        drop(guard);
        wait_until_removed(&dir.join(key)).await;

        let (next, stale_broken) = acquired(
            acquire_with_timeout(
                dir,
                key,
                "example.com",
                "dir",
                Duration::from_secs(5),
                &sink(),
            )
            .await
            .unwrap(),
        );
        assert!(!stale_broken);
        next.release().await;
    }

    // Requirement: a dropped guard never removes a lock a peer took over.
    #[tokio::test]
    async fn test_dropped_guard_never_deletes_peer_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let key = "lock_certificate_droppeer1";
        let (guard, _) = acquired(
            acquire_with_timeout(
                dir,
                key,
                "example.com",
                "dir",
                Duration::from_secs(5),
                &sink(),
            )
            .await
            .unwrap(),
        );
        let peer = LockHeader {
            owner: "peer-owner".into(),
            started_at_unix: now_unix(),
            heartbeat_at_unix: now_unix(),
            label: "example.com".into(),
            directory: "dir".into(),
        };
        tokio::fs::write(dir.join(key), serde_json::to_vec(&peer).unwrap())
            .await
            .unwrap();
        drop(guard);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(dir.join(key).exists());
    }

    #[tokio::test]
    async fn test_invalid_lock_key_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let err = acquire_with_timeout(
            dir,
            "../evil",
            "x",
            "d",
            Duration::from_millis(100),
            &sink(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}
