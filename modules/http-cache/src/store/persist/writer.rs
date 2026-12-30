//! Mutation journal writer for cache persistence.
//!
//! Request threads feed fully encoded records into a bounded per-zone queue
//! (`record_put` / `record_delete`); a single writer task on the secondary
//! runtime is the only consumer and appends batches to the per-zone journal
//! file. Batches go to the page cache without a per-batch fsync; durability
//! is provided by the snapshot compaction (which fsyncs) and by the graceful
//! final flush on shutdown, which syncs the journal.
//!
//! Crash-safety rules:
//!
//! - Records in the queue are not durable until flushed; a crash loses them.
//! - A truncated or checksum-corrupted tail of the journal is treated as
//!   "not written": replay stops there. Corruption before a valid record is
//!   reported on load.
//! - When the queue overflows, all of it is dropped. The journal then misses
//!   records, such as the `Delete` of a purge, so no more are written until a
//!   snapshot of the live entries has replaced it.
//! - When records are lost and there is no such snapshot, because a flush or
//!   that compaction failed, the zone's persistence is disabled and its files
//!   are removed: they could bring purged entries back. Memory caching keeps
//!   serving. This is reported once.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use ferric_core::shutdown::is_shutdown_requested;
use ferric_observability::{
    CompositeEventSink, Event, LogAttributeValue, LogEvent, LogLevel, Measurement,
    MetricAttributeValue, MetricEvent, MetricValue, UnsignedOrFloat,
};
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::policy::CacheScope;
use crate::store::persist::record::{
    DecodeError, DecodedRecord, FORMAT_MARKER, FieldTooLong, FileContents, decode_next,
    encode_delete, encode_put,
};
use crate::store::types::StoredEntry;

const LOG_TARGET: &str = "ferric-http-cache";

pub(in crate::store) const SNAPSHOT_FILE: &str = "snapshot";
pub(in crate::store) const JOURNAL_FILE: &str = "journal";
const SNAPSHOT_TEMPORARY_FILE: &str = "snapshot.tmp";

/// Default upper bound of buffered mutations per zone before they are dropped
/// and a compaction replaces the journal. The writer drains far faster than the request path
/// fills the queue; this only guards pathological bursts or a wedged disk.
const DEFAULT_QUEUE_CAPACITY: usize = 8192;

/// Default upper bound of the length of the buffered mutations per zone, which
/// contain whole responses. A single record may be longer.
const DEFAULT_QUEUE_BYTES: usize = 64 * 1024 * 1024;

/// How often the writer compacts a zone's journal into a fresh snapshot.
const COMPACT_INTERVAL: Duration = Duration::from_secs(300);

/// How long the writer sleeps at most when there is nothing to do. Bounds
/// how quickly shutdown is observed and how promptly a freshly registered
/// zone is picked up when no mutation ever wakes the task.
const WRITER_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Enumerates the live cache entries of a zone. Used by the writer task to
/// dump a snapshot without knowing anything about the in-memory store.
pub(in crate::store) type EntrySource =
    Arc<dyn Fn(&mut dyn FnMut(&str, &StoredEntry)) + Send + Sync>;

/// The records that wait for the writer.
#[derive(Default)]
struct RecordQueue {
    records: Vec<Vec<u8>>,
    /// The length of all records.
    bytes: usize,
    /// Whether records were dropped, so that the journal misses them.
    has_dropped: bool,
}

/// Per-zone persistence state shared between the request path (producer)
/// and the writer task (consumer).
pub struct ZonePersistState {
    label: String,
    dir: PathBuf,
    include_private: bool,
    persist_interval: Duration,
    compact_interval: Duration,
    queue_capacity: usize,
    queue_bytes: usize,
    queue: Mutex<RecordQueue>,
    last_flush: Mutex<Instant>,
    last_compact: Mutex<Instant>,
    entry_source: Mutex<Option<EntrySource>>,
    dropped: AtomicU64,
    drop_warned: AtomicBool,
    /// The flush error that disabled the zone; empty while it is active.
    disable_reason: OnceLock<String>,
    journal: Mutex<Option<File>>,
    /// Wakes the writer task when a record is queued or a zone is registered.
    wake: Arc<Notify>,
    /// Back-reference to the manager, used to reach the configured event
    /// sinks for log events. `None` for states built directly in tests.
    manager: Option<Weak<PersistManager>>,
}

/// UCUM annotation unit for counts of journal records.
const RECORD_UNIT: &str = "{record}";
/// UCUM annotation unit for counts of errors.
const ERROR_UNIT: &str = "{error}";

/// The instant `interval` ago, or now when the platform's clock cannot go
/// back that far (the deadline is then a full interval away).
fn instant_ago(interval: Duration) -> Instant {
    let now = Instant::now();
    now.checked_sub(interval).unwrap_or(now)
}

impl ZonePersistState {
    pub fn new(
        label: String,
        dir: PathBuf,
        include_private: bool,
        persist_interval: Duration,
        queue_capacity: usize,
        wake: Arc<Notify>,
        manager: Option<Weak<PersistManager>>,
    ) -> Self {
        Self {
            label,
            dir,
            include_private,
            persist_interval,
            compact_interval: COMPACT_INTERVAL,
            queue_capacity: queue_capacity.max(1),
            queue_bytes: DEFAULT_QUEUE_BYTES,
            queue: Mutex::new(RecordQueue::default()),
            // First flush is due immediately so the journal is written
            // promptly after the first mutation instead of after a full
            // interval.
            last_flush: Mutex::new(instant_ago(persist_interval)),
            last_compact: Mutex::new(instant_ago(COMPACT_INTERVAL)),
            entry_source: Mutex::new(None),
            dropped: AtomicU64::new(0),
            drop_warned: AtomicBool::new(false),
            disable_reason: OnceLock::new(),
            journal: Mutex::new(None),
            wake,
            manager,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(in crate::store) const fn with_queue_bytes(mut self, queue_bytes: usize) -> Self {
        self.queue_bytes = queue_bytes;
        self
    }

    /// Replaces the compaction interval; the first compaction is due at once.
    #[must_use]
    pub fn with_compact_interval(mut self, compact_interval: Duration) -> Self {
        self.compact_interval = compact_interval;
        *self.last_compact.get_mut() = instant_ago(compact_interval);
        self
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn journal_path(&self) -> PathBuf {
        self.dir.join(JOURNAL_FILE)
    }

    /// Whether the zone still accepts records for persistence.
    pub fn is_active(&self) -> bool {
        self.disable_reason.get().is_none()
    }

    pub fn records_dropped_on_overflow(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn disable_reason(&self) -> Option<&str> {
        self.disable_reason.get().map(String::as_str)
    }

    /// Queue a `Put` record. Private entries are skipped unless
    /// `include_private` was set at zone creation.
    pub fn record_put(&self, key: &str, entry: &StoredEntry) {
        if !self.is_active() {
            return;
        }
        if entry.scope == CacheScope::Private && !self.include_private {
            return;
        }
        match encode_put(key, entry) {
            Ok(record) => self.push(record),
            // The entry cannot be written; remove any older one for the same
            // key from disk so a restart does not bring back stale content.
            Err(FieldTooLong) => {
                if let Ok(record) = encode_delete(key) {
                    self.push(record);
                }
            }
        }
        self.wake();
    }

    /// Queue a `Delete` tombstone for a cache key. Never filtered: a purge or
    /// eviction must survive restart even for entries that were never written.
    pub fn record_delete(&self, key: &str) {
        if !self.is_active() {
            return;
        }
        // A key too long to encode was never written, so there is nothing
        // to delete.
        if let Ok(record) = encode_delete(key) {
            self.push(record);
        }
        self.wake();
    }

    fn push(&self, record: Vec<u8>) {
        let dropped = self.enqueue(record);
        if dropped > 0 {
            self.report_overflow(dropped);
        }
    }

    /// Returns how many records were dropped.
    fn enqueue(&self, record: Vec<u8>) -> usize {
        let mut queue = self.queue.lock();
        queue.bytes += record.len();
        queue.records.push(record);
        let count = queue.records.len();
        let has_room =
            count <= self.queue_capacity && (count == 1 || queue.bytes <= self.queue_bytes);
        if !queue.has_dropped && has_room {
            return 0;
        }
        // The next snapshot has the state that these records lead to.
        queue.has_dropped = true;
        queue.bytes = 0;
        std::mem::take(&mut queue.records).len()
    }

    fn report_overflow(&self, dropped: usize) {
        self.dropped.fetch_add(dropped as u64, Ordering::Relaxed);
        self.emit_metric(
            "ferric.cache.persistence_dropped_records",
            Measurement::Counter(UnsignedOrFloat::U64(dropped as u64)),
            Some(RECORD_UNIT),
            "Journal records dropped because a zone's write queue overflowed under backpressure.",
        );
        if self.drop_warned.swap(true, Ordering::Relaxed) {
            return;
        }
        self.emit_log(
            LogLevel::Warn,
            format!(
                "cache persistence: dropping {dropped} journal record(s) for zone `{}`: the write queue exceeded its capacity; a new snapshot replaces the journal",
                self.label
            ),
            "Journal records dropped because the write queue exceeded capacity",
            vec![
                (
                    "ferric.cache.zone",
                    LogAttributeValue::String(self.label.clone()),
                ),
                (
                    "cache.dropped.count",
                    LogAttributeValue::I64(i64::try_from(dropped).unwrap_or(i64::MAX)),
                ),
            ],
        );
    }

    fn wake(&self) {
        self.wake.notify_one();
    }

    fn emit_log(
        &self,
        level: LogLevel,
        message: String,
        summary: &'static str,
        attributes: Vec<(&'static str, LogAttributeValue)>,
    ) {
        if let Some(manager) = self.manager.as_ref().and_then(Weak::upgrade) {
            manager.emit_log(level, message, summary, attributes);
        }
    }

    fn emit_metric(
        &self,
        name: &'static str,
        measurement: Measurement,
        unit: Option<&'static str>,
        description: &'static str,
    ) {
        if let Some(manager) = self.manager.as_ref().and_then(Weak::upgrade) {
            manager.emit_metric(name, self.label.clone(), measurement, unit, description);
        }
    }

    /// Whether the interval since the last flush has elapsed.
    pub fn flush_due(&self) -> bool {
        self.is_active() && self.last_flush.lock().elapsed() >= self.persist_interval
    }

    /// Drain the queue and append the batch to the journal. Returns early
    /// when nothing is queued or the zone is inactive. Writer task only.
    pub(crate) fn flush(&self) -> io::Result<()> {
        if !self.is_active() {
            return Ok(());
        }
        let records = {
            let mut queue = self.queue.lock();
            queue.bytes = 0;
            std::mem::take(&mut queue.records)
        };
        if records.is_empty() {
            return Ok(());
        }
        let batch = records.concat();

        let mut slot = self.journal.lock();
        let file = if let Some(file) = slot.as_mut() {
            file
        } else {
            create_private_dir(&self.dir)?;
            let file = open_journal(&self.journal_path())?;
            slot.insert(file)
        };
        file.write_all(&batch)?;
        drop(slot);
        *self.last_flush.lock() = Instant::now();
        Ok(())
    }

    /// Flush the queue and sync the journal to disk, or write a snapshot if
    /// records were dropped. Used by the graceful shutdown path and by tests.
    ///
    /// # Errors
    ///
    /// Returns the error from writing the queued records or the snapshot, or
    /// from syncing the journal file.
    pub fn flush_all_sync(&self) -> io::Result<()> {
        if self.has_dropped_records() {
            // The process can end before the snapshot is complete. The old files could bring
            // purged responses back then.
            let left_files = self.remove_files();
            if !left_files.is_empty() {
                return Err(io::Error::other(format!(
                    "journal records were dropped{left_files}"
                )));
            }
            if self.compact()?.is_none() {
                return Err(io::Error::other("journal records were dropped"));
            }
        }
        self.flush()?;
        if let Some(file) = self.journal.lock().as_ref() {
            file.sync_all()?;
        }
        Ok(())
    }

    /// Point the compaction source at the live cache entries. The store
    /// calls this once at zone creation; compaction is a no-op without it.
    pub fn register_entry_source(&self, source: EntrySource) {
        *self.entry_source.lock() = Some(source);
    }

    fn has_dropped_records(&self) -> bool {
        self.queue.lock().has_dropped
    }

    /// Whether the interval since the last compaction has elapsed, or the
    /// journal misses records.
    pub fn compact_due(&self) -> bool {
        self.is_active()
            && (self.has_dropped_records()
                || self.last_compact.lock().elapsed() >= self.compact_interval)
    }

    /// Compact when due: flush the queue, dump a fresh snapshot of the live
    /// entries, then truncate the journal. Returns whether a compaction ran.
    /// A compaction ends without an effect once `is_interrupted`.
    ///
    /// Crash-safety: the snapshot is written to a temp file, fsynced, and
    /// renamed over the old snapshot before the journal is truncated. A crash
    /// at any point replays to the same state, because the old journal still
    /// covers the pre-compaction records and the snapshot is idempotent with
    /// them (re-putting the same keys converges).
    ///
    /// # Errors
    ///
    /// Returns the error of a failed compaction that lost nothing: the journal
    /// still works. The next attempt is an interval away. Any other failure
    /// disables the zone.
    pub(crate) fn maybe_compact(&self, is_interrupted: &dyn Fn() -> bool) -> io::Result<bool> {
        if !self.compact_due() || is_interrupted() {
            return Ok(false);
        }
        // First, because its failure loses records.
        if let Err(error) = self.flush() {
            self.on_flush_error(&error);
            return Ok(false);
        }
        let journal_misses_records = self.has_dropped_records();
        match self.compact_unless(is_interrupted) {
            Ok(Some(_)) => Ok(true),
            Ok(None) => {
                if journal_misses_records {
                    // It still does, so what came meanwhile has to wait for a snapshot as well.
                    let mut queue = self.queue.lock();
                    queue.has_dropped = true;
                    queue.bytes = 0;
                    queue.records.clear();
                }
                Ok(false)
            }
            Err(error) if journal_misses_records => {
                self.on_flush_error(&error);
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// Write a full snapshot of the live entries and truncate the journal.
    /// Returns `None` when there is no entry source yet. Writer task only.
    ///
    /// # Errors
    ///
    /// Returns the error from flushing the queue, writing or syncing the
    /// snapshot, renaming it into place, or truncating the journal.
    pub fn compact(&self) -> io::Result<Option<CompactionStats>> {
        self.compact_unless(&|| false)
    }

    /// Like [`compact`](Self::compact), but also returns `None` once
    /// `is_interrupted`. The previous snapshot and the journal stay then.
    fn compact_unless(
        &self,
        is_interrupted: &dyn Fn() -> bool,
    ) -> io::Result<Option<CompactionStats>> {
        self.flush()?;
        let Some(source) = self.entry_source.lock().clone() else {
            return Ok(None);
        };
        *self.last_compact.lock() = Instant::now();
        // Before the entries are read: the records of later changes count again.
        self.queue.lock().has_dropped = false;
        self.compact_with(&source, is_interrupted)
    }

    fn compact_with(
        &self,
        source: &EntrySource,
        is_interrupted: &dyn Fn() -> bool,
    ) -> io::Result<Option<CompactionStats>> {
        create_private_dir(&self.dir)?;
        let temporary_path = self.dir.join(SNAPSHOT_TEMPORARY_FILE);
        let mut entries = 0u64;
        {
            let mut file = create_private_file(&temporary_path)?;
            file.write_all(FORMAT_MARKER)?;
            let mut result = Ok(());
            source(&mut |key, entry| {
                // The source goes on to the last entry, which does not take long.
                if is_interrupted() {
                    return;
                }
                // An entry that cannot be encoded is left out of the
                // snapshot, as `record_put` leaves it out of the journal.
                let Ok(record) = encode_put(key, entry) else {
                    return;
                };
                if let Err(error) = file.write_all(&record) {
                    result = Err(error);
                }
                entries += 1;
            });
            result?;
            if is_interrupted() {
                drop(file);
                fs::remove_file(&temporary_path)?;
                return Ok(None);
            }
            file.sync_all()?;
        }
        fs::rename(&temporary_path, self.dir.join(SNAPSHOT_FILE))?;
        sync_dir(&self.dir)?;

        self.swap_in_truncated_journal()?;
        Ok(Some(CompactionStats { entries }))
    }

    #[expect(
        clippy::significant_drop_tightening,
        reason = "the journal lock is held across the truncate so no flush appends between truncation and the handle swap"
    )]
    fn swap_in_truncated_journal(&self) -> io::Result<()> {
        let mut slot = self.journal.lock();
        // After a failure the next flush opens the file again.
        *slot = None;
        *slot = Some(create_journal(&self.journal_path())?);
        Ok(())
    }

    /// Removes the files, which miss records. Returns a text about each one that
    /// is left.
    fn remove_files(&self) -> String {
        *self.journal.lock() = None;
        [JOURNAL_FILE, SNAPSHOT_FILE, SNAPSHOT_TEMPORARY_FILE]
            .into_iter()
            .filter_map(|name| {
                let path = self.dir.join(name);
                let error = fs::remove_file(&path).err()?;
                (error.kind() != io::ErrorKind::NotFound).then(|| {
                    format!(
                        "; remove `{}` before the next start, it can hold purged responses: {error}",
                        path.display()
                    )
                })
            })
            .collect()
    }

    /// Disables the zone after an error that lost records.
    fn on_flush_error(&self, error: &io::Error) {
        let was_active = self.disable_reason.set(error.to_string()).is_ok();
        let left_files = if was_active {
            self.remove_files()
        } else {
            String::new()
        };
        self.emit_metric(
            "ferric.cache.persistence_errors",
            Measurement::Counter(UnsignedOrFloat::U64(1)),
            Some(ERROR_UNIT),
            "Cache persistence errors (journal flush or snapshot compaction failures).",
        );
        self.emit_metric(
            "ferric.cache.persistence_active",
            Measurement::Gauge(MetricValue::U64(0)),
            None,
            "Whether the zone's on-disk persistence is currently active (1) or disabled after a flush failure (0).",
        );
        // Only the first failure is logged, to avoid log spam.
        if was_active {
            self.emit_log(
                LogLevel::Warn,
                format!(
                    "cache persistence: journal flush failed for zone `{}`, its responses are no longer persisted: {error}{left_files}",
                    self.label
                ),
                "Cache persistence journal flush failed",
                vec![
                    (
                        "ferric.cache.zone",
                        LogAttributeValue::String(self.label.clone()),
                    ),
                    ("error", LogAttributeValue::String(format!("{error}"))),
                ],
            );
        }
    }
}

/// How replay of a zone's on-disk state ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RestoreStop {
    /// The snapshot file could not be read.
    SnapshotIo,
    /// The snapshot contains a corrupted record; replay stopped there.
    SnapshotCorrupt,
    /// The snapshot ends with a truncated record (normal crash artifact).
    SnapshotTruncated,
    /// The journal file could not be read.
    JournalIo,
    /// The journal contains a corrupted record; replay stopped there.
    JournalCorrupt,
    /// The journal ends with a truncated record (normal crash artifact).
    JournalTruncated,
    /// The snapshot or the journal has another format, so nothing was
    /// restored from either.
    OtherFormat,
}

#[derive(Clone, Copy)]
enum ReplayedFile {
    Snapshot,
    Journal,
}

impl ReplayedFile {
    const fn name(self) -> &'static str {
        match self {
            Self::Snapshot => SNAPSHOT_FILE,
            Self::Journal => JOURNAL_FILE,
        }
    }

    const fn unreadable(self) -> RestoreStop {
        match self {
            Self::Snapshot => RestoreStop::SnapshotIo,
            Self::Journal => RestoreStop::JournalIo,
        }
    }

    const fn corrupt(self) -> RestoreStop {
        match self {
            Self::Snapshot => RestoreStop::SnapshotCorrupt,
            Self::Journal => RestoreStop::JournalCorrupt,
        }
    }

    const fn truncated(self) -> RestoreStop {
        match self {
            Self::Snapshot => RestoreStop::SnapshotTruncated,
            Self::Journal => RestoreStop::JournalTruncated,
        }
    }
}

/// Outcome of a zone restore.
#[derive(Debug, Default, Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RestoreStats {
    /// Records read from snapshot and journal combined.
    pub records: u64,
    /// Entries accepted into the store.
    pub puts: u64,
    /// Entries skipped by the store (e.g. already expired).
    pub skipped: u64,
    /// Delete tombstones replayed.
    pub deletes: u64,
    /// Where replay stopped, if not a clean end of both files.
    pub stopped: Option<RestoreStop>,
}

/// The bytes of a file; none if it doesn't exist.
#[expect(
    clippy::future_not_send,
    reason = "zincio reads files on the runtime of the calling thread; `restore_zone` awaits it in place"
)]
async fn read_file(dir: &Path, file: ReplayedFile) -> Result<Vec<u8>, RestoreStop> {
    match zincio::fs::read(dir.join(file.name())).await {
        Ok(data) => Ok(data),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err(file.unreadable()),
    }
}

/// Replays `records` in order.
///
/// # Errors
///
/// Returns why replay stopped before the end of `records`.
fn replay_records(
    records: &[u8],
    file: ReplayedFile,
    on_put: &mut impl FnMut(String, StoredEntry) -> bool,
    on_delete: &mut impl FnMut(String),
    stats: &mut RestoreStats,
) -> Result<(), RestoreStop> {
    let mut pos = 0;
    while let Some((record, next)) = decode_next(records, pos).map_err(|error| match error {
        DecodeError::Eof => file.truncated(),
        DecodeError::BadLength | DecodeError::Crc | DecodeError::Payload => file.corrupt(),
    })? {
        stats.records += 1;
        match record {
            DecodedRecord::Put { key, entry } => {
                if on_put(key, *entry) {
                    stats.puts += 1;
                }
            }
            DecodedRecord::Delete { key } => {
                stats.deletes += 1;
                on_delete(key);
            }
        }
        pos = next;
    }
    Ok(())
}

/// Replay a zone's snapshot and then its journal into the store.
///
/// `on_put` returns whether the entry was accepted (e.g. not expired); the
/// return value is counted in [`RestoreStats::skipped`]. A truncated tail is
/// reported through [`RestoreStop`] but is not an error: it is the expected
/// artifact of a crash between a flush and a sync.
///
/// If one of the files has another format, nothing is replayed from the other
/// one either: a journal that can't be read may delete entries of the snapshot.
#[expect(
    clippy::future_not_send,
    reason = "the future is `Send` exactly when the callbacks are; the caller chooses them and awaits in place"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn restore_zone(
    dir: &Path,
    mut on_put: impl FnMut(String, StoredEntry) -> bool,
    mut on_delete: impl FnMut(String),
) -> RestoreStats {
    let mut stats = RestoreStats::default();
    // The journal is newer than the snapshot, so it is replayed second, and a
    // stop in it supersedes one in the snapshot.
    let files = [
        (
            ReplayedFile::Snapshot,
            read_file(dir, ReplayedFile::Snapshot).await,
        ),
        (
            ReplayedFile::Journal,
            read_file(dir, ReplayedFile::Journal).await,
        ),
    ];
    if files.iter().any(|(_, data)| {
        data.as_ref()
            .is_ok_and(|data| FileContents::new(data) == FileContents::OtherFormat)
    }) {
        stats.stopped = Some(RestoreStop::OtherFormat);
        return stats;
    }
    for (file, data) in files {
        let replayed = data.and_then(|data| match FileContents::new(&data) {
            FileContents::Records(records) => {
                replay_records(records, file, &mut on_put, &mut on_delete, &mut stats)
            }
            FileContents::Truncated => Err(file.truncated()),
            FileContents::OtherFormat => Err(RestoreStop::OtherFormat),
        });
        if let Err(stop) = replayed {
            stats.stopped = Some(stop);
        }
    }
    stats.skipped = stats.records - stats.puts - stats.deletes;
    stats
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CompactionStats {
    /// Entries written into the snapshot.
    pub entries: u64,
}

/// Open the journal to append to it. A journal that doesn't start with the
/// current marker is replaced, because records after another marker would not
/// be read.
fn open_journal(path: &Path) -> io::Result<File> {
    if starts_with_marker(path)? {
        OpenOptions::new().append(true).open(path)
    } else {
        create_journal(path)
    }
}

fn starts_with_marker(path: &Path) -> io::Result<bool> {
    let mut start = [0; FORMAT_MARKER.len()];
    match File::open(path).and_then(|mut file| file.read_exact(&mut start)) {
        Ok(()) => Ok(&start == FORMAT_MARKER),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::UnexpectedEof
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// Create the journal, or empty it, with owner-only permissions on Unix.
fn create_journal(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(FORMAT_MARKER)?;
    Ok(file)
}

/// Create a directory and its missing parents, owner-only on Unix. An existing
/// directory keeps the permissions its operator gave it.
fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Create a new file with owner-only permissions on Unix. A leftover file is
/// removed first, because opening it would keep its own permissions.
fn create_private_file(path: &Path) -> io::Result<File> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Fsync a directory so a rename within it is durable. Only Unix can open one
/// as a file.
fn sync_dir(path: &Path) -> io::Result<()> {
    if cfg!(unix) {
        File::open(path)?.sync_all()?;
    }
    Ok(())
}

/// Registry of per-zone persistence states plus the writer task. One
/// instance lives for the whole process (the module loader), surviving
/// config reloads.
pub struct PersistManager {
    /// By directory, which is different for each zone. Labels are not.
    zones: Mutex<HashMap<PathBuf, Arc<ZonePersistState>>>,
    /// Held while records or snapshots are written. Two writers of a zone could change
    /// the order of its records, or end before the other one is done.
    writing: Mutex<()>,
    wake: Arc<Notify>,
    stop: Arc<AtomicBool>,
    task: OnceLock<tokio::task::JoinHandle<()>>,
    /// Configured event sinks for persistence log events. Swapped on config
    /// reload so events follow the latest observability configuration.
    events: Mutex<Arc<CompositeEventSink>>,
}

fn flush_or_disable(zone: &ZonePersistState) {
    if let Err(error) = zone.flush_all_sync() {
        zone.on_flush_error(&error);
    }
}

impl PersistManager {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            zones: Mutex::new(HashMap::new()),
            writing: Mutex::new(()),
            wake: Arc::new(Notify::new()),
            stop: Arc::new(AtomicBool::new(false)),
            task: OnceLock::new(),
            events: Mutex::new(Arc::new(CompositeEventSink::new(Vec::new()))),
        })
    }

    /// Replace the configured event sink handle, e.g. after a config reload
    /// rebuilt the sinks. Log events are emitted into the latest handle.
    pub fn attach_events(&self, events: Arc<CompositeEventSink>) {
        *self.events.lock() = events;
    }

    pub(crate) fn emit_log(
        &self,
        level: LogLevel,
        message: String,
        summary: &'static str,
        attributes: Vec<(&'static str, LogAttributeValue)>,
    ) {
        let events = Arc::clone(&self.events.lock());
        events.emit(Event::Log(LogEvent {
            level,
            message,
            summary: Cow::Borrowed(summary),
            target: LOG_TARGET,
            attributes,
            trace_context: None,
        }));
    }

    pub(crate) fn emit_metric(
        &self,
        name: &'static str,
        zone_label: String,
        measurement: Measurement,
        unit: Option<&'static str>,
        description: &'static str,
    ) {
        let events = Arc::clone(&self.events.lock());
        events.emit(Event::Metric(MetricEvent {
            name,
            attributes: vec![(
                "ferric.cache.zone",
                MetricAttributeValue::String(zone_label),
            )],
            measurement,
            unit,
            description: Some(description),
            trace_context: None,
        }));
    }

    /// Get or create the persistence state for `dir`. Idempotent: the same
    /// directory always maps to the same state for the process lifetime.
    pub fn register_zone(
        self: &Arc<Self>,
        label: String,
        dir: PathBuf,
        include_private: bool,
        persist_interval: Duration,
    ) -> Arc<ZonePersistState> {
        let state = match self.zones.lock().entry(dir) {
            std::collections::hash_map::Entry::Occupied(existing) => {
                return Arc::clone(existing.get());
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                let state = Arc::new(ZonePersistState::new(
                    label,
                    slot.key().clone(),
                    include_private,
                    persist_interval,
                    DEFAULT_QUEUE_CAPACITY,
                    self.wake.clone(),
                    Some(Arc::downgrade(self)),
                ));
                slot.insert(Arc::clone(&state));
                state
            }
        };
        self.wake.notify_one();
        state
    }

    /// Writes the waiting changes of a zone to disk and forgets the zone.
    pub(crate) fn release_zone(&self, zone: &ZonePersistState) {
        self.zones.lock().remove(zone.dir());
        let _writing = self.writing.lock();
        flush_or_disable(zone);
    }

    /// Idempotently spawn the writer task on `handle`, and have the changes that it
    /// leaves written at the end of the server. The module start hook runs on every
    /// config reload, so this must be safe to call repeatedly.
    pub fn start_on(self: &Arc<Self>, handle: &tokio::runtime::Handle) {
        let _ = self.task.get_or_init(|| {
            let manager = Arc::clone(self);
            // Requests go on for a while after the shutdown has begun, so only the end of the
            // server is late enough.
            ferric_core::shutdown::before_exit(move || manager.flush_all());
            let manager = Arc::clone(self);
            handle.spawn(async move { manager.run().await })
        });
    }

    /// Spawn the writer task on the current tokio handle. Call this from
    /// inside the secondary runtime (e.g. wrapped in `Runtime::block_on`).
    pub fn start(self: &Arc<Self>) {
        let handle = tokio::runtime::Handle::current();
        self.start_on(&handle);
    }

    /// Ask the writer task to exit after a final flush. Used by tests.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.wake.notify_one();
    }

    /// Flush every zone and sync its journal. Blocks until done.
    pub fn flush_all(&self) {
        let _writing = self.writing.lock();
        let zones: Vec<Arc<ZonePersistState>> = self.zones.lock().values().cloned().collect();
        for zone in zones {
            flush_or_disable(&zone);
        }
    }

    fn drain_due(&self) {
        let _writing = self.writing.lock();
        let zones: Vec<Arc<ZonePersistState>> = self.zones.lock().values().cloned().collect();
        for zone in zones {
            if zone.flush_due()
                && let Err(error) = zone.flush()
            {
                zone.on_flush_error(&error);
            }
        }
    }

    fn maybe_compact_all(&self) {
        let _writing = self.writing.lock();
        let zones: Vec<Arc<ZonePersistState>> = self.zones.lock().values().cloned().collect();
        for zone in zones {
            // The end of the server waits for `writing` to write the last changes.
            match zone.maybe_compact(&is_shutdown_requested) {
                Ok(true) => {
                    self.emit_log(
                        LogLevel::Debug,
                        format!(
                            "cache persistence: compacted zone `{}` snapshot",
                            zone.label()
                        ),
                        "Snapshot compaction completed",
                        vec![(
                            "ferric.cache.zone",
                            LogAttributeValue::String(zone.label().to_string()),
                        )],
                    );
                }
                Ok(false) => {}
                Err(error) => {
                    // The journal keeps working, so the zone is not disabled.
                    zone.emit_metric(
                        "ferric.cache.persistence_errors",
                        Measurement::Counter(UnsignedOrFloat::U64(1)),
                        Some(ERROR_UNIT),
                        "Cache persistence errors (journal flush or snapshot compaction failures).",
                    );
                    self.emit_log(
                        LogLevel::Warn,
                        format!(
                            "cache persistence: snapshot compaction failed for zone `{}`: {error}",
                            zone.label()
                        ),
                        "Snapshot compaction failed",
                        vec![(
                            "ferric.cache.zone",
                            LogAttributeValue::String(zone.label().to_string()),
                        )],
                    );
                }
            }
        }
    }

    /// Writer task body: flush due zones and compact due zones, then wait
    /// for a queued record or the poll interval.
    async fn run(self: Arc<Self>) {
        loop {
            if self.stop.load(Ordering::Relaxed) {
                self.flush_all();
                return;
            }
            self.drain_due();
            self.maybe_compact_all();
            tokio::select! {
                () = self.wake.notified() => {}
                () = tokio::time::sleep(WRITER_POLL_INTERVAL) => {}
            }
        }
    }
}
