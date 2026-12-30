//! Configuration sources that are files.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use notify::RecursiveMode;
use notify_debouncer_full::{DebounceEventResult, Debouncer, NoCache, new_debouncer_opt};
use tokio::sync::mpsc;

use super::adapter::{ConfigurationSource, ConfigurationWatcher};

type WatchError = Box<dyn std::error::Error + Send + Sync>;

/// How long to collect changes before they count as one.
const DEBOUNCE_TIME: Duration = Duration::from_millis(100);

/// A file that a configuration was read from, as it was then.
#[derive(Clone, Debug)]
pub struct ConfigurationFile {
    path: PathBuf,
    /// `None` if the system does not tell.
    modified: Option<SystemTime>,
}

impl ConfigurationFile {
    /// Reads the text of a file.
    ///
    /// # Errors
    ///
    /// Returns the error of opening or reading the file.
    pub fn read(path: PathBuf) -> std::io::Result<(Self, String)> {
        let file = std::fs::File::open(&path)?;
        // Asked before the text is read, so that an edit in between counts as a change.
        let modified = file.metadata()?.modified().ok();
        let text = std::io::read_to_string(file)?;
        Ok((Self { path, modified }, text))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub const fn modified(&self) -> Option<SystemTime> {
        self.modified
    }

    /// Whether the file has another modification time than when it was read. A file
    /// that is gone or cannot be reached has changed.
    #[must_use]
    pub fn has_changed(&self) -> bool {
        std::fs::metadata(&self.path)
            .map_or(true, |metadata| metadata.modified().ok() != self.modified)
    }
}

/// What the include patterns of a configuration match.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IncludedPaths {
    pub files: BTreeSet<PathBuf>,
    /// The directories in which a new entry can match.
    pub directories: BTreeSet<PathBuf>,
}

/// Finds what the include patterns match at the moment.
type FindIncludedPaths = Box<dyn Fn() -> Result<IncludedPaths, Box<dyn std::error::Error>> + Send>;

/// The files of a configuration, for a watcher.
pub struct FileSource {
    files: Vec<ConfigurationFile>,
    included: IncludedPaths,
    find_included: FindIncludedPaths,
}

impl FileSource {
    #[must_use]
    pub fn new(files: Vec<ConfigurationFile>) -> Self {
        Self {
            files,
            included: IncludedPaths::default(),
            find_included: Box::new(|| Ok(IncludedPaths::default())),
        }
    }

    /// Also watches for files that begin or cease to match an include pattern.
    ///
    /// `included` is what the patterns matched when the configuration was read, and
    /// `find_included` finds it again.
    #[must_use]
    pub fn with_includes(
        mut self,
        included: IncludedPaths,
        find_included: impl Fn() -> Result<IncludedPaths, Box<dyn std::error::Error>> + Send + 'static,
    ) -> Self {
        self.included = included;
        self.find_included = Box::new(find_included);
        self
    }

    /// Whether other files match the include patterns now.
    fn includes_changed(&self) -> bool {
        // The reload reports an error.
        (self.find_included)().map_or(true, |included| included != self.included)
    }

    fn has_changed(&self) -> bool {
        self.files.iter().any(ConfigurationFile::has_changed) || self.includes_changed()
    }
}

impl ConfigurationSource for FileSource {
    fn watch(self: Box<Self>) -> Result<Box<dyn ConfigurationWatcher>, Box<dyn std::error::Error>> {
        // A watch on a file ends when an editor replaces the file, so watch the directories.
        let directories: BTreeSet<PathBuf> = self
            .files
            .iter()
            .filter_map(|file| file.path.parent())
            .map(Path::to_path_buf)
            .chain(self.included.directories.iter().cloned())
            .collect();
        let source = std::sync::Arc::new(parking_lot::Mutex::new(*self));

        let (sender, changes) = mpsc::channel(32);
        let mut debouncer = new_debouncer_opt(
            // The events of this default leave out reading.
            notify_debouncer_full::Config::default().with_timeout(DEBOUNCE_TIME),
            {
                let source = std::sync::Arc::clone(&source);
                let sender = sender.clone();
                move |events: DebounceEventResult| {
                    let change = match events {
                        Ok(events) => {
                            let source = source.lock();
                            let is_loaded =
                                |path: &PathBuf| source.files.iter().any(|file| file.path == *path);
                            let concerns_files = events.iter().any(|event| {
                                event.need_rescan() || event.paths.iter().any(is_loaded)
                            });
                            if !concerns_files && !source.includes_changed() {
                                return;
                            }
                            drop(source);
                            Ok(())
                        }
                        Err(errors) => Err(errors
                            .into_iter()
                            .next()
                            .map_or_else(|| "Unknown watcher error".into(), WatchError::from)),
                    };
                    let _watcher_dropped = sender.blocking_send(change);
                }
            },
            NoCache,
        )?;
        for directory in directories {
            debouncer.watch(&directory, RecursiveMode::NonRecursive)?;
        }
        // A change between the reading and the watching has no event.
        if source.lock().has_changed() {
            sender.try_send(Ok(()))?;
        }

        Ok(Box::new(FileWatcher {
            _debouncer: debouncer,
            changes,
        }))
    }
}

struct FileWatcher {
    _debouncer: Debouncer<notify::RecommendedWatcher, NoCache>,
    changes: mpsc::Receiver<Result<(), WatchError>>,
}

#[async_trait]
impl ConfigurationWatcher for FileWatcher {
    async fn watch(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        match self.changes.recv().await {
            Some(Ok(())) => Ok(()),
            Some(Err(error)) => Err(error),
            None => Err("Watcher channel closed".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Longer than the debouncing, also on a busy system.
    const QUIET: Duration = Duration::from_secs(1);
    const TIMEOUT: Duration = Duration::from_secs(20);

    struct Fixture {
        file: PathBuf,
        dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let file = std::fs::canonicalize(dir.path())
                .unwrap()
                .join("ferric.conf");
            std::fs::write(&file, "old").unwrap();
            Self { file, dir }
        }

        fn load(&self) -> ConfigurationFile {
            ConfigurationFile::read(self.file.clone()).unwrap().0
        }
    }

    async fn sees_change(watcher: &mut dyn ConfigurationWatcher) -> bool {
        tokio::time::timeout(TIMEOUT, watcher.watch())
            .await
            .is_ok_and(|change| change.is_ok())
    }

    // Requirement: docs/configuration/fundamentals/syntax.md, "Hot reload": a change of a
    // configuration file reloads it. Reading it, or another file next to it, does not.
    #[tokio::test]
    async fn only_changes_of_the_configuration_are_seen() {
        let fixture = Fixture::new();
        let mut watcher = Box::new(FileSource::new(vec![fixture.load()]))
            .watch()
            .unwrap();
        std::fs::read(&fixture.file).unwrap();
        std::fs::write(fixture.dir.path().join("other.conf"), "").unwrap();
        assert!(
            tokio::time::timeout(QUIET, watcher.watch()).await.is_err(),
            "a change without an edit"
        );

        std::fs::write(&fixture.file, "new").unwrap();
        assert!(sees_change(watcher.as_mut()).await);
    }

    // Requirement: the watching goes on after an editor has replaced the file, as the
    // configuration can have an error that the next edit corrects.
    #[tokio::test]
    async fn a_replaced_file_is_still_watched() {
        let fixture = Fixture::new();
        let mut watcher = Box::new(FileSource::new(vec![fixture.load()]))
            .watch()
            .unwrap();
        let new_file = fixture.dir.path().join("ferric.conf.new");
        std::fs::write(&new_file, "with an error").unwrap();
        std::fs::rename(&new_file, &fixture.file).unwrap();
        assert!(sees_change(watcher.as_mut()).await);
        while tokio::time::timeout(QUIET, watcher.watch()).await.is_ok() {}

        std::fs::write(&fixture.file, "corrected").unwrap();
        assert!(sees_change(watcher.as_mut()).await);
    }

    // Requirement: an edit between the reading of a file and the start of the watching is
    // not lost.
    #[tokio::test]
    async fn an_edit_before_the_watching_is_seen() {
        let fixture = Fixture::new();
        let source = FileSource::new(vec![fixture.load()]);
        set_modified(&fixture.file, SystemTime::UNIX_EPOCH);
        let mut watcher = Box::new(source).watch().unwrap();
        assert!(sees_change(watcher.as_mut()).await);
    }

    fn set_modified(path: &Path, time: SystemTime) {
        std::fs::File::options()
            .append(true)
            .open(path)
            .unwrap()
            .set_modified(time)
            .unwrap();
    }

    // Requirement: a file has changed if its modification time is another one, also an
    // older one, and if it is gone.
    #[test]
    fn a_missing_file_has_changed() {
        let fixture = Fixture::new();
        let file = fixture.load();
        assert!(!file.has_changed());
        set_modified(&fixture.file, SystemTime::UNIX_EPOCH);
        assert!(file.has_changed());

        let file = fixture.load();
        assert!(!file.has_changed());
        std::fs::remove_file(&fixture.file).unwrap();
        assert!(file.has_changed());
    }
}
