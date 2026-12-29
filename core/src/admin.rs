//! Shared admin metrics types for the admin API.
//!
//! Provides atomic counters and RwLock-protected structs for tracking
//! server metrics. The data plane (TCP listener, request handler) updates
//! these counters, and the control plane (admin API handlers) reads them.
//!
//! # Thread safety
//!
//! All fields use lock-free atomics or [`parking_lot::RwLock`] for safe
//! concurrent access from multiple threads.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Instant, SystemTime};

use crate::config::adapter::ConfigurationMetadata;

/// Metrics for the configuration reload process.
#[non_exhaustive]
pub struct ReloadMetrics {
    /// Timestamp of the last reload attempt.
    pub last_reload_time: SystemTime,
    /// Error message from the last failed reload, if any.
    pub last_reload_error: Option<String>,
    /// Monotonically increasing generation counter for reloads.
    pub active_generation: u64,
}

impl Default for ReloadMetrics {
    #[inline]
    fn default() -> Self {
        Self {
            last_reload_time: SystemTime::now(),
            last_reload_error: None,
            active_generation: 0,
        }
    }
}

/// What became of `io_uring` on the primary threads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IoUringState {
    /// No primary thread has started yet.
    #[default]
    NotStarted,
    /// Configuration leaves `io_uring` off.
    DisabledByConfig,
    /// Configuration enables `io_uring`, but the kernel does not support it.
    Unsupported,
    /// Configuration enables `io_uring` and the kernel supports it, but no
    /// primary thread's runtime has reported whether it came up on it.
    Attempting,
    /// The kernel supports `io_uring`, but the primary thread's runtime came
    /// up without it and fell back to epoll.
    InitFailed,
    /// The primary threads run on `io_uring`.
    Enabled,
}

impl IoUringState {
    /// True when configuration enables `io_uring` and the kernel supports
    /// it, whether or not initialization then succeeded.
    // FIXME: the admin API and metrics report this as `io_uring_supported`,
    // so a kernel that supports io_uring reads as unsupported whenever
    // configuration disables it.
    #[inline]
    #[must_use]
    pub const fn was_attempted(self) -> bool {
        match self {
            Self::NotStarted | Self::DisabledByConfig | Self::Unsupported => false,
            Self::Attempting | Self::InitFailed | Self::Enabled => true,
        }
    }

    /// The state once a primary thread is about to build a runtime that
    /// tries `io_uring`. A state another primary thread already reported is
    /// kept.
    #[inline]
    #[must_use]
    pub const fn attempt_started(self) -> Self {
        match self {
            Self::NotStarted => Self::Attempting,
            Self::DisabledByConfig
            | Self::Unsupported
            | Self::Attempting
            | Self::InitFailed
            | Self::Enabled => self,
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        match self {
            Self::NotStarted
            | Self::DisabledByConfig
            | Self::Unsupported
            | Self::Attempting
            | Self::InitFailed => false,
            Self::Enabled => true,
        }
    }
}

/// Metrics for the runtime.
#[derive(Default)]
#[non_exhaustive]
pub struct RuntimeMetrics {
    /// Number of primary (per-CPU) threads.
    pub primary_threads: usize,
    pub io_uring: IoUringState,
}

/// Global metrics store for admin API endpoints.
///
/// Counters are updated from the data plane (TCP listener and request
/// handler) and read by the control plane (admin API axum handlers).
///
/// Access the singleton via [`ADMIN_METRICS`].
#[non_exhaustive]
pub struct AdminMetrics {
    /// Server start time, used to compute uptime.
    pub start_time: Instant,
    /// Currently active TCP connections (incremented on accept, decremented on close).
    pub connections_active: AtomicU64,
    /// Total HTTP requests served across all HTTP servers.
    pub requests_total: AtomicU64,
    /// Total configuration reloads performed.
    pub reloads: AtomicU64,
    /// Total number of observability events dropped by non-blocking sinks.
    pub observability_events_dropped: AtomicU64,
    /// Approximate current number of enqueued observability events across sinks.
    pub observability_event_queue_len: AtomicU64,
    /// Metrics related to configuration reloads.
    pub reload_metrics: parking_lot::RwLock<ReloadMetrics>,
    /// Metrics related to runtime (thread count, `io_uring` status).
    pub runtime_metrics: parking_lot::RwLock<RuntimeMetrics>,
    /// The last successfully loaded configuration, written once per load.
    /// `None` until the first load.
    loaded_configuration: parking_lot::RwLock<Option<Arc<LoadedConfiguration>>>,
    /// Whether configuration drift hints are enabled.
    pub config_drift_hints_enabled: AtomicBool,
}

impl AdminMetrics {
    /// Create a new metrics instance with the current time as start.
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self {
            start_time: Instant::now(),
            connections_active: AtomicU64::new(0),
            requests_total: AtomicU64::new(0),
            reloads: AtomicU64::new(0),
            observability_events_dropped: AtomicU64::new(0),
            observability_event_queue_len: AtomicU64::new(0),
            reload_metrics: parking_lot::RwLock::new(ReloadMetrics::default()),
            runtime_metrics: parking_lot::RwLock::new(RuntimeMetrics::default()),
            loaded_configuration: parking_lot::RwLock::new(None),
            config_drift_hints_enabled: AtomicBool::new(false),
        }
    }

    /// The last successfully loaded configuration, or `None` before the
    /// first load.
    #[inline]
    #[must_use]
    pub fn loaded_configuration(&self) -> Option<Arc<LoadedConfiguration>> {
        self.loaded_configuration.read().clone()
    }

    /// Replace the loaded configuration's hash, mtime and files in one write. The new one has
    /// not drifted.
    #[inline]
    pub fn set_loaded_configuration(&self, metadata: ConfigurationMetadata) {
        *self.loaded_configuration.write() = Some(Arc::new(LoadedConfiguration {
            metadata,
            has_drifted: AtomicBool::new(false),
        }));
    }

    /// Whether the last check found that the files of the loaded configuration have changed.
    #[inline]
    #[must_use]
    pub fn has_config_drift(&self) -> bool {
        self.loaded_configuration
            .read()
            .as_ref()
            .is_some_and(|loaded| loaded.has_drifted.load(Ordering::Relaxed))
    }
}

impl Default for AdminMetrics {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Global singleton for admin metrics.
pub static ADMIN_METRICS: LazyLock<AdminMetrics> = LazyLock::new(AdminMetrics::new);

/// A configuration that was loaded, and whether its files have changed since.
///
/// The state belongs to this load, so a check that is still running when a reload replaces the
/// configuration does not change the state of the new one.
pub struct LoadedConfiguration {
    pub metadata: ConfigurationMetadata,
    has_drifted: AtomicBool,
}

impl LoadedConfiguration {
    /// Compares the modification times of the files with the recorded one, and returns whether a
    /// file has changed. [`AdminMetrics::has_config_drift`] tells the result as well.
    #[must_use]
    pub fn check_drift(&self) -> bool {
        let has_drifted = has_config_drift(&self.metadata);
        self.has_drifted.store(has_drifted, Ordering::Relaxed);
        has_drifted
    }
}

fn has_config_drift(metadata: &ConfigurationMetadata) -> bool {
    let mut latest_mtime = std::time::UNIX_EPOCH;
    for file_path in &metadata.config_files {
        if let Ok(m) = std::fs::metadata(file_path)
            && let Ok(mtime) = m.modified()
            && mtime > latest_mtime
        {
            latest_mtime = mtime;
        }
    }
    latest_mtime != metadata.config_mtime
}

#[cfg(test)]
mod tests {
    use super::IoUringState;

    #[test]
    fn io_uring_counts_as_enabled_only_when_running() {
        // Requirement: `io_uring_runtime_enabled` is true only when the
        // primary threads actually run on io_uring.
        for (state, enabled) in [
            (IoUringState::NotStarted, false),
            (IoUringState::DisabledByConfig, false),
            (IoUringState::Unsupported, false),
            (IoUringState::Attempting, false),
            (IoUringState::InitFailed, false),
            (IoUringState::Enabled, true),
        ] {
            assert_eq!(state.is_enabled(), enabled, "{state:?}");
        }
    }

    #[test]
    fn io_uring_reads_as_supported_once_an_attempt_starts() {
        // Requirement: `io_uring_supported` turns true when a primary thread
        // starts building an io_uring runtime, before that runtime reports,
        // and an outcome another thread already reported is not lost.
        assert!(!IoUringState::NotStarted.was_attempted());
        let started = IoUringState::NotStarted.attempt_started();
        assert_eq!(started, IoUringState::Attempting);
        assert!(started.was_attempted());
        assert!(!started.is_enabled());
        for reported in [IoUringState::InitFailed, IoUringState::Enabled] {
            assert_eq!(reported.attempt_started(), reported);
        }
    }
}
