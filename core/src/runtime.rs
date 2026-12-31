//! Multi-threaded async runtime supporting both `io_uring` and traditional async I/O.
//!
//! The runtime uses a dual-model design:
//!
//! - **Primary tasks** run on dedicated per-CPU threads via
//!   [zincio](https://crates.io/crates/zincio) with optional `io_uring`
//!   on Linux. These are used for high-throughput I/O work (listeners,
//!   connection loops).
//! - **Secondary tasks** run on a standard tokio multi-threaded executor.
//!   These are used for background work that does not need dedicated CPU
//!   threads (metrics aggregation, certificate renewal, etc.).
//!
//! # Usage
//!
//! ```ignore
//! use ferric_core::runtime::Runtime;
//!
//! let mut runtime = Runtime::new(&Default::default())?;
//!
//! // Spawn a primary task (runs once per CPU thread)
//! runtime.spawn_primary_task(move || {
//!     Box::pin(async move {
//!         // ... high-throughput I/O ...
//!     })
//! });
//!
//! // Spawn a secondary task (runs on tokio)
//! runtime.spawn_secondary_task(async {
//!     // ... background work ...
//! });
//! ```

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use zincio::blocking::DefaultBlockingThreadPool;

use crate::log_warn;

static CPU_AFFINITY_WARNING_LOGGED: std::sync::Once = std::sync::Once::new();

/// A task factory sent to one or more primary threads; each receiving thread
/// calls it once.
type PrimaryTaskFactory =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()>>> + Send + Sync + 'static>;

/// Manages async task execution across primary and secondary runtimes.
///
/// The primary runtime spawns one thread per CPU core (pinned via
/// `core_affinity`). Each thread runs a zincio executor with optional
/// `io_uring` on Linux. The secondary runtime is a standard tokio
/// multi-threaded executor.
///
/// Modules receive a `&mut Runtime` in
/// [`Module::start`](crate::Module::start) and use it to spawn tasks.
///
/// Dropping it cancels the tasks, and waits until its threads have ended.
/// [`shutdown`](Self::shutdown) does not wait for a task that blocks its thread.
pub struct Runtime {
    primary: PrimaryThreads,
    secondary: tokio::runtime::Runtime,
}

/// The primary threads. Dropping this ends them.
struct PrimaryThreads {
    task_channels: Vec<tokio::sync::mpsc::UnboundedSender<PrimaryTaskFactory>>,
    handles: Vec<std::thread::JoinHandle<()>>,
}

/// How often [`Runtime::shutdown`] looks whether the primary threads have ended.
const THREAD_CHECK_INTERVAL: Duration = Duration::from_millis(5);

impl PrimaryThreads {
    /// Cancels the tasks and waits for the threads until `deadline`. A thread whose
    /// task does not yield is left behind.
    fn end(mut self, deadline: Instant) {
        self.task_channels.clear();
        while Instant::now() < deadline && self.handles.iter().any(|handle| !handle.is_finished()) {
            std::thread::sleep(THREAD_CHECK_INTERVAL);
        }
        let busy = self
            .handles
            .extract_if(.., |handle| !handle.is_finished())
            .count();
        if busy > 0 {
            log_warn!("{busy} primary threads were still busy at the end of the server");
        }
    }
}

/// Cores to pin primary threads to, after applying the `cpu_affinity`
/// filter. `None` means "do not pin".
fn resolve_core_ids(cpu_affinity: Option<&[usize]>) -> Option<Vec<core_affinity::CoreId>> {
    let mut core_ids = core_affinity::get_core_ids();
    let Some(cpu_affinity) = cpu_affinity else {
        return core_ids;
    };
    let Some(available) = core_ids.as_mut() else {
        CPU_AFFINITY_WARNING_LOGGED.call_once(|| {
            log_warn!(
                "Cannot determine CPU cores for primary threads; \
                falling back to all available cores"
            );
        });
        return None;
    };
    available.retain(|core_id| cpu_affinity.contains(&core_id.id));
    if available.is_empty() {
        CPU_AFFINITY_WARNING_LOGGED.call_once(|| {
            log_warn!(
                "No CPU cores available for primary threads after applying \
                 cpu_affinity filter; falling back to all available cores"
            );
        });
        core_ids = core_affinity::get_core_ids();
    } else if available.len() < cpu_affinity.len() {
        CPU_AFFINITY_WARNING_LOGGED.call_once(|| {
            log_warn!(
                "Some CPU cores specified in cpu_affinity are not available; \
                 falling back to available cores"
            );
        });
    }
    core_ids
}

/// Which driver a primary thread asks for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PrimaryDriver {
    /// `io_uring`, or epoll if it does not initialize.
    IoUring,
    Epoll,
}

/// Builds the zincio runtime for one primary thread.
fn build_primary_runtime(
    #[cfg_attr(
        not(target_os = "linux"),
        expect(unused_variables, reason = "io_uring exists only on Linux")
    )]
    driver: PrimaryDriver,
) -> Result<zincio::Runtime, std::io::Error> {
    let rt_builder = zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .blocking_pool(Box::new(BlockingThreadPool));

    #[cfg(target_os = "linux")]
    let rt_builder = match driver {
        PrimaryDriver::IoUring => rt_builder,
        PrimaryDriver::Epoll => rt_builder.driver(zincio::DriverKind::Mio),
    };
    rt_builder.build()
}

/// A primary thread whose runtime is up.
struct StartedPrimaryThread {
    channel: tokio::sync::mpsc::UnboundedSender<PrimaryTaskFactory>,
    handle: std::thread::JoinHandle<()>,
    /// Whether the runtime came up with completion-based I/O.
    runs_on_io_uring: bool,
}

/// Starts one primary thread and returns the channel that feeds it tasks.
///
/// Waits until the thread runs its runtime, so a build failure is
/// returned here instead of leaving a thread that never runs tasks.
fn spawn_primary_thread(
    core_id: Option<core_affinity::CoreId>,
    driver: PrimaryDriver,
) -> Result<StartedPrimaryThread, std::io::Error> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<PrimaryTaskFactory>();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<bool, std::io::Error>>(1);
    let handle = std::thread::Builder::new()
        .name("Primary runtime".to_string())
        .spawn(move || {
            if let Some(core_id) = core_id {
                core_affinity::set_for_current(core_id);
            }
            let rt = match build_primary_runtime(driver) {
                Ok(rt) => rt,
                Err(error) => {
                    let _caller_already_gone = ready_tx.send(Err(error));
                    return;
                }
            };
            rt.block_on(async move {
                // Only a task of the runtime can ask which driver it has.
                let runs_on_io_uring = zincio::util::supports_completion();
                let _caller_already_gone = ready_tx.send(Ok(runs_on_io_uring));
                while let Some(task_factory) = rx.recv().await {
                    zincio::spawn_detached((task_factory.as_ref())());
                }
            });
        })?;
    let runs_on_io_uring = ready_rx.recv().map_err(|_| {
        std::io::Error::other("primary runtime thread exited before reporting readiness")
    })??;
    Ok(StartedPrimaryThread {
        channel: tx,
        handle,
        runs_on_io_uring,
    })
}

impl Runtime {
    /// Create a new runtime with primary threads equal to available parallelism.
    ///
    /// # Arguments
    ///
    /// * `settings` -- Runtime configuration (e.g. whether to enable `io_uring`).
    ///
    /// # Errors
    ///
    /// Returns `std::io::Error` if a primary thread cannot be spawned or cannot
    /// build its runtime, or if the secondary tokio runtime fails to build.
    pub fn new(settings: &RuntimeSettings) -> Result<Self, std::io::Error> {
        // Spawn multiple threads (with pinning to each CPU core) to run primary tasks
        let core_ids = resolve_core_ids(settings.cpu_affinity.as_deref());
        let available_parallelism = core_ids.as_ref().map_or_else(
            || std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
            Vec::len,
        );

        let io_uring_supported = zincio::util::supports_io_uring();
        let driver = if settings.io_uring_enabled && io_uring_supported {
            PrimaryDriver::IoUring
        } else {
            PrimaryDriver::Epoll
        };
        let primary_threads = (0..available_parallelism)
            .map(|i| {
                let core_id = core_ids
                    .as_ref()
                    .and_then(|ids| ids.get(i % ids.len()).copied());
                spawn_primary_thread(core_id, driver)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let io_uring_enabled = driver == PrimaryDriver::IoUring
            && primary_threads.iter().all(|thread| thread.runs_on_io_uring);
        if driver == PrimaryDriver::IoUring && !io_uring_enabled {
            log_warn!(
                "io_uring is supported on this system, but failed \
                 to initialize; at least one primary thread falls back to epoll"
            );
        }
        {
            let mut runtime_metrics = crate::admin::ADMIN_METRICS.runtime_metrics.write();
            runtime_metrics.primary_threads = available_parallelism;
            runtime_metrics.io_uring_supported = io_uring_supported;
            runtime_metrics.io_uring_enabled = io_uring_enabled;
        }

        let (task_channels, handles) = primary_threads
            .into_iter()
            .map(|thread| (thread.channel, thread.handle))
            .unzip();
        Ok(Self {
            primary: PrimaryThreads {
                task_channels,
                handles,
            },
            secondary: tokio::runtime::Builder::new_multi_thread()
                .thread_name("Secondary runtime".to_string())
                .worker_threads((available_parallelism / 2).max(1))
                .enable_all()
                .build()?,
        })
    }

    /// Spawn a task factory to all primary threads.
    ///
    /// The factory is called once per primary thread (one per CPU core),
    /// allowing thread-local initialization. The returned future runs on the
    /// zincio executor with optional `io_uring`.
    ///
    /// Use this for high-throughput I/O work such as TCP accept loops.
    ///
    /// # Arguments
    ///
    /// * `task_factory` -- A closure that returns a pinned future. Called
    ///   once per primary thread.
    pub fn spawn_primary_task<F>(&mut self, task_factory: F)
    where
        F: Fn() -> Pin<Box<dyn Future<Output = ()>>> + Send + Sync + 'static,
    {
        let task_factory: PrimaryTaskFactory = Arc::new(task_factory);
        for channel in &self.primary.task_channels {
            // A send fails only if that primary thread has exited.
            let _thread_exited = channel.send(task_factory.clone());
        }
    }

    /// Number of primary (per-CPU) threads backing this runtime.
    #[inline]
    pub fn primary_thread_count(&self) -> usize {
        self.primary.task_channels.len()
    }

    /// The primary threads in index order, for pinning a distinct task (such
    /// as one of several QUIC endpoints) to each of them.
    pub fn primary_threads(&self) -> impl ExactSizeIterator<Item = PrimaryThread<'_>> {
        self.primary
            .task_channels
            .iter()
            .enumerate()
            .map(|(index, channel)| PrimaryThread { index, channel })
    }

    /// Spawn a task on the secondary (tokio) runtime.
    ///
    /// Use this for background work that does not need dedicated CPU threads:
    /// metrics collection, certificate renewal, log processing, etc.
    pub fn spawn_secondary_task<F>(&self, task: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.secondary.spawn(task);
    }

    /// Block the current thread and execute a future to completion.
    ///
    /// Delegates to the secondary (tokio) runtime. Useful for synchronous
    /// initialization code that needs to await a future.
    pub fn block_on<F>(&self, task: F) -> F::Output
    where
        F: Future + 'static,
    {
        self.secondary.block_on(task)
    }

    /// Cancels all tasks, and waits at most `timeout` for the threads to end. Tasks
    /// that block their thread for longer are left behind, so the process has to
    /// end after this.
    pub fn shutdown(self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        self.primary.end(deadline);
        self.secondary
            .shutdown_timeout(deadline.saturating_duration_since(Instant::now()));
    }
}

impl Drop for PrimaryThreads {
    fn drop(&mut self) {
        // A primary thread ends once it has no channel left.
        self.task_channels.clear();
        for handle in self.handles.drain(..) {
            if handle.join().is_err() {
                log_warn!("A primary thread had ended early, because a task on it panicked");
            }
        }
    }
}

/// One primary thread of a [`Runtime`], from [`Runtime::primary_threads`].
///
/// It can only be obtained for a thread that exists, so a task spawned
/// through it always has a thread to run on.
#[derive(Clone, Copy)]
pub struct PrimaryThread<'a> {
    index: usize,
    channel: &'a tokio::sync::mpsc::UnboundedSender<PrimaryTaskFactory>,
}

impl PrimaryThread<'_> {
    /// Position of this thread among the primary threads, from zero.
    #[inline]
    #[must_use]
    pub const fn index(&self) -> usize {
        self.index
    }

    /// Spawn a task factory on this primary thread only.
    ///
    /// Unlike [`Runtime::spawn_primary_task`], the factory runs exactly once,
    /// on this thread.
    pub fn spawn<F>(&self, task_factory: F)
    where
        F: Fn() -> Pin<Box<dyn Future<Output = ()>>> + Send + Sync + 'static,
    {
        // A send fails only if that primary thread has exited.
        let _thread_exited = self.channel.send(Arc::new(task_factory));
    }
}

/// Settings for the Ferric runtime.
#[non_exhaustive]
pub struct RuntimeSettings {
    /// Whether to enable `io_uring` on primary threads (if the kernel
    /// supports it). If initialization fails, Ferric falls back to `epoll`
    /// and logs a warning. Default: enabled.
    pub io_uring_enabled: bool,
    /// Optional CPU core identifiers to pin primary threads to.
    /// If not set, Ferric uses all available cores. Default: not set.
    pub cpu_affinity: Option<Vec<usize>>,
}

impl Default for RuntimeSettings {
    fn default() -> Self {
        Self {
            io_uring_enabled: true,
            cpu_affinity: None,
        }
    }
}

// FIXME: Runtime owns every primary zincio runtime, so it should own this
// pool and hand each primary thread an Arc of it. As a static the pool is a
// second owner and is never dropped, even after the Runtime is.
static GLOBAL_BLOCKING_POOL: LazyLock<DefaultBlockingThreadPool> =
    LazyLock::new(|| DefaultBlockingThreadPool::with_max_threads(1536));

/// Forwards each primary runtime's blocking tasks to the one shared pool.
struct BlockingThreadPool;

impl zincio::blocking::BlockingThreadPool for BlockingThreadPool {
    #[inline]
    fn spawn(&self, task: Box<dyn FnOnce() + Send + 'static>) {
        GLOBAL_BLOCKING_POOL.spawn(task);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: docs/configuration/server/core-directives.md, `GET /runtime`:
    // `io_uring_supported` tells about the system, whatever the configuration
    // says, and `io_uring_runtime_enabled` about the primary threads.
    #[test]
    fn io_uring_support_does_not_depend_on_the_configuration() {
        let supported = zincio::util::supports_io_uring();
        for io_uring_enabled in [false, true] {
            let _runtime = Runtime::new(&RuntimeSettings {
                io_uring_enabled,
                ..RuntimeSettings::default()
            })
            .unwrap();
            let (reported, enabled) = {
                let metrics = crate::admin::ADMIN_METRICS.runtime_metrics.read();
                (metrics.io_uring_supported, metrics.io_uring_enabled)
            };
            assert_eq!(reported, supported);
            assert!(!enabled || io_uring_enabled);
        }
    }

    // Requirement: once a runtime is dropped, none of its primary tasks runs, also
    // if a task has panicked.
    #[test]
    fn dropping_the_runtime_ends_the_primary_threads() {
        let mut runtime = Runtime::new(&RuntimeSettings::default()).unwrap();
        let held = Arc::new(());
        let held_by_tasks = Arc::clone(&held);
        runtime.spawn_primary_task(move || {
            let held = Arc::clone(&held_by_tasks);
            Box::pin(async move {
                std::future::pending::<()>().await;
                drop(held);
            })
        });
        runtime
            .primary_threads()
            .next()
            .unwrap()
            .spawn(|| Box::pin(async { panic!("expected by the test") }));
        drop(runtime);
        assert_eq!(Arc::strong_count(&held), 1);
    }

    // Requirement: the end of the server drops all tasks, such as one with a child process that
    // ends with it, but does not wait for one that blocks its thread.
    #[test]
    fn a_shutdown_drops_tasks_and_leaves_blocked_threads() {
        let runtime = Runtime::new(&RuntimeSettings::default()).unwrap();
        let held = Arc::new(());
        let held_by_task = Arc::clone(&held);
        runtime.spawn_secondary_task(async move {
            std::future::pending::<()>().await;
            drop(held_by_task);
        });
        let (unblock, blocked) = std::sync::mpsc::channel::<()>();
        let (is_blocked, wait_until_blocked) = std::sync::mpsc::channel();
        runtime.block_on(async move {
            tokio::task::spawn_blocking(move || {
                is_blocked.send(()).unwrap();
                let _unblocked = blocked.recv();
            });
        });
        wait_until_blocked.recv().unwrap();
        runtime.shutdown(Duration::from_millis(200));
        assert_eq!(Arc::strong_count(&held), 1);
        drop(unblock);
    }

    #[test]
    fn a_task_spawned_on_each_primary_thread_runs_once_per_thread() {
        // Requirement: primary_threads yields every primary thread once, in
        // index order, and a task spawned on one runs exactly once.
        let runtime = Runtime::new(&RuntimeSettings::default()).unwrap();
        let (ran_tx, ran_rx) = std::sync::mpsc::channel();
        for primary_thread in runtime.primary_threads() {
            let index = primary_thread.index();
            let ran_tx = ran_tx.clone();
            primary_thread.spawn(move || {
                let ran_tx = ran_tx.clone();
                Box::pin(async move {
                    ran_tx.send(index).unwrap();
                })
            });
        }
        drop(ran_tx);
        let mut ran: Vec<usize> = ran_rx.iter().collect();
        ran.sort_unstable();
        assert_eq!(ran, (0..runtime.primary_thread_count()).collect::<Vec<_>>());
    }
}
