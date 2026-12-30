//! The stop of the server, configuration reloads, and the work that watches for them.
//!
//! # The stop of the server
//!
//! [`request_shutdown`] begins it. Everything that lets clients in watches
//! [`shutdown_requested`] and ends at once. What still serves a client holds a
//! [`ClientWork`], and the server waits for all of them. If that takes too long,
//! or if somebody requests the stop once more, [`client_work_aborted`] resolves, and
//! what is left breaks off. Then the hooks of [`before_exit`] run.
//!
//! # Reloads
//!
//! A task that belongs to one configuration takes [`CONFIGURATION_TOKEN`] while
//! that configuration loads, and ends when the token is cancelled.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TaskTrackerToken;

use crate::listeners::close_early_listeners;

/// Cancelled once the server has to stop. It is never replaced, so a task that
/// looks at it late still sees the stop.
static SHUTDOWN_TOKEN: LazyLock<CancellationToken> = LazyLock::new(CancellationToken::new);

/// Cancelled when a stop may not wait for anything any more.
static HURRY_TOKEN: LazyLock<CancellationToken> = LazyLock::new(CancellationToken::new);

/// Cancelled when the work for clients has to break off, at the latest with
/// [`HURRY_TOKEN`].
static ABORT_TOKEN: LazyLock<CancellationToken> = LazyLock::new(|| HURRY_TOKEN.child_token());

/// Whether [`ABORT_TOKEN`] is cancelled. Connections ask at every write, and the token has a lock.
static IS_ABORTED: AtomicBool = AtomicBool::new(false);

static CLIENT_WORK: LazyLock<TaskTracker> = LazyLock::new(TaskTracker::new);

/// The first request to stop.
static STOP_REQUEST: OnceLock<StopRequest> = OnceLock::new();

struct StopRequest {
    time: StopTime,
    at: Instant,
}

/// How long the work for clients may go on after a stop is requested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopTime {
    /// As long as the configuration says.
    Configured,
    /// At most this long, because the system ends the process soon after.
    AtMost(Duration),
}

/// What a request to stop the server did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownRequest {
    /// The stop has begun.
    Begun,
    /// The server was stopping already, and now it does not wait any more.
    Hurried,
}

/// Stops the server. The first request lets the work for clients end by itself, and
/// any further one breaks it off.
pub fn request_shutdown(time: StopTime) -> ShutdownRequest {
    let request = StopRequest {
        time,
        at: Instant::now(),
    };
    if STOP_REQUEST.set(request).is_ok() {
        SHUTDOWN_TOKEN.cancel();
        ShutdownRequest::Begun
    } else {
        IS_ABORTED.store(true, Ordering::Release);
        HURRY_TOKEN.cancel();
        ShutdownRequest::Hurried
    }
}

/// How long the work for clients may go on after the request to stop, if the configuration
/// allows `configured`.
#[must_use]
pub fn drain_time(configured: Duration) -> Duration {
    match STOP_REQUEST.get().map(|request| request.time) {
        Some(StopTime::AtMost(limit)) => configured.min(limit),
        Some(StopTime::Configured) | None => configured,
    }
}

/// How long ago the first request to stop was, or zero if there was none.
#[must_use]
pub fn time_since_request() -> Duration {
    STOP_REQUEST
        .get()
        .map_or(Duration::ZERO, |request| request.at.elapsed())
}

#[must_use]
pub fn is_shutdown_requested() -> bool {
    SHUTDOWN_TOKEN.is_cancelled()
}

/// Resolves once the server has to stop, also if that was requested before.
pub async fn shutdown_requested() {
    SHUTDOWN_TOKEN.cancelled().await;
}

/// Something that serves a client, or lets clients in. The end of the server waits
/// for it until this is dropped.
#[must_use]
pub struct ClientWork {
    _token: TaskTrackerToken,
}

impl ClientWork {
    /// Take it before the task starts that does the work.
    pub fn begin() -> Self {
        Self {
            _token: CLIENT_WORK.token(),
        }
    }
}

/// Resolves once there is no [`ClientWork`] left. Only the end of the server calls
/// this.
pub async fn client_work_finished() {
    CLIENT_WORK.close();
    CLIENT_WORK.wait().await;
}

/// Makes the work for clients break off. Only the end of the server calls this.
pub fn abort_client_work() {
    IS_ABORTED.store(true, Ordering::Release);
    ABORT_TOKEN.cancel();
}

/// Whether the work for clients has to break off. This is cheap enough for every write.
#[must_use]
pub fn is_client_work_aborted() -> bool {
    IS_ABORTED.load(Ordering::Acquire)
}

/// Resolves once the work for clients has to break off. A client may not take what
/// it got until then for all there is.
pub async fn client_work_aborted() {
    ABORT_TOKEN.cancelled().await;
}

/// Resolves once the end of the server may not wait for anything any more.
pub async fn hurry_requested() {
    HURRY_TOKEN.cancelled().await;
}

/// Whether the end of the server may not wait for anything any more.
#[must_use]
pub fn is_hurry_requested() -> bool {
    HURRY_TOKEN.is_cancelled()
}

/// Global token for requesting a configuration reload.
///
/// Cancelling it asks the server to load the configuration again. The server
/// can still refuse the new configuration, so work that belongs to the
/// configuration in use has to watch [`CONFIGURATION_TOKEN`] instead.
pub static RELOAD_TOKEN: LazyLock<ArcSwap<CancellationToken>> =
    LazyLock::new(|| ArcSwap::from_pointee(CancellationToken::new()));

/// Asks the server to load the configuration again. Requests that come before the
/// server has read the configuration count as one. A server that stops ignores them.
pub fn request_reload() {
    RELOAD_TOKEN.swap(Arc::default()).cancel();
}

/// Token of the configuration that is being loaded, or else of the one in use.
///
/// Take it while the configuration loads, in a provider, in
/// [`ModuleLoader::register_modules`](crate::loader::ModuleLoader::register_modules)
/// or in [`Module::start`](crate::Module::start). It is cancelled once another
/// configuration has replaced that one, or if the server refuses it. A refused
/// reload does not cancel the token of the configuration that stays in use.
pub static CONFIGURATION_TOKEN: LazyLock<ArcSwap<CancellationToken>> =
    LazyLock::new(|| ArcSwap::from_pointee(CancellationToken::new()));

/// A configuration that is being loaded, with its own [`CONFIGURATION_TOKEN`].
///
/// Dropping it without [`accept`](Self::accept) refuses the configuration.
#[must_use]
pub struct ConfigurationLoad {
    /// The token of the configuration that is in use so far.
    previous: Option<Arc<CancellationToken>>,
}

impl ConfigurationLoad {
    /// Publishes a new [`CONFIGURATION_TOKEN`] for the configuration to load.
    pub fn begin() -> Self {
        close_early_listeners();
        Self {
            previous: Some(CONFIGURATION_TOKEN.swap(Arc::default())),
        }
    }

    /// Stops the work of the previous configuration.
    pub fn accept(mut self) {
        if let Some(previous) = self.previous.take() {
            previous.cancel();
        }
    }
}

impl Drop for ConfigurationLoad {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            CONFIGURATION_TOKEN.swap(previous).cancel();
            close_early_listeners();
        }
    }
}

/// A value that every configuration sets anew, for work that goes on when
/// another configuration replaces the one it was started with.
pub struct PerConfiguration<T> {
    /// The oldest one belongs to the configuration in use.
    values: parking_lot::Mutex<Vec<(Arc<CancellationToken>, T)>>,
}

impl<T: Clone> PerConfiguration<T> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            values: parking_lot::Mutex::new(Vec::new()),
        }
    }

    /// Sets the value for the configuration that is being loaded. It has no
    /// effect before Ferric uses this configuration, nor if Ferric refuses it.
    pub fn set(&self, value: T) {
        let token = CONFIGURATION_TOKEN.load_full();
        let mut values = self.values.lock();
        forget_ended(&mut values);
        match values.last_mut() {
            Some((last, last_value)) if Arc::ptr_eq(last, &token) => *last_value = value,
            Some(_) | None => values.push((token, value)),
        }
    }

    /// The value of the configuration in use, with its [`CONFIGURATION_TOKEN`].
    #[must_use]
    pub fn get(&self) -> Option<(Arc<CancellationToken>, T)> {
        let mut values = self.values.lock();
        forget_ended(&mut values);
        values.first().cloned()
    }
}

impl<T: Clone> Default for PerConfiguration<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Drops the values of replaced and refused configurations. With no other value
/// they stay, so that there is always one after the first.
fn forget_ended<T>(values: &mut Vec<(Arc<CancellationToken>, T)>) {
    if values.iter().any(|(token, _)| !token.is_cancelled()) {
        values.retain(|(token, _)| !token.is_cancelled());
    }
}

/// Global state for coordinating configuration reload events.
///
/// Contains the current reload token and a [`ReloadState`] that tracks
/// whether a reload is in progress and what its outcome was.
pub static RELOAD_STATE: LazyLock<ArcSwap<(CancellationToken, ReloadState)>> =
    LazyLock::new(|| ArcSwap::from_pointee((CancellationToken::new(), ReloadState::default())));

/// State for a single configuration reload operation.
///
/// Tracks whether the reload has finished and whether it produced an error.
/// The [`get_state`](Self::get_state) method returns a future that resolves
/// when the reload completes.
#[derive(Clone)]
pub struct ReloadState {
    reload_finished_token: CancellationToken,
    reload_error: Arc<parking_lot::RwLock<Option<String>>>,
}

impl Default for ReloadState {
    fn default() -> Self {
        Self {
            reload_finished_token: CancellationToken::new(),
            reload_error: Arc::new(parking_lot::RwLock::new(None)),
        }
    }
}

impl ReloadState {
    /// Mark the reload as finished, optionally recording an error.
    ///
    /// Cancels the internal token, which resolves any pending
    /// [`get_state`](Self::get_state) calls.
    pub fn set_state(&self, error: Option<String>) {
        *self.reload_error.write() = error;
        self.reload_finished_token.cancel();
    }

    /// Wait for the reload to finish and return its outcome.
    ///
    /// Returns `None` on success or `Some(error_message)` on failure.
    pub async fn get_state(&self) -> Option<String> {
        self.reload_finished_token.cancelled().await;
        self.reload_error.read().clone()
    }
}

/// Work that has to be complete before the process ends.
type ExitHook = Box<dyn FnOnce() + Send>;

static EXIT_HOOKS: parking_lot::Mutex<Vec<ExitHook>> = parking_lot::Mutex::new(Vec::new());

/// How long the hooks of [`before_exit`] may take in total.
const EXIT_HOOKS_TIMEOUT: Duration = Duration::from_millis(3500);
/// The same if the system ends the process soon, see [`StopTime::AtMost`].
const LIMITED_EXIT_HOOKS_TIMEOUT: Duration = Duration::from_millis(2500);
/// How long they may take once the stop has to hurry, from then on.
const HURRIED_EXIT_HOOKS_TIMEOUT: Duration = Duration::from_millis(500);
/// How often a wait for the hooks looks whether it has to hurry.
const HURRY_CHECK_INTERVAL: Duration = Duration::from_millis(20);

/// Runs `hook` when the server shuts down, before the process ends.
///
/// The process ends without dropping what other threads still use, so work that must not be left
/// out belongs here. All hooks run at the same time, each on its own thread. The end of the server
/// waits for them, but only for a few seconds, and hardly at all if [`is_hurry_requested`].
pub fn before_exit(hook: impl FnOnce() + Send + 'static) {
    EXIT_HOOKS.lock().push(Box::new(hook));
}

/// Runs the hooks of [`before_exit`]. Only the end of the server calls this. If it runs them
/// already, this waits for the end of that.
pub fn run_exit_hooks() {
    static RUNNING: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
    let _running = RUNNING.lock();
    let hooks = std::mem::take(&mut *EXIT_HOOKS.lock());
    let start = Instant::now();
    // Every hook holds a sender until it ends.
    let (sender, ended) = channel::<()>();
    for hook in hooks {
        let sender = sender.clone();
        let thread = std::thread::Builder::new()
            .name("Exit hook".to_owned())
            .spawn(move || {
                hook();
                drop(sender);
            });
        if let Err(error) = thread {
            crate::log_error!("Cannot run a task before the end of the server: {error}");
        }
    }
    drop(sender);
    let mut hurried_at = None;
    loop {
        match ended.recv_timeout(HURRY_CHECK_INTERVAL) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        // A hook needs some time after it sees the hurry, for example to kill a program.
        if hurried_at.is_none() && is_hurry_requested() {
            hurried_at = Some(Instant::now());
        }
        let limit = match STOP_REQUEST.get().map(|request| request.time) {
            Some(StopTime::AtMost(_)) => LIMITED_EXIT_HOOKS_TIMEOUT,
            Some(StopTime::Configured) | None => EXIT_HOOKS_TIMEOUT,
        };
        if start.elapsed() >= limit
            || hurried_at.is_some_and(|at| at.elapsed() >= HURRIED_EXIT_HOOKS_TIMEOUT)
        {
            crate::log_warn!("Some tasks did not end in time before the end of the server");
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::TcpListener;

    use super::*;
    use crate::listeners::{bind_early, is_held, listen_when_released};

    /// Taken by each test that loads configurations, since they share the global token.
    static LOADS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    // Requirement: a new address is bound before Ferric uses the configuration, and a refused
    // configuration leaves no socket.
    #[tokio::test]
    async fn an_early_listener_lives_as_long_as_its_configuration() {
        let _loads = LOADS.lock().await;
        // Another test may have used a free port for Ferric a moment ago.
        let other_program = std::iter::repeat_with(|| TcpListener::bind("127.0.0.1:0").unwrap())
            .find(|listener| !is_held(listener.local_addr().unwrap().port()))
            .unwrap();
        let address = other_program.local_addr().unwrap();

        let refused = ConfigurationLoad::begin();
        let error = bind_early(address).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::AddrInUse);
        drop(other_program);
        bind_early(address).unwrap();
        assert!(TcpListener::bind(address).is_err());
        drop(refused);
        drop(TcpListener::bind(address).unwrap());

        let load = ConfigurationLoad::begin();
        let token = CONFIGURATION_TOKEN.load_full();
        bind_early(address).unwrap();
        load.accept();
        let listener = listen_when_released(address, &token)
            .await
            .unwrap()
            .unwrap();
        let client = tokio::net::TcpStream::connect(address);
        let (accepted, connected) = tokio::join!(listener.accept(), client);
        assert_eq!(
            accepted.unwrap().1,
            connected.unwrap().local_addr().unwrap()
        );
    }

    #[test]
    fn only_a_replaced_or_refused_configuration_is_cancelled() {
        let _loads = LOADS.blocking_lock();
        let load = || (ConfigurationLoad::begin(), CONFIGURATION_TOKEN.load_full());
        let (first_load, first) = load();
        first_load.accept();
        assert!(!first.is_cancelled());

        let (refused_load, refused) = load();
        drop(refused_load);
        assert!(refused.is_cancelled());
        assert!(!first.is_cancelled());
        assert!(Arc::ptr_eq(&first, &CONFIGURATION_TOKEN.load()));

        let (second_load, second) = load();
        assert!(!first.is_cancelled());
        second_load.accept();
        assert!(first.is_cancelled());
        assert!(!second.is_cancelled());

        let per_configuration = PerConfiguration::new();
        let value = || per_configuration.get().map(|(_, value)| value);
        assert_eq!(value(), None);
        per_configuration.set("second");
        let (refused_load, _) = load();
        per_configuration.set("refused");
        assert_eq!(value(), Some("second"));
        drop(refused_load);
        assert_eq!(value(), Some("second"));
        let (third_load, third) = load();
        per_configuration.set("overwritten");
        per_configuration.set("third");
        assert_eq!(value(), Some("second"));
        third_load.accept();
        assert_eq!(value(), Some("third"));
        assert!(Arc::ptr_eq(&third, &per_configuration.get().unwrap().0));
    }
}
