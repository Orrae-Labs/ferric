//! Global shutdown and reload coordination tokens.
//!
//! This module provides application-wide cancellation tokens that async
//! tasks use to detect shutdown or configuration reload events.
//!
//! # Usage
//!
//! ```ignore
//! use ferric_core::shutdown::SHUTDOWN_TOKEN;
//!
//! // In a background task
//! let token = SHUTDOWN_TOKEN.load_full();
//! tokio::select! {
//!     _ = token.cancelled() => { /* shutdown requested */ }
//!     _ = do_work() => { /* ... */ }
//! }
//! ```
//!
//! # How it works
//!
//! When the server receives a shutdown signal, it calls
//! [`CancellationToken::cancel`] on the current token and swaps in a new
//! one via [`ArcSwap::swap`]). Tasks that cloned the old token see it
//! cancel; new tasks get the fresh token.
//!
//! A task that belongs to one configuration takes [`CONFIGURATION_TOKEN`] while
//! that configuration loads, and ends when the token is cancelled.

use std::sync::{Arc, LazyLock};

use arc_swap::ArcSwap;
use tokio_util::sync::CancellationToken;

use crate::listeners::close_early_listeners;

/// Global token for coordinating application shutdown.
///
/// Tasks clone this token and await [`CancellationToken::cancelled`] to be
/// notified when shutdown is requested. After cancellation, the server
/// swaps in a fresh token for the next startup cycle.
pub static SHUTDOWN_TOKEN: LazyLock<ArcSwap<CancellationToken>> =
    LazyLock::new(|| ArcSwap::from_pointee(CancellationToken::new()));

/// Global token for requesting a configuration reload.
///
/// Cancelling it asks the server to load the configuration again. The server
/// can still refuse the new configuration, so work that belongs to the
/// configuration in use has to watch [`CONFIGURATION_TOKEN`] instead.
pub static RELOAD_TOKEN: LazyLock<ArcSwap<CancellationToken>> =
    LazyLock::new(|| ArcSwap::from_pointee(CancellationToken::new()));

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

/// Runs `hook` when the server shuts down, before the process ends.
///
/// The process ends without dropping what other threads still use, so work that must not be left
/// out belongs here. The shutdown waits for the hook, so it has to return after a short time.
pub fn before_exit(hook: impl FnOnce() + Send + 'static) {
    EXIT_HOOKS.lock().push(Box::new(hook));
}

/// Runs the hooks of [`before_exit`]. Only the end of the server calls this.
pub fn run_exit_hooks() {
    let hooks = std::mem::take(&mut *EXIT_HOOKS.lock());
    for hook in hooks {
        hook();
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
