//! Global shutdown and reload coordination tokens.
//!
//! This module provides application-wide cancellation tokens that async
//! tasks use to detect shutdown or configuration reload events.
//!
//! # Usage
//!
//! ```ignore
//! use ferron_core::shutdown::SHUTDOWN_TOKEN;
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
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_replaced_or_refused_configuration_is_cancelled() {
        // One test for both cases, since they share the global token.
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
    }
}
