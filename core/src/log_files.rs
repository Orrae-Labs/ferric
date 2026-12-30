//! Requests to open the log files again, after another program has moved them.

use std::sync::LazyLock;

use tokio::sync::watch;

static REOPEN_REQUESTS: LazyLock<watch::Sender<()>> = LazyLock::new(|| watch::Sender::new(()));

/// Asks everything that writes log files to open them again at their paths.
pub fn request_reopen() {
    REOPEN_REQUESTS.send_replace(());
}

/// Tells of each request that comes from now on. Several of them can count as one.
#[must_use]
pub fn reopen_requests() -> watch::Receiver<()> {
    REOPEN_REQUESTS.subscribe()
}
