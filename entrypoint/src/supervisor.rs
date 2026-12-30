//! What the server tells the program that has started it.

use std::time::Duration;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) trait Supervisor: Send + Sync {
    /// The server serves clients, for the first time or again after a reload. If the new
    /// configuration does not work or not in full, `reload_error` says why.
    fn ready(&self, reload_error: Option<&str>);

    /// The server loads its configuration again.
    fn reloading(&self);

    /// The server ends within about `limit`. This can come more than once.
    fn stopping(&self, limit: Duration);
}

/// Nobody wants to know.
impl Supervisor for () {
    fn ready(&self, _reload_error: Option<&str>) {}

    fn reloading(&self) {}

    fn stopping(&self, _limit: Duration) {}
}
