//! HTTP client and connection pooling for `FastCGI`.

use std::collections::HashMap;
use std::io::Error;
use std::sync::Arc;

use cegla_fcgi::client::{AfterRequest, SendRequest, handshake};
use ferric_http::cgi::BackendAddress;
use parking_lot::Mutex;
use tokio::sync::Semaphore;

use crate::util::ConnectedSocket;
use crate::{ConnpoolItem, ProxyBody};

/// # Errors
///
/// Returns an error when the application does not accept the connection.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn establish_connection(
    address: &BackendAddress,
    keepalive: bool,
) -> Result<SendRequest<ProxyBody>, Error> {
    let socket = ConnectedSocket::connect(address).await?;
    let after_request = if keepalive {
        AfterRequest::KeepOpen
    } else {
        AfterRequest::Close
    };
    let (sender, connection) = handshake(socket, after_request);
    zincio::spawn_detached(connection.run());
    Ok(sender)
}

/// A connection for a request.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum TakenConnection {
    New(ConnpoolItem),
    /// The application may close it at any time, because it had no request for a while.
    Reused(ConnpoolItem),
}

/// Replaces the connection of a pool item by a new one.
///
/// # Errors
///
/// Returns an error when the application does not accept the connection.
#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn reconnect(
    item: &mut ConnpoolItem,
    address: &BackendAddress,
    keep_alive: bool,
) -> Result<(), Error> {
    *item.inner_mut() = Some(establish_connection(address, keep_alive).await?);
    Ok(())
}

/// The connections of one configuration, with its limits.
struct FcgiPool {
    connections: connpool::Pool<String, SendRequest<ProxyBody>>,
    /// The pool's index of each limit for a backend.
    local_limit_indices: Mutex<HashMap<(String, usize), usize>>,
}

impl FcgiPool {
    /// `None` means no limit for all backends together.
    fn new(global_limit: Option<usize>) -> Self {
        Self {
            connections: global_limit.map_or_else(connpool::Pool::new_unbounded, |limit| {
                connpool::Pool::new(limit.min(Semaphore::MAX_PERMITS))
            }),
            local_limit_indices: Mutex::default(),
        }
    }

    /// The pool's index of `limit` for the backend, not the limit itself. All directives with the
    /// same backend and limit share it.
    fn local_limit_index(&self, url: &str, limit: usize) -> usize {
        let key = (url.to_string(), limit);
        let mut indices = self.local_limit_indices.lock();
        if let Some(index) = indices.get(&key) {
            return *index;
        }
        let index = self
            .connections
            .set_local_limit(limit.min(Semaphore::MAX_PERMITS));
        indices.insert(key, index);
        drop(indices);
        index
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FcgiClient {
    /// Replaced when a configuration is loaded, because the limits of a pool cannot change.
    pool: Mutex<Arc<FcgiPool>>,
}

impl FcgiClient {
    pub(crate) fn new(global_limit: Option<usize>) -> Self {
        Self {
            pool: Mutex::new(Arc::new(FcgiPool::new(global_limit))),
        }
    }

    /// Starts a new pool. Requests that use a connection of the old one keep it.
    pub(crate) fn set_global_limit(&self, global_limit: Option<usize>) {
        *self.pool.lock() = Arc::new(FcgiPool::new(global_limit));
    }

    /// Takes up to `max` connections for different backends, as many as are free.
    #[cfg(test)]
    pub(crate) fn take_connections(&self, max: usize) -> Vec<ConnpoolItem> {
        let pool = Arc::clone(&self.pool.lock());
        (0..max)
            .map_while(|index| {
                pool.connections
                    .try_pull(format!("tcp://backend-{index}:1/"))
            })
            .collect()
    }

    /// Takes a pooled connection for `url`, or opens one when the pool has none or only one that
    /// is closed or still busy with its last request. The returned item always holds a connection.
    ///
    /// # Errors
    ///
    /// Returns an error when the application does not accept the connection.
    #[expect(
        clippy::future_not_send,
        reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
    )]
    pub(crate) async fn get_connection(
        &self,
        url: &str,
        address: &BackendAddress,
        keep_alive: bool,
        local_limit: Option<usize>,
    ) -> Result<TakenConnection, Error> {
        let pool = Arc::clone(&self.pool.lock());
        let local_limit_index = local_limit.map(|limit| pool.local_limit_index(url, limit));
        let mut item = pool
            .connections
            .pull_with_wait_local_limit(url.to_string(), local_limit_index)
            .await;
        if item.inner().as_ref().is_some_and(SendRequest::is_idle) {
            return Ok(TakenConnection::Reused(item));
        }

        reconnect(&mut item, address, keep_alive).await?;
        Ok(TakenConnection::New(item))
    }
}

#[cfg(test)]
mod tests {
    use super::FcgiPool;

    // Requirement: each directive has its own `limit`, whichever comes first.
    #[test]
    fn different_limits_for_a_url_are_counted_apart() {
        let pool = FcgiPool::new(Some(16));
        let first = pool.local_limit_index("tcp://a:1/", 2);
        assert_eq!(pool.local_limit_index("tcp://a:1/", 2), first);
        assert_ne!(pool.local_limit_index("tcp://a:1/", 5), first);
        assert_ne!(pool.local_limit_index("tcp://b:1/", 2), first);
        // More than the semaphore can count.
        pool.local_limit_index("tcp://c:1/", usize::MAX);
    }
}
