//! HTTP client and connection pooling for `FastCGI`.

use std::collections::HashMap;
use std::sync::Arc;

use cegla_fcgi::client::{AfterRequest, SendRequest, handshake};
use parking_lot::Mutex;
use tokio::sync::Semaphore;

use crate::util::ConnectedSocket;
use crate::{ConnpoolItem, ProxyBody};

#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ClientError {
    /// The backend refused the connection or could not be reached; answered with a 503.
    ServiceUnavailable(std::io::Error),
    InvalidUrl(http::uri::InvalidUri),
    MissingHost,
    MissingPort,
    UnsupportedScheme,
    Connect(std::io::Error),
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ServiceUnavailable(err) | Self::Connect(err) => Some(err),
            Self::InvalidUrl(err) => Some(err),
            Self::MissingHost | Self::MissingPort | Self::UnsupportedScheme => None,
        }
    }
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ServiceUnavailable(err) => write!(f, "Service unavailable: {err}"),
            Self::InvalidUrl(err) => write!(f, "{err}"),
            Self::MissingHost => f.write_str("The FastCGI URL doesn't include the host"),
            Self::MissingPort => f.write_str("The FastCGI URL doesn't include the port"),
            Self::UnsupportedScheme => f.write_str("Only TCP and Unix socket URLs are supported."),
            Self::Connect(err) => write!(f, "{err}"),
        }
    }
}

#[expect(
    clippy::future_not_send,
    reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
)]
async fn establish_connection(
    url: &str,
    keepalive: bool,
) -> Result<SendRequest<ProxyBody>, ClientError> {
    let backend_uri = url.parse::<http::Uri>().map_err(ClientError::InvalidUrl)?;
    let scheme_str = backend_uri.scheme_str();

    let connect_result = match scheme_str {
        Some("tcp") => {
            let host = backend_uri.host().ok_or(ClientError::MissingHost)?;
            let port = backend_uri.port_u16().ok_or(ClientError::MissingPort)?;

            let addr = format!("{host}:{port}");

            ConnectedSocket::connect_tcp(&addr).await
        }
        Some("unix") => {
            let path = backend_uri.path();
            ConnectedSocket::connect_unix(path).await
        }
        _ => return Err(ClientError::UnsupportedScheme),
    };

    let connected_socket = match connect_result {
        Ok(socket) => socket,
        Err(err) if is_service_unavailable(&err) => {
            return Err(ClientError::ServiceUnavailable(err));
        }
        Err(err) => return Err(ClientError::Connect(err)),
    };

    let after_request = if keepalive {
        AfterRequest::KeepOpen
    } else {
        AfterRequest::Close
    };
    let (sender, connection) = handshake(connected_socket, after_request);
    zincio::spawn_detached(connection.run());
    Ok(sender)
}

/// Returns whether a connect error means the backend is down, which is answered with a 503.
fn is_service_unavailable(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NotFound
            | std::io::ErrorKind::HostUnreachable
    )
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
    url: &str,
    keep_alive: bool,
) -> Result<(), ClientError> {
    *item.inner_mut() = Some(establish_connection(url, keep_alive).await?);
    Ok(())
}

/// The connections of one configuration, with its limits.
struct FcgiPool {
    connections: connpool::Pool<String, SendRequest<ProxyBody>>,
    local_limit_indices: Mutex<HashMap<String, usize>>,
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

    /// The pool's index of the limit for a backend, not the limit itself. The first limit
    /// given for a URL counts, also for requests that have none.
    fn local_limit_index(&self, url: &str, limit: Option<usize>) -> Option<usize> {
        let mut indices = self.local_limit_indices.lock();
        if let Some(index) = indices.get(url) {
            return Some(*index);
        }
        let index = self
            .connections
            .set_local_limit(limit?.min(Semaphore::MAX_PERMITS));
        indices.insert(url.to_string(), index);
        drop(indices);
        Some(index)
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
    #[expect(
        clippy::future_not_send,
        reason = "zincio sockets belong to one thread-per-core runtime and never move between threads"
    )]
    pub(crate) async fn get_connection(
        &self,
        url: &str,
        keep_alive: bool,
        local_limit: Option<usize>,
    ) -> Result<TakenConnection, ClientError> {
        let pool = Arc::clone(&self.pool.lock());
        let local_limit_index = pool.local_limit_index(url, local_limit);
        let mut item = pool
            .connections
            .pull_with_wait_local_limit(url.to_string(), local_limit_index)
            .await;
        if item.inner().as_ref().is_some_and(SendRequest::is_idle) {
            return Ok(TakenConnection::Reused(item));
        }

        reconnect(&mut item, url, keep_alive).await?;
        Ok(TakenConnection::New(item))
    }
}

#[cfg(test)]
mod tests {
    use super::{ClientError, FcgiPool};

    #[test]
    fn first_limit_for_a_url_wins_and_none_only_looks_up() {
        let pool = FcgiPool::new(Some(16));
        assert_eq!(pool.local_limit_index("tcp://a:1/", None), None);
        let first = pool.local_limit_index("tcp://a:1/", Some(2));
        assert!(first.is_some());
        assert_eq!(pool.local_limit_index("tcp://a:1/", Some(5)), first);
        assert_eq!(pool.local_limit_index("tcp://a:1/", None), first);
        assert_ne!(pool.local_limit_index("tcp://b:1/", Some(2)), first);
        assert!(
            pool.local_limit_index("tcp://c:1/", Some(usize::MAX))
                .is_some()
        );
    }

    #[test]
    fn url_errors_keep_their_messages() {
        assert_eq!(
            ClientError::MissingHost.to_string(),
            "The FastCGI URL doesn't include the host"
        );
        assert_eq!(
            ClientError::MissingPort.to_string(),
            "The FastCGI URL doesn't include the port"
        );
        assert_eq!(
            ClientError::UnsupportedScheme.to_string(),
            "Only TCP and Unix socket URLs are supported."
        );
    }

    #[test]
    fn io_errors_show_only_the_io_message() {
        let connect = ClientError::Connect(std::io::Error::other("connect failed"));
        assert_eq!(connect.to_string(), "connect failed");
    }
}
