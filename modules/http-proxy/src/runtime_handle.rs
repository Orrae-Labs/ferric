use std::sync::{Arc, OnceLock};

use ferric_core::runtime::Runtime;

use crate::types::dns_resolver::DnsResolver;

/// Global accessor for the secondary Tokio runtime handle.
///
/// Populated during `ReverseProxyModule::start()` by spawning a task
/// that captures `tokio::runtime::Handle::current()`.
/// Used for SRV record resolution via `hickory_resolver`.
static SECONDARY_RUNTIME_HANDLE: OnceLock<(
    tokio::runtime::Handle,
    parking_lot::RwLock<Arc<ferric_observability::CompositeEventSink>>,
)> = OnceLock::new();

/// Cache of Hickory DNS resolvers keyed by DNS server IP list.
///
/// Resolvers are reused across SRV lookups that share the same DNS server
/// configuration, avoiding repeated allocation of DNS client state and
/// connection pools. The key is a sorted `Vec<IpAddr>` so that different
/// orderings of the same servers share one resolver.
static RESOLVER_CACHE: OnceLock<
    parking_lot::RwLock<rustc_hash::FxHashMap<Vec<std::net::IpAddr>, Arc<DnsResolver>>>,
> = OnceLock::new();

/// Returns the secondary runtime handle if it has been captured.
///
/// Returns `None` if `Module::start()` has not been called yet.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn try_get_secondary_runtime_handle() -> Option<(
    tokio::runtime::Handle,
    Arc<ferric_observability::CompositeEventSink>,
)> {
    SECONDARY_RUNTIME_HANDLE
        .get()
        .map(|(h, s)| (h.clone(), s.read().clone()))
}

/// Returns the secondary runtime handle, initializing it if necessary.
///
/// The handle is captured during `Module::start()` by spawning a task
/// on the secondary runtime that calls `tokio::runtime::Handle::current()`.
///
/// # Errors
///
/// Returns an error when the secondary runtime drops the capture task
/// without running it (for example while it shuts down).
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn get_secondary_runtime_handle(
    runtime: &Runtime,
    sink: Arc<ferric_observability::CompositeEventSink>,
) -> Result<
    (
        tokio::runtime::Handle,
        Arc<ferric_observability::CompositeEventSink>,
    ),
    std::sync::mpsc::RecvError,
> {
    let (handle, current_sink) = if let Some(captured) = SECONDARY_RUNTIME_HANDLE.get() {
        captured
    } else {
        let (tx, rx) = std::sync::mpsc::channel();
        runtime.spawn_secondary_task(async move {
            // The receiver only goes away if the caller already gave up.
            let _receiver_gone = tx.send(tokio::runtime::Handle::current());
        });
        let handle = rx.recv()?;
        // If another caller stored a handle meanwhile, its value is kept.
        SECONDARY_RUNTIME_HANDLE
            .get_or_init(|| (handle, parking_lot::RwLock::new(Arc::clone(&sink))))
    };
    *current_sink.write() = Arc::clone(&sink);
    Ok((handle.clone(), sink))
}

/// Returns a cached Hickory resolver for the given DNS servers, creating one
/// if it doesn't exist yet.
///
/// # Errors
///
/// Returns an error if the DNS settings of the system cannot be used, or if
/// hickory cannot build a resolver.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn get_or_create_resolver(
    dns_servers: &[std::net::IpAddr],
) -> Result<Arc<DnsResolver>, hickory_resolver::net::NetError> {
    let mut key = dns_servers.to_vec();
    key.sort();

    // Fast path: check cache with read lock
    if let Some(cache) = RESOLVER_CACHE.get()
        && let Some(resolver) = cache.read().get(&key)
    {
        return Ok(Arc::clone(resolver));
    }

    // Slow path: build resolver and insert into cache
    let resolver = Arc::new(DnsResolver::new(dns_servers)?);

    // Another thread may have cached a resolver for this key meanwhile.
    let cache = RESOLVER_CACHE.get_or_init(Default::default);
    Ok(Arc::clone(cache.write().entry(key).or_insert(resolver)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: one list of DNS servers has one resolver, also when several
    // threads ask for it at once.
    #[test]
    fn concurrent_callers_share_the_cached_resolver() {
        const THREADS: usize = 8;
        for host in 1..=50 {
            let servers = [std::net::IpAddr::from([192, 0, 2, host])];
            let start = std::sync::Barrier::new(THREADS);
            let resolvers: Vec<_> = std::thread::scope(|scope| {
                let callers: Vec<_> = (0..THREADS)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            get_or_create_resolver(&servers).unwrap()
                        })
                    })
                    .collect();
                callers
                    .into_iter()
                    .map(|caller| caller.join().unwrap())
                    .collect()
            });
            let cached = get_or_create_resolver(&servers).unwrap();
            assert_eq!(resolvers.len(), THREADS);
            assert!(
                resolvers
                    .iter()
                    .all(|resolver| Arc::ptr_eq(resolver, &cached))
            );
        }
    }
}
