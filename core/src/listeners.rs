//! The ports that Ferric itself listens on.
//!
//! A reload binds the ports that are new before it applies anything, so that a
//! port that cannot be bound refuses the reload. A port can also move from one
//! module to another, for example from the admin API to an HTTP host. It is then
//! in use until the old listener ends, which is not an error. Every listener on
//! a TCP or UDP port holds a [`HeldPort`], so that this can be told apart from
//! another program on the port.
//!
//! A loader that listens with [`listen_when_released`] calls [`bind_early`] in
//! [`prepare_configuration`](crate::loader::ModuleLoader::prepare_configuration).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::num::NonZeroUsize;
use std::sync::LazyLock;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::config::validator::ConfigurationValidationError;

/// How long a port counts as held after its last listener has ended. With
/// `io_uring`, the kernel closes the socket a little later.
const RELEASE_GRACE: Duration = Duration::from_secs(1);
/// How long to wait for the old listener of a port to end.
const RELEASE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to wait before the next try to bind a port.
const RETRY_DELAY: Duration = Duration::from_millis(20);

/// The listeners on one port.
#[derive(Clone, Copy)]
enum Holders {
    Held(NonZeroUsize),
    Released { at: Instant },
}

impl Holders {
    const ONE: Self = Self::Held(NonZeroUsize::MIN);

    const fn add(&mut self) {
        *self = match *self {
            Self::Held(count) => Self::Held(count.saturating_add(1)),
            Self::Released { .. } => Self::ONE,
        };
    }

    fn remove(&mut self) {
        *self = match *self {
            Self::Held(count) => NonZeroUsize::new(count.get() - 1)
                .map_or_else(|| Self::Released { at: Instant::now() }, Self::Held),
            released @ Self::Released { .. } => released,
        };
    }

    fn is_held_or_in_grace(&self) -> bool {
        match self {
            Self::Held(_) => true,
            Self::Released { at } => at.elapsed() < RELEASE_GRACE,
        }
    }
}

/// An address that a module listens on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListenAddress {
    pub address: SocketAddr,
    /// What listens there, such as "the admin API".
    pub user: &'static str,
}

impl ListenAddress {
    /// Whether the system refuses the second of two sockets on these addresses. Port 0 is a
    /// free port each time.
    ///
    /// On Linux, an unspecified address covers every address of its family, and `[::]` those of
    /// IPv4 as well. Other systems allow a socket on one address next to such a socket.
    fn excludes(&self, other: &Self) -> bool {
        let covers = |wide: IpAddr, narrow: IpAddr| {
            wide.is_unspecified() && (wide.is_ipv6() || narrow.is_ipv4())
        };
        let (ip, other_ip) = (self.address.ip(), other.address.ip());
        self.address.port() != 0
            && self.address.port() == other.address.port()
            && (ip == other_ip
                || cfg!(target_os = "linux") && (covers(ip, other_ip) || covers(other_ip, ip)))
    }
}

/// Checks that every listener of a configuration can have its address. One user can name an
/// address several times.
///
/// # Errors
///
/// Returns an error that names the first two listeners that exclude each other.
pub fn check_addresses(addresses: &[ListenAddress]) -> Result<(), ConfigurationValidationError> {
    for (index, first) in addresses.iter().enumerate() {
        let mut others = addresses.iter().skip(index + 1);
        if let Some(second) = others.find(|second| *second != first && first.excludes(second)) {
            return Err(ConfigurationValidationError::from(format!(
                "{} on {} and {} on {} need the same port. Give one of them another port",
                first.user, first.address, second.user, second.address
            )));
        }
    }
    Ok(())
}

static HELD_PORTS: LazyLock<Mutex<HashMap<u16, Holders>>> = LazyLock::new(Mutex::default);

/// Locked while a port is bound and its [`HeldPort`] is created, so that no
/// module sees a port of Ferric in use without the mark.
static BINDING: Mutex<()> = Mutex::new(());

/// Marks a port as one that Ferric listens on, until it is dropped.
///
/// Drop it after the socket.
#[derive(Debug)]
pub struct HeldPort(u16);

impl HeldPort {
    #[must_use]
    pub fn new(port: u16) -> Self {
        HELD_PORTS
            .lock()
            .entry(port)
            .and_modify(Holders::add)
            .or_insert(Holders::ONE);
        Self(port)
    }
}

impl Drop for HeldPort {
    fn drop(&mut self) {
        if let Some(holders) = HELD_PORTS.lock().get_mut(&self.0) {
            holders.remove();
        }
    }
}

/// A listener that marks its port as held until its socket is closed.
#[derive(Debug)]
pub struct HeldListener {
    // Fields are dropped in this order.
    listener: tokio::net::TcpListener,
    _held_port: HeldPort,
}

impl HeldListener {
    /// # Errors
    ///
    /// Returns the error of accepting a connection.
    pub async fn accept(&self) -> io::Result<(tokio::net::TcpStream, SocketAddr)> {
        self.listener.accept().await
    }
}

/// Whether Ferric listens on `port`, or did a moment ago.
pub(crate) fn is_held(port: u16) -> bool {
    let ports = HELD_PORTS.lock();
    ports.get(&port).is_some_and(Holders::is_held_or_in_grace)
}

/// Runs `bind` for `port`, and returns `None` if another listener of Ferric
/// has the port. Use [`bind_when_released`] once that one was told to end.
/// `bind` creates the [`HeldPort`] as well.
///
/// # Errors
///
/// Returns the error of `bind`, for example because another program has the
/// port.
pub fn try_bind<T>(port: u16, bind: impl FnOnce() -> io::Result<T>) -> io::Result<Option<T>> {
    let _binding = BINDING.lock();
    // Asked first, since the port could be released right after `bind` failed.
    let held = is_held(port);
    match bind() {
        Err(error) if held && error.kind() == io::ErrorKind::AddrInUse => Ok(None),
        bound => bound.map(Some),
    }
}

/// Runs `bind` for `port` until the previous listener of Ferric on that port has
/// ended, for at most 5 seconds.
///
/// # Errors
///
/// Returns the error of `bind`.
pub async fn bind_when_released<T>(
    port: u16,
    mut bind: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    let deadline = Instant::now() + RELEASE_TIMEOUT;
    while Instant::now() < deadline {
        if let Some(bound) = try_bind(port, &mut bind)? {
            return Ok(bound);
        }
        tokio::time::sleep(RETRY_DELAY).await;
    }
    let _binding = BINDING.lock();
    bind()
}

/// A socket for a configuration that Ferric does not use yet.
struct EarlyListener {
    address: SocketAddr,
    // Fields are dropped in this order.
    listener: TcpListener,
    held_port: HeldPort,
}

impl EarlyListener {
    fn bind(address: SocketAddr) -> io::Result<Self> {
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            address,
            listener,
            held_port: HeldPort::new(address.port()),
        })
    }

    fn listen(self) -> io::Result<HeldListener> {
        Ok(HeldListener {
            listener: tokio::net::TcpListener::from_std(self.listener)?,
            _held_port: self.held_port,
        })
    }
}

/// The sockets of [`bind_early`] that no [`listen_when_released`] has taken.
static EARLY_LISTENERS: Mutex<Vec<EarlyListener>> = Mutex::new(Vec::new());

/// Binds `address` for the configuration that is being loaded, so that an
/// address that cannot be used refuses it. [`listen_when_released`] takes the
/// socket. It is closed if Ferric refuses the configuration.
///
/// If another listener of Ferric still has the port, this does nothing, and
/// [`listen_when_released`] waits for the port.
///
/// # Errors
///
/// Returns the error of binding the address, for example because another program
/// has the port.
pub fn bind_early(address: SocketAddr) -> io::Result<()> {
    if let Some(listener) = try_bind(address.port(), || EarlyListener::bind(address))? {
        EARLY_LISTENERS.lock().push(listener);
    }
    Ok(())
}

/// Closes the sockets of a configuration that Ferric refused, or that ended
/// before it listened on them.
pub(crate) fn close_early_listeners() {
    EARLY_LISTENERS.lock().clear();
}

fn take_early_listener(address: SocketAddr) -> Option<EarlyListener> {
    let mut listeners = EARLY_LISTENERS.lock();
    let position = listeners
        .iter()
        .position(|listener| listener.address == address)?;
    Some(listeners.swap_remove(position))
}

/// Listens on `address` with the socket of [`bind_early`], or else once the
/// previous listener of Ferric on that port has ended.
///
/// Returns `None` once `replaced` is cancelled, so that a configuration that
/// another one has replaced does not delay the listener of its successor.
///
/// # Errors
///
/// Returns the error of binding the port, or of registering the socket with the
/// runtime.
///
/// # Panics
///
/// Panics outside of a Tokio runtime with I/O enabled.
pub async fn listen_when_released(
    address: SocketAddr,
    replaced: &CancellationToken,
) -> io::Result<Option<HeldListener>> {
    if let Some(early) = take_early_listener(address) {
        return early.listen().map(Some);
    }
    let listen = bind_when_released(address.port(), || EarlyListener::bind(address)?.listen());
    replaced.run_until_cancelled(listen).await.transpose()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};

    use super::*;

    // Requirement: two parts of Ferric that need one port are an error of the configuration, and
    // what the system allows is not. The second case of each pair is a valid control.
    #[test]
    fn listeners_need_ports_of_their_own() {
        let check = |first: &str, second: &str, user| {
            let first = ListenAddress {
                address: first.parse().unwrap(),
                user: "the HTTP server",
            };
            let second = ListenAddress {
                address: second.parse().unwrap(),
                user,
            };
            check_addresses(&[first, second]).map_err(|error| error.to_string())
        };
        let admin = "the admin API";
        let error = check("127.0.0.1:8081", "127.0.0.1:8081", admin).unwrap_err();
        assert!(
            error.contains("the HTTP server on 127.0.0.1:8081"),
            "{error}"
        );
        assert!(error.contains("the admin API on 127.0.0.1:8081"), "{error}");
        for (first, second) in [
            ("127.0.0.1:8081", "127.0.0.1:8082"),
            ("127.0.0.1:8081", "127.0.0.2:8081"),
            ("0.0.0.0:8081", "[::1]:8081"),
            ("127.0.0.1:0", "127.0.0.1:0"),
        ] {
            assert_eq!(check(first, second, admin), Ok(()), "{first} {second}");
        }
        assert_eq!(
            check("127.0.0.1:8081", "127.0.0.1:8081", "the HTTP server"),
            Ok(())
        );
    }

    // Requirement: the check agrees with the system about unspecified addresses.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_unspecified_address_covers_the_others() {
        for (first, second) in [
            ("0.0.0.0:8081", "127.0.0.1:8081"),
            ("127.0.0.1:8081", "0.0.0.0:8081"),
            ("[::]:8081", "127.0.0.1:8081"),
            ("[::]:8081", "0.0.0.0:8081"),
            ("[::1]:8081", "[::]:8081"),
        ] {
            let addresses = [first, second].map(|address| ListenAddress {
                address: address.parse().unwrap(),
                user: "the HTTP server",
            });
            assert!(check_addresses(&addresses).is_err(), "{first} {second}");
        }
    }

    /// A listener on a port of its own, and what binds that port.
    fn listener() -> (TcpListener, u16, impl Fn() -> io::Result<TcpListener>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        (listener, address.port(), move || TcpListener::bind(address))
    }

    #[tokio::test(start_paused = true)]
    async fn a_port_of_another_program_is_an_error() {
        let (_other_program, port, bind) = listener();
        let error = try_bind(port, &bind).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        let start = Instant::now();
        let error = bind_when_released(port, &bind).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test]
    async fn a_port_that_ferric_releases_is_bound() {
        let (old, port, bind) = listener();
        let held = HeldPort::new(port);
        assert!(try_bind(port, &bind).unwrap().is_none());
        let (bound, ()) = tokio::join!(bind_when_released(port, &bind), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(held);
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(old);
        });
        assert_eq!(bound.unwrap().local_addr().unwrap().port(), port);
    }

    // Requirement: a port counts as held until its last listener has ended, and
    // for the grace period after that.
    #[tokio::test(start_paused = true)]
    async fn a_port_is_held_until_its_last_listener_ends() {
        let mut holders = Holders::ONE;
        holders.add();
        holders.remove();
        tokio::time::advance(RELEASE_GRACE).await;
        assert!(holders.is_held_or_in_grace());

        holders.remove();
        assert!(holders.is_held_or_in_grace());
        tokio::time::advance(RELEASE_GRACE).await;
        assert!(!holders.is_held_or_in_grace());

        holders.add();
        assert!(holders.is_held_or_in_grace());
    }

    // Requirement: a listener that starts at the same time is told apart from
    // another program too. This depends on timing, so it takes many rounds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_port_that_ferric_takes_at_the_same_time_is_held() {
        for _ in 0..1000 {
            let (free_port, port, bind) = listener();
            let address = free_port.local_addr().unwrap();
            drop(free_port);
            let start = Arc::new(Barrier::new(2));
            let other_module = tokio::spawn({
                let start = Arc::clone(&start);
                async move {
                    start.wait();
                    listen_when_released(address, &CancellationToken::new()).await
                }
            });
            start.wait();
            let bound = try_bind(port, bind);
            assert!(bound.is_ok(), "{bound:?}");
            drop(bound);
            let _listener_unless_it_came_second = other_module.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_port_that_is_never_released_is_an_error() {
        let (_old, port, bind) = listener();
        let _held = HeldPort::new(port);
        let error = bind_when_released(port, &bind).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    }
}
