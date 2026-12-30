//! A compatibility layer for using [`quinn`] with the `zincio` async runtime.
//!
//! This crate provides the necessary runtime adapters to run QUIC-based
//! applications built on `quinn` on top of `zincio`. It implements the
//! traits required by `quinn`'s runtime abstraction:
//!
//! - [`ZincioRuntime`]: A runtime that implements [`quinn::Runtime`] using
//!   `zincio`'s task spawning, timer, and I/O primitives.
//!
//! # Overview
//!
//! [`ZincioRuntime`] satisfies all three abstract interfaces that `quinn`
//! requires from a runtime:
//!
//! | `quinn` trait | Implementation |
//! |---|---|
//! | [`quinn::Runtime`] | [`ZincioRuntime`] struct |
//! | [`quinn::AsyncTimer`] | Internal wrapper around `zincio::time::Sleep` |
//! | [`quinn::AsyncUdpSocket`] | Internal wrapper combining `PollUdpSocket` + `quinn-udp` batching |
//! | [`quinn::UdpPoller`] | Internal type backed by `AsyncWritePoll` readiness |
//!
//! # Usage
//!
//! ```rust,ignore
//! use quinn::{Endpoint, EndpointConfig, ServerConfig};
//! use std::sync::Arc;
//! use zincio_quinn::ZincioRuntime;
//!
//! let runtime = Arc::new(ZincioRuntime);
//!
//! let mut endpoint = Endpoint::new(
//!     EndpointConfig::default(),
//!     None,
//!     runtime,
//! )?;
//! ```
//!
//! # Architecture notes
//!
//! `zincio` is a **single-threaded** runtime. All spawned futures and I/O
//! operations execute on the thread that owns the runtime. The internal I/O
//! handle types use `Rc<AnyDriver>` internally and are therefore `!Send` and
//! `!Sync`. `quinn` has `Send + Sync + 'static` bounds on its runtime traits,
//! so the adapters in this crate remember the thread that made them, and use
//! the handles on that thread only. On another thread, sending fails with an
//! error, and an adapter that is dropped there leaks its handle.
//!
//! Each `quinn` [`Endpoint`](quinn::Endpoint) should be driven from a single
//! `zincio` task (e.g. via `endpoint.run_until_stopped()` or manual polling).
//! The UDP socket, timer, and task spawn implementations all assume they are
//! used from the thread associated with the current `zincio` runtime context.

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches the crate root; `pub` would trip `unreachable_pub`"
)]
mod thread_bound;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches the crate root; `pub` would trip `unreachable_pub`"
)]
mod wakers;

use std::{
    fmt,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker, ready},
    time::Instant,
};

use quinn::udp::{self, RecvMeta, Transmit};
use quinn::{AsyncTimer, AsyncUdpSocket, Runtime, UdpPoller};
use zincio::io::{AsyncReadPoll, AsyncWritePoll};
use zincio::net::PollUdpSocket;

use thread_bound::ThreadBound;
use wakers::WriteWakers;

/// A [`quinn::Runtime`] implementation for the `zincio` async runtime.
///
/// This type implements all the traits required by `quinn` to operate on top of
/// the `zincio` runtime: task spawning, timers, and UDP socket I/O.
///
/// `zincio` is a single-threaded runtime. [`ZincioRuntime`] is safe to
/// construct and use from any thread, but all spawned tasks and I/O operations
/// run on the thread associated with the current `zincio` runtime instance.
#[derive(Debug, Clone, Copy)]
pub struct ZincioRuntime;

impl Runtime for ZincioRuntime {
    #[inline]
    fn new_timer(&self, i: Instant) -> Pin<Box<dyn AsyncTimer>> {
        Box::pin(ZincioTimer {
            inner: ThreadBound::new(Box::pin(zincio::time::sleep_until(i))),
        })
    }

    #[inline]
    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        zincio::spawn_detached(future);
    }

    #[inline]
    fn wrap_udp_socket(&self, sock: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        Ok(Arc::new(ZincioUdpSocket::new(sock)?))
    }

    #[inline]
    fn now(&self) -> Instant {
        Instant::now()
    }
}

struct ZincioTimer {
    inner: ThreadBound<Pin<Box<zincio::time::Sleep>>>,
}

impl fmt::Debug for ZincioTimer {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZincioTimer").finish_non_exhaustive()
    }
}

impl AsyncTimer for ZincioTimer {
    #[inline]
    fn reset(self: Pin<&mut Self>, i: Instant) {
        if let Some(sleep) = self.get_mut().inner.get_mut() {
            sleep.as_mut().get_mut().reset(i);
        }
    }

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // Only the driver of the connection polls its timer, on the thread of the runtime.
        self.get_mut()
            .inner
            .get_mut()
            .map_or(Poll::Pending, |sleep| sleep.as_mut().poll(cx))
    }
}

struct ZincioUdpSocket {
    io: ThreadBound<PollUdpSocket>,
    state: udp::UdpSocketState,
    socket: std::net::UdpSocket,
    writers: Arc<WriteWakers>,
}

impl ZincioUdpSocket {
    fn new(socket: std::net::UdpSocket) -> io::Result<Self> {
        let io = socket.try_clone()?;
        io.set_nonblocking(true)?;
        let socket = PollUdpSocket::from_std(socket)?;
        let state = udp::UdpSocketState::new(&(&io).into())?;
        Ok(Self {
            io: ThreadBound::new(socket),
            state,
            socket: io,
            writers: Arc::default(),
        })
    }

    /// The handle for I/O.
    ///
    /// # Errors
    ///
    /// Returns an error on another thread than that of the runtime.
    fn io(&self) -> io::Result<&PollUdpSocket> {
        self.io
            .get()
            .ok_or_else(|| io::Error::other("the socket belongs to the runtime of another thread"))
    }
}

impl fmt::Debug for ZincioUdpSocket {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZincioUdpSocket")
            .field("local_addr", &self.local_addr())
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for ZincioUdpSocket {
    #[inline]
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ZincioUdpPoller {
            id: self.writers.new_id(),
            socket: self,
        })
    }

    #[inline]
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.io()?
            .try_io_writable(|| self.state.send(&(&self.socket).into(), transmit))
    }

    #[inline]
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let io = self.io()?;
        loop {
            ready!(io.poll_readable(cx)?);
            match io.try_io_readable(|| self.state.recv(&(&self.socket).into(), bufs, meta)) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    #[inline]
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    #[inline]
    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    #[inline]
    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }

    #[inline]
    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }
}

struct ZincioUdpPoller {
    socket: Arc<ZincioUdpSocket>,
    /// The identity of this poller among those of the socket
    id: u64,
}

impl Drop for ZincioUdpPoller {
    fn drop(&mut self) {
        self.socket.writers.remove(self.id);
    }
}

impl fmt::Debug for ZincioUdpPoller {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZincioUdpPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for ZincioUdpPoller {
    #[inline]
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let writers = &self.socket.writers;
        let waker = Waker::from(Arc::clone(writers));
        let result = self
            .socket
            .io()?
            .poll_writable(&mut Context::from_waker(&waker));
        if result.is_pending() {
            // As in `poll_recv`, the driver cannot wake the tasks before this.
            writers.wait(self.id, cx);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::Ipv4Addr,
        sync::atomic::{AtomicUsize, Ordering},
        task::Wake,
        thread,
        time::Duration,
    };

    use super::*;

    #[derive(Default)]
    struct CountWakes(AtomicUsize);

    impl CountWakes {
        fn count(&self) -> usize {
            self.0.load(Ordering::Relaxed)
        }
    }

    impl Wake for CountWakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Runs `test` with each driver that the system has
    fn with_each_driver<F: Future<Output = ()> + 'static>(test: impl Fn() -> F) {
        let drivers: Vec<zincio::DriverKind> = vec![
            #[cfg(unix)]
            zincio::DriverKind::Mio,
            #[cfg(windows)]
            zincio::DriverKind::Iocp,
            #[cfg(target_os = "linux")]
            zincio::DriverKind::IoUring,
        ];
        for driver in drivers {
            if let Ok(runtime) = zincio::RuntimeBuilder::new()
                .driver(driver)
                .enable_timer(true)
                .build()
            {
                runtime.block_on(test());
            }
        }
    }

    fn local_socket() -> std::net::UdpSocket {
        std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
    }

    fn wrap(socket: std::net::UdpSocket) -> Arc<ZincioUdpSocket> {
        Arc::new(ZincioUdpSocket::new(socket).unwrap())
    }

    /// Lets the driver run until `is_done`
    #[expect(
        clippy::future_not_send,
        reason = "a runtime polls it on the thread that made it"
    )]
    async fn wait_until(is_done: impl Fn() -> bool) {
        for _ in 0..500 {
            if is_done() {
                return;
            }
            zincio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("it takes too long");
    }

    // Requirement: all connections of an endpoint that wait to send go on when the socket can
    // take more, not only the last one. A connection that is gone is forgotten.
    #[test]
    fn a_writable_socket_wakes_every_connection() {
        with_each_driver(|| async {
            let socket = wrap(local_socket());
            let counts = [(); 3].map(|()| Arc::new(CountWakes::default()));
            let mut pollers = Vec::new();
            for count in &counts {
                let mut poller = socket.clone().create_io_poller();
                socket
                    .io()
                    .unwrap()
                    .try_io_writable(|| io::Result::<()>::Err(io::ErrorKind::WouldBlock.into()))
                    .unwrap_err();
                let waker = Waker::from(count.clone());
                let result = poller
                    .as_mut()
                    .poll_writable(&mut Context::from_waker(&waker));
                assert!(result.is_pending());
                pollers.push(poller);
            }
            drop(pollers.pop());
            assert_eq!(Arc::strong_count(&counts[2]), 1);
            wait_until(|| counts.iter().take(2).all(|count| count.count() == 1)).await;
            assert_eq!(counts[2].count(), 0);
        });
    }

    // Requirement: `quinn` hands its sockets to any thread. One without the runtime must not reach
    // the driver of the runtime.
    #[test]
    fn a_socket_on_another_thread_fails_to_send() {
        let runtime = zincio::RuntimeBuilder::new().build().unwrap();
        runtime.block_on(async {
            let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let socket = ZincioRuntime.wrap_udp_socket(socket).unwrap();
            let destination = socket.local_addr().unwrap();
            let send = |socket: &dyn AsyncUdpSocket| {
                socket.try_send(&Transmit {
                    destination,
                    ecn: None,
                    contents: b"datagram",
                    segment_size: None,
                    src_ip: None,
                })
            };
            thread::scope(|scope| {
                scope.spawn(|| send(&*socket).unwrap_err());
            });
            send(&*socket).unwrap();
        });
    }
}
