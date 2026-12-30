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

use std::{
    fmt,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Instant,
};

use quinn::udp::{self, RecvMeta, Transmit};
use quinn::{AsyncTimer, AsyncUdpSocket, Runtime, UdpPoller};
use zincio::io::{AsyncReadPoll, AsyncWritePoll};
use zincio::net::PollUdpSocket;

use thread_bound::ThreadBound;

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
        let io = sock.try_clone()?;
        io.set_nonblocking(true)?;
        let socket = PollUdpSocket::from_std(sock)?;
        let state = udp::UdpSocketState::new(&(&io).into())?;
        Ok(Arc::new(ZincioUdpSocket {
            io: ThreadBound::new(socket),
            state,
            socket: io,
        }))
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
}

impl ZincioUdpSocket {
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
        Box::pin(ZincioUdpPoller { socket: self })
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
        self.socket.io()?.poll_writable(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, thread};

    use super::*;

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
