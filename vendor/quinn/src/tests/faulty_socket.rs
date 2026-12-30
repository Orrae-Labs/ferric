use std::{
    io::{self, IoSliceMut},
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use udp::{RecvMeta, Transmit};

use super::EndpointFactory;
use crate::{AsyncUdpSocket, Endpoint, Runtime as _, TokioRuntime, UdpPoller};

/// How a [`FaultySocket`] deals with its next calls
#[derive(Debug, Default)]
pub(super) struct Faults {
    /// Calls to receive that fail before one can succeed
    pub(super) failing_receives: AtomicUsize,
    /// Whether each datagram is received with a stride of 0
    pub(super) without_stride: AtomicBool,
    /// Whether each call to send fails
    pub(super) failing_sends: AtomicBool,
    /// Whether the next datagrams arrive only after [`Faults::DELAY`]
    pub(super) late: AtomicBool,
    /// Whether that has happened
    pub(super) was_late: AtomicBool,
}

impl Faults {
    pub(super) const DELAY: Duration = Duration::from_secs(10);
}

/// A socket of the Tokio runtime that fails when it is told to
#[derive(Debug)]
pub(super) struct FaultySocket {
    pub(super) inner: Arc<dyn AsyncUdpSocket>,
    pub(super) faults: Arc<Faults>,
}

impl AsyncUdpSocket for FaultySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if self.faults.failing_sends.load(Ordering::SeqCst) {
            return Err(io::Error::other("cannot send"));
        }
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self
            .faults
            .failing_receives
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok()
        {
            return Poll::Ready(Err(io::Error::other("cannot receive")));
        }
        let count = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
        if self.faults.late.swap(false, Ordering::SeqCst) {
            self.faults.was_late.store(true, Ordering::SeqCst);
        }
        if self.faults.without_stride.load(Ordering::SeqCst) {
            for meta in meta.iter_mut().take(count) {
                meta.stride = 0;
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

/// An endpoint that can connect to itself, and what decides about the faults of its socket
pub(super) fn faulty_endpoint() -> (Endpoint, Arc<Faults>) {
    let factory = EndpointFactory::new();
    let endpoint = factory.endpoint();
    let faults = Arc::<Faults>::default();
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    endpoint
        .rebind_abstract(Arc::new(FaultySocket {
            inner: TokioRuntime.wrap_udp_socket(socket).unwrap(),
            faults: faults.clone(),
        }))
        .unwrap();
    (endpoint, faults)
}
