use std::{
    collections::VecDeque,
    hash::{Hash, Hasher},
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use parking_lot::Mutex;
use rand::Rng;
use smallvec::ToSmallVec;

/// Length of the connection IDs the endpoints issue. The router needs it too,
/// because short-header packets carry no length field.
const SERVER_CID_LEN: usize = 8;

/// A QUIC datagram together with the receive metadata produced by the
/// underlying socket. The metadata (source address, ECN, destination IP) must
/// travel with the bytes, otherwise a datagram routed to a different endpoint
/// would lose the information quinn needs to answer it.
#[derive(Debug)]
struct QuinnMTDatagram {
    data: smallvec::SmallVec<[u8; 1536]>,
    meta: quinn::udp::RecvMeta,
}

/// A runtime that fans a single UDP socket out to several independent quinn
/// endpoints.
///
/// Each endpoint gets its own `QuinnMTUdpSocket` that wraps the
/// same underlying socket and routes every incoming datagram to the endpoint
/// that owns the connection, chosen by hashing the destination connection ID.
///
/// For routing to stay consistent across a connection's lifetime the endpoints
/// must use [`QuinnMTConnectionIdGenerator`], which only issues connection IDs
/// that hash back to the endpoint that generated them.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct QuinnMTRuntime<Rt> {
    inner: Rt,
    endpoint: Arc<QuinnMTEndpoint>,
}

/// Shared routing table. One slot per endpoint, indexed by its `id`. Each
/// endpoint registers its sender here when its socket is created.
#[derive(Debug)]
struct QuinnMTChannels {
    inner: Mutex<Vec<Option<Arc<QuinnMTDatagramQueue>>>>,
}

/// One endpoint's place in the routing table it shares with the others. Only
/// [`quinn_mt_endpoints`] issues places, so `id` always has a slot.
///
/// Not `Clone`, so that a place cannot go to two runtimes. The runtime shares
/// its place with the socket and the connection ID generator it creates.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct QuinnMTEndpoint {
    channels: Arc<QuinnMTChannels>,
    id: usize,
}

/// Issues the places of `endpoint_count` endpoints that share one socket.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn quinn_mt_endpoints(endpoint_count: usize) -> impl Iterator<Item = QuinnMTEndpoint> {
    let channels = Arc::new(QuinnMTChannels {
        inner: Mutex::new(vec![None; endpoint_count]),
    });
    (0..endpoint_count).map(move |id| QuinnMTEndpoint {
        channels: channels.clone(),
        id,
    })
}

impl QuinnMTEndpoint {
    #[inline]
    fn register(&self, queue: Arc<QuinnMTDatagramQueue>) {
        if let Some(slot) = self.channels.inner.lock().get_mut(self.id) {
            *slot = Some(queue);
        }
    }

    /// Map a hashable key to the endpoint that should handle it.
    ///
    /// Returns `None` when the datagram belongs to this endpoint, or when the
    /// owning endpoint has no socket yet; otherwise the owner's queue.
    #[inline]
    fn select(&self, hashable: impl Hash) -> Option<Arc<QuinnMTDatagramQueue>> {
        let guard = self.channels.inner.lock();
        let selected = endpoint_index(hashable, guard.len());
        if selected == self.id {
            None
        } else {
            guard.get(selected).cloned().flatten()
        }
    }

    /// The queue of the endpoint that owns `datagram`, or `None` for this one.
    fn owner(&self, datagram: &[u8], source: SocketAddr) -> Option<Arc<QuinnMTDatagramQueue>> {
        // A datagram without an ID is the start of a connection or invalid. The
        // address selects an endpoint, which can also reject it.
        extract_short_conn_id(datagram).map_or_else(|| self.select(source), |cid| self.select(cid))
    }

    /// Sends the datagrams of other endpoints to their queues, and returns those
    /// of this one, which are then at the start of `datagrams`.
    ///
    /// One buffer can hold several datagrams from the same address (generic
    /// receive offload). All are `stride` bytes long, only the last can be
    /// shorter, so this also holds for a part of them in the same order.
    fn forward_others<'a>(&self, datagrams: &'a mut [u8], meta: quinn::udp::RecvMeta) -> &'a [u8] {
        let mut own_len = 0;
        let mut start = 0;
        while let Some(rest) = datagrams.get(start..)
            && !rest.is_empty()
        {
            let stride = if meta.stride == 0 {
                rest.len()
            } else {
                meta.stride
            };
            let mut owners = rest
                .chunks(stride)
                .map(|datagram| (datagram.len(), self.owner(datagram, meta.addr)));
            let Some((mut len, owner)) = owners.next() else {
                break;
            };
            // What one endpoint gets in a row stays together.
            let owner_ptr = owner.as_ref().map(Arc::as_ptr);
            len += owners
                .take_while(|(_, next)| next.as_ref().map(Arc::as_ptr) == owner_ptr)
                .map(|(len, _)| len)
                .sum::<usize>();
            if let Some(owner) = owner {
                let mut meta = meta;
                meta.len = len;
                owner.send(QuinnMTDatagram {
                    data: rest.get(..len).unwrap_or_default().to_smallvec(),
                    meta,
                });
            } else {
                datagrams.copy_within(start..start + len, own_len);
                own_len += len;
            }
            start += len;
        }
        datagrams.get(..own_len).unwrap_or_default()
    }
}

/// Hashes `key` and maps it to an endpoint index in `0..endpoint_count`.
/// [`QuinnMTEndpoint::select`] and [`QuinnMTConnectionIdGenerator`] must use
/// this same function, or connection IDs stop routing back to their endpoint.
#[inline]
fn endpoint_index(key: impl Hash, endpoint_count: usize) -> usize {
    let mut hasher = rustc_hash::FxHasher::default();
    key.hash(&mut hasher);
    let count = u64::try_from(endpoint_count.max(1)).unwrap_or(u64::MAX);
    // The remainder is below `endpoint_count`, so it always fits in `usize`.
    usize::try_from(hasher.finish() % count).unwrap_or(0)
}

/// How many datagrams an endpoint can have waiting. More are dropped, as the
/// kernel does when a socket buffer is full, and QUIC sends the data again.
const MAX_QUEUED_DATAGRAMS: usize = 1024;

/// Copies as much of `src` as fits into the front of `dst` and returns the
/// number of bytes copied.
#[inline]
fn copy_prefix(dst: &mut [u8], src: &[u8]) -> usize {
    let len = dst.len().min(src.len());
    if let (Some(dst), Some(src)) = (dst.get_mut(..len), src.get(..len)) {
        dst.copy_from_slice(src);
    }
    len
}

impl<Rt: quinn::Runtime> QuinnMTRuntime<Rt> {
    #[inline]
    pub(crate) fn new(inner: Rt, endpoint: QuinnMTEndpoint) -> Self {
        Self {
            inner,
            endpoint: Arc::new(endpoint),
        }
    }

    /// Build the connection ID generator this endpoint must use on its
    /// `EndpointConfig`, so the CIDs it issues route back to this endpoint.
    #[inline]
    pub(crate) fn cid_generator(&self) -> QuinnMTConnectionIdGenerator {
        QuinnMTConnectionIdGenerator {
            endpoint: self.endpoint.clone(),
        }
    }
}

impl<Rt: quinn::Runtime + std::fmt::Debug> quinn::Runtime for QuinnMTRuntime<Rt> {
    #[inline]
    fn new_timer(&self, i: std::time::Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        self.inner.new_timer(i)
    }

    #[inline]
    fn now(&self) -> std::time::Instant {
        self.inner.now()
    }

    #[inline]
    fn spawn(&self, future: Pin<Box<dyn std::future::Future<Output = ()> + Send>>) {
        self.inner.spawn(future);
    }

    #[inline]
    fn wrap_udp_socket(
        &self,
        t: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        let inner = self.inner.wrap_udp_socket(t)?;
        let queue = Arc::new(QuinnMTDatagramQueue::new());
        self.endpoint.register(queue.clone());
        Ok(Arc::new(QuinnMTUdpSocket {
            inner,
            endpoint: self.endpoint.clone(),
            queue,
        }))
    }
}

#[derive(Debug)]
struct QuinnMTUdpSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    endpoint: Arc<QuinnMTEndpoint>,
    queue: Arc<QuinnMTDatagramQueue>,
}

/// Copy a datagram that another endpoint forwarded to us into the caller's
/// first buffer. Returns the number of datagrams delivered: 1, or 0 if the
/// caller passed no buffer or no metadata slot (the datagram is dropped).
#[inline]
fn deliver(
    dgram: &QuinnMTDatagram,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [quinn::udp::RecvMeta],
) -> usize {
    let (Some(buf), Some(slot)) = (bufs.first_mut(), meta.first_mut()) else {
        return 0;
    };
    let mut m = dgram.meta;
    m.len = copy_prefix(buf, &dgram.data);
    *slot = m;
    1
}

impl quinn::AsyncUdpSocket for QuinnMTUdpSocket {
    #[inline]
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    #[inline]
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    #[inline]
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    #[inline]
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    #[inline]
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    #[inline]
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    #[inline]
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // Could have used `kanal`, but using that would cause too much packet loss...
        if let Some(dgram) = self.queue.try_recv() {
            return Poll::Ready(Ok(deliver(&dgram, bufs, meta)));
        }

        let n = match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(n)) => n,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {
                // Register a waker on the channel so a datagram forwarded to
                // us wakes this task even when no new data arrives on the
                // underlying socket. `poll_recv` keeps the waker registered
                // (unlike a one-shot future), so it is safe to drop here.
                if let Poll::Ready(dgram) = self.queue.poll_recv(cx) {
                    return Poll::Ready(Ok(deliver(&dgram, bufs, meta)));
                }
                return Poll::Pending;
            }
        };

        // Datagrams for other endpoints are forwarded. Buffers with some for
        // this endpoint are moved to the front, so that one call returns all.
        let mut keep = 0;
        for src in 0..n {
            // The inner socket fills `n` entries of both slices, each with
            // `len` bytes at most its buffer's size. Entries outside that
            // contract are dropped rather than indexed.
            let (Some(&src_meta), Some((kept, rest))) =
                (meta.get(src), bufs.split_at_mut_checked(src))
            else {
                break;
            };
            let Some(packets) = rest.first_mut().and_then(|buf| buf.get_mut(..src_meta.len)) else {
                continue;
            };
            let own = self.endpoint.forward_others(packets, src_meta);
            if own.is_empty() {
                continue;
            }
            if let Some(slot) = meta.get_mut(keep) {
                *slot = src_meta;
                slot.len = own.len();
            }
            if let Some(dst) = kept.get_mut(keep) {
                copy_prefix(dst, own);
            }
            keep += 1;
        }

        // With 0, every datagram of this batch belongs to other endpoints. The caller
        // then decides when to go on, as other tasks of this thread must have their turn.
        Poll::Ready(Ok(keep))
    }
}

/// Connection ID generator that keeps a connection's packets on the endpoint
/// that owns it.
///
/// quinn generates a fresh local connection ID per connection and uses it as the
/// destination connection ID on every packet the client sends afterwards. This
/// generator only returns IDs whose hash (using the same function and modulus
/// as `QuinnMTEndpoint::select`) equals the endpoint's `id`, so all of a connection's
/// packets route back to this endpoint regardless of the random connection ID
/// the client chose for its first Initial.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct QuinnMTConnectionIdGenerator {
    endpoint: Arc<QuinnMTEndpoint>,
}

impl quinn::ConnectionIdGenerator for QuinnMTConnectionIdGenerator {
    #[inline]
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        let endpoint_count = self.endpoint.channels.inner.lock().len();
        let mut bytes = [0u8; SERVER_CID_LEN];
        loop {
            rand::rng().fill_bytes(&mut bytes);
            if endpoint_index(bytes, endpoint_count) == self.endpoint.id {
                return quinn::ConnectionId::new(&bytes);
            }
        }
    }

    #[inline]
    fn cid_len(&self) -> usize {
        SERVER_CID_LEN
    }

    #[inline]
    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// Extract the connection ID used for routing from a raw QUIC packet,
/// from a short header packet.
///
/// The destination connection ID is the server's chosen connection ID, which is
/// the stable key that maps an incoming packet to the endpoint that owns the
/// connection.
#[inline]
fn extract_short_conn_id(packet: &[u8]) -> Option<&[u8; SERVER_CID_LEN]> {
    let (first, after_flags) = packet.split_first()?;
    if first & 0x80 == 0 {
        after_flags.first_chunk()
    } else {
        None
    }
}

/// A queue of [`QuinnMTDatagram`]s, used for buffering incoming datagrams before they
/// are delivered to the application.
///
/// This queue also supports wakers so that it can be used in poll functions of Futures.
/// Only the driver task of one endpoint receives from it, so it keeps one waker.
#[derive(Debug)]
struct QuinnMTDatagramQueue {
    inner: Mutex<VecDeque<QuinnMTDatagram>>,
    waker: Mutex<Option<Waker>>,
}

impl QuinnMTDatagramQueue {
    #[inline]
    fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn try_recv(&self) -> Option<QuinnMTDatagram> {
        let mut inner = self.inner.lock();
        inner.pop_front()
    }

    #[inline]
    fn poll_recv(&self, cx: &Context<'_>) -> Poll<QuinnMTDatagram> {
        let mut inner = self.inner.lock();
        inner.pop_front().map_or_else(
            || {
                match &mut *self.waker.lock() {
                    Some(waker) => waker.clone_from(cx.waker()),
                    slot @ None => *slot = Some(cx.waker().clone()),
                }
                Poll::Pending
            },
            Poll::Ready,
        )
    }

    #[inline]
    fn send(&self, datagram: QuinnMTDatagram) {
        let mut inner = self.inner.lock();
        if inner.len() >= MAX_QUEUED_DATAGRAMS {
            return;
        }
        inner.push_back(datagram);
        drop(inner);
        // A receiver registers its waker while it still holds `inner`, so a
        // push that lands after its empty check always finds the waker here.
        let waker = self.waker.lock().take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl Default for QuinnMTDatagramQueue {
    #[inline]
    fn default() -> Self {
        Self {
            inner: parking_lot::Mutex::new(VecDeque::with_capacity(64)),
            waker: parking_lot::Mutex::new(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use quinn::ConnectionIdGenerator;

    use super::*;

    #[test]
    fn packets_with_an_issued_id_route_to_the_issuing_endpoint() {
        let endpoints: Vec<_> = quinn_mt_endpoints(4)
            .map(|endpoint| {
                let queue = Arc::new(QuinnMTDatagramQueue::new());
                endpoint.register(queue.clone());
                (Arc::new(endpoint), queue)
            })
            .collect();
        assert_eq!(endpoints.len(), 4);

        for (issuer, issuer_queue) in &endpoints {
            let cid = QuinnMTConnectionIdGenerator {
                endpoint: issuer.clone(),
            }
            .generate_cid();
            let packet = [&[0x40], &cid[..], b"payload"].concat();
            let routed_cid = extract_short_conn_id(&packet).unwrap();
            assert_eq!(routed_cid.as_slice(), &cid[..]);

            for (receiver, _) in &endpoints {
                let target = receiver.select(routed_cid);
                if receiver.id == issuer.id {
                    assert!(target.is_none());
                } else {
                    assert!(Arc::ptr_eq(&target.unwrap(), issuer_queue));
                }
            }
        }
    }

    #[test]
    fn only_a_short_header_with_a_whole_id_gives_an_id() {
        assert_eq!(
            extract_short_conn_id(&[0x40, 1, 2, 3, 4, 5, 6, 7, 8]),
            Some(&[1, 2, 3, 4, 5, 6, 7, 8])
        );
        assert_eq!(extract_short_conn_id(&[0x40, 1, 2, 3, 4, 5, 6, 7]), None);
        assert_eq!(extract_short_conn_id(&[0xC0, 1, 2, 3, 4, 5, 6, 7, 8]), None);
        assert_eq!(extract_short_conn_id(&[]), None);
    }

    // Requirement: each datagram gets to the endpoint that owns its connection,
    // also when the system hands over several in one buffer.
    #[test]
    fn datagrams_in_one_buffer_get_to_their_endpoints() {
        const STRIDE: usize = 20;
        let endpoints: Vec<_> = quinn_mt_endpoints(2)
            .map(|endpoint| {
                let queue = Arc::new(QuinnMTDatagramQueue::new());
                endpoint.register(queue.clone());
                (Arc::new(endpoint), queue)
            })
            .collect();
        let datagram = |owner: usize, number: u8, len: usize| {
            let cid = QuinnMTConnectionIdGenerator {
                endpoint: endpoints[owner].0.clone(),
            }
            .generate_cid();
            let mut datagram = [&[0x40], &cid[..]].concat();
            datagram.resize(len, number);
            datagram
        };
        let datagrams = [
            (1, 1, STRIDE),
            (0, 2, STRIDE),
            (1, 3, STRIDE),
            (1, 4, STRIDE),
            (0, 5, 12),
        ]
        .map(|(owner, number, len)| datagram(owner, number, len));
        let mut buffer = datagrams.concat();
        let meta = quinn::udp::RecvMeta {
            len: buffer.len(),
            stride: STRIDE,
            ..Default::default()
        };

        let own = endpoints[0].0.forward_others(&mut buffer, meta);
        let [first, second, third, fourth, last] = datagrams;
        assert_eq!(own, [second, last].concat());
        let forwarded = std::iter::from_fn(|| endpoints[1].1.try_recv());
        let forwarded: Vec<_> = forwarded
            .map(|datagram| {
                assert_eq!(datagram.meta.len, datagram.data.len());
                assert_eq!(datagram.meta.stride, STRIDE);
                datagram.data.to_vec()
            })
            .collect();
        assert_eq!(forwarded, [first, [third, fourth].concat()]);
    }

    // Requirement: an endpoint that gets no forwarded datagrams polls its queue
    // again and again, which must not use more memory each time.
    #[test]
    fn a_queue_keeps_only_the_last_waker() {
        struct CountWakes(std::sync::atomic::AtomicUsize);
        impl std::task::Wake for CountWakes {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }

        let queue = QuinnMTDatagramQueue::new();
        let wake_count = Arc::new(CountWakes(std::sync::atomic::AtomicUsize::new(0)));
        for _ in 0..100 {
            let waker = Waker::from(wake_count.clone());
            assert!(queue.poll_recv(&Context::from_waker(&waker)).is_pending());
        }
        assert_eq!(Arc::strong_count(&wake_count), 2);

        queue.send(datagram());
        queue.send(datagram());
        assert_eq!(wake_count.0.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(Arc::strong_count(&wake_count), 1);
    }

    #[test]
    fn a_full_queue_drops_datagrams() {
        let queue = QuinnMTDatagramQueue::new();
        for _ in 0..MAX_QUEUED_DATAGRAMS * 2 {
            queue.send(datagram());
        }
        let received = std::iter::from_fn(|| queue.try_recv()).count();
        assert_eq!(received, MAX_QUEUED_DATAGRAMS);
    }

    fn datagram() -> QuinnMTDatagram {
        QuinnMTDatagram {
            data: b"datagram".to_smallvec(),
            meta: quinn::udp::RecvMeta::default(),
        }
    }

    /// A socket whose clients never stop to send
    #[derive(Debug)]
    struct FloodedSocket {
        datagram: Vec<u8>,
        receives: std::sync::atomic::AtomicUsize,
    }

    impl quinn::AsyncUdpSocket for FloodedSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
            panic!("nothing is sent")
        }

        fn try_send(&self, _transmit: &quinn::udp::Transmit) -> io::Result<()> {
            panic!("nothing is sent")
        }

        fn poll_recv(
            &self,
            _cx: &mut Context,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let receives = self
                .receives
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if receives > 100 {
                return Poll::Pending;
            }
            meta[0].len = copy_prefix(&mut bufs[0], &self.datagram);
            meta[0].stride = meta[0].len;
            Poll::Ready(Ok(1))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    // Requirement: a flood of datagrams for one endpoint must not occupy the
    // threads of the others, which receive them too. So a call to receive
    // returns after each batch.
    #[test]
    fn a_flood_for_another_endpoint_does_not_keep_the_thread() {
        let endpoints: Vec<_> = quinn_mt_endpoints(2)
            .map(|endpoint| {
                let queue = Arc::new(QuinnMTDatagramQueue::new());
                endpoint.register(queue.clone());
                (Arc::new(endpoint), queue)
            })
            .collect();
        let cid = QuinnMTConnectionIdGenerator {
            endpoint: endpoints[1].0.clone(),
        }
        .generate_cid();
        let socket = QuinnMTUdpSocket {
            inner: Arc::new(FloodedSocket {
                datagram: [&[0x40], &cid[..], b"payload"].concat(),
                receives: std::sync::atomic::AtomicUsize::new(0),
            }),
            endpoint: endpoints[0].0.clone(),
            queue: endpoints[0].1.clone(),
        };

        let mut buffer = [0; 64];
        let received = quinn::AsyncUdpSocket::poll_recv(
            &socket,
            &mut Context::from_waker(Waker::noop()),
            &mut [IoSliceMut::new(&mut buffer)],
            &mut [quinn::udp::RecvMeta::default()],
        );
        std::assert_matches!(received, Poll::Ready(Ok(0)));
        assert!(endpoints[1].1.try_recv().is_some());
        assert!(endpoints[1].1.try_recv().is_none());
    }
}
