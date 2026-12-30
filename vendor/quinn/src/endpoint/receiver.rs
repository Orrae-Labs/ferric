use std::{
    fmt,
    io::{self, IoSliceMut},
    task::{Context, Poll},
    time::Duration,
};

use proto::{ConnectionHandle, EndpointEvent};
use tokio::sync::mpsc;
use udp::{BATCH_SIZE, RecvMeta};

use super::connections::ConnectionSet;
use crate::{
    runtime::{AsyncUdpSocket, Runtime},
    work_limiter::WorkLimiter,
};

/// The maximum amount of time that should be spent in `recvmsg()` calls per endpoint iteration
///
/// 50us are chosen so that an endpoint iteration with a 50us sendmsg limit blocks
/// the runtime for a maximum of about 100us.
/// Going much lower does not yield any noticeable difference, since a single `recvmmsg`
/// batch of size 32 was observed to take 30us on some systems.
const RECV_TIME_BOUND: Duration = Duration::from_micros(50);

/// The longest datagram, whatever the configuration permits
const MAX_UDP_PAYLOAD_SIZE: u64 = 64 * 1024;

/// State directly involved in handling incoming packets
pub(super) struct RecvState {
    pub(super) connections: ConnectionSet,
    recv_buf: Box<[u8]>,
    pub(super) recv_limiter: WorkLimiter,
    /// How many calls to receive failed since one succeeded
    recv_errors: usize,
}

/// How many calls to receive may fail, with none that succeeds, before the endpoint gives up
///
/// A failure can be a passing one, such as a lack of memory. An endpoint that ends takes all its
/// connections with it.
const MAX_RECV_ERRORS: usize = 64;

impl RecvState {
    pub(super) fn new(
        sender: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
        max_receive_segments: usize,
        endpoint: &proto::Endpoint,
    ) -> Self {
        let recv_buf = vec![
            0;
            endpoint
                .config()
                .get_max_udp_payload_size()
                .min(MAX_UDP_PAYLOAD_SIZE) as usize
                * max_receive_segments
                * BATCH_SIZE
        ];
        Self {
            connections: ConnectionSet::new(sender),
            recv_buf: recv_buf.into(),
            recv_limiter: WorkLimiter::new(RECV_TIME_BOUND),
            recv_errors: 0,
        }
    }

    pub(super) fn poll_socket(
        &mut self,
        cx: &mut Context,
        endpoint: &mut proto::Endpoint,
        socket: &dyn AsyncUdpSocket,
        runtime: &dyn Runtime,
    ) -> Result<PollProgress, io::Error> {
        let mut received_connection_packet = false;
        let mut metas = [RecvMeta::default(); BATCH_SIZE];
        let mut bufs: [IoSliceMut; BATCH_SIZE] = {
            let mut chunks = self
                .recv_buf
                .chunks_mut(self.recv_buf.len() / BATCH_SIZE)
                .map(IoSliceMut::new);

            // There are BATCH_SIZE chunks, so none of the buffers is empty
            std::array::from_fn(|_| chunks.next().unwrap_or_else(|| IoSliceMut::new(&mut [])))
        };
        loop {
            match socket.poll_recv(cx, &mut bufs, &mut metas) {
                Poll::Ready(Ok(count)) => {
                    // Connections send meanwhile. With the time of an earlier batch, a packet could
                    // be acknowledged before it was sent.
                    let now = runtime.now();
                    self.recv_errors = 0;
                    // A call that gave no datagrams, as they were for others, is work too
                    self.recv_limiter.record_work(count.max(1));
                    for (meta, buf) in metas.iter().zip(bufs.iter()).take(count) {
                        let Some(received) = buf.get(..meta.len) else {
                            tracing::error!("the socket reported more bytes than its buffer has");
                            continue;
                        };
                        received_connection_packet |= self
                            .connections
                            .route(received, meta, now, endpoint, socket);
                    }
                }
                Poll::Pending => {
                    return Ok(PollProgress {
                        received_connection_packet,
                        keep_going: false,
                    });
                }
                // Ignore ECONNRESET as it's undefined in QUIC and may be injected by an
                // attacker
                Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionReset => {
                    self.recv_limiter.record_work(1);
                }
                Poll::Ready(Err(e)) => {
                    self.recv_errors += 1;
                    if self.recv_errors > MAX_RECV_ERRORS {
                        return Err(e);
                    }
                    tracing::debug!("failed to receive: {e}");
                    self.recv_limiter.record_work(1);
                }
            }
            if !self.recv_limiter.allow_work(|| runtime.now()) {
                return Ok(PollProgress {
                    received_connection_packet,
                    keep_going: true,
                });
            }
        }
    }
}

impl fmt::Debug for RecvState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("RecvState")
            .field("connections", &self.connections)
            // recv_buf too large
            .field("recv_limiter", &self.recv_limiter)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
pub(super) struct PollProgress {
    /// Whether a datagram was routed to an existing connection
    pub(super) received_connection_packet: bool,
    /// Whether datagram handling was interrupted early by the work limiter for fairness
    pub(super) keep_going: bool,
}
