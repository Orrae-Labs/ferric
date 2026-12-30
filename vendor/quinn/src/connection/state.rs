use std::{
    fmt, io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Instant,
};

use bytes::Bytes;
use proto::{ConnectionError, ConnectionHandle, Dir, EndpointEvent, StreamEvent, StreamId};
use rustc_hash::FxHashMap;
use tokio::sync::{Notify, mpsc, oneshot};

use super::{
    connecting::HandshakeOutcome,
    handle::{Channels, Shared},
};
use crate::{
    ConnectionEvent, VarInt,
    runtime::{AsyncTimer, AsyncUdpSocket, Runtime, UdpPoller},
    udp_transmit,
};

/// The maximum amount of datagrams which will be produced in a single `drive_transmit` call
///
/// This limits the amount of CPU resources consumed by datagram generation,
/// and allows other tasks (like receiving ACKs) to run in between.
const MAX_TRANSMIT_DATAGRAMS: usize = 20;

/// The maximum amount of datagrams that are sent in a single transmit
///
/// This can be lower than the maximum platform capabilities, to avoid excessive
/// memory allocations when calling `poll_transmit()`. Benchmarks have shown
/// that numbers around 10 are a good compromise.
const MAX_TRANSMIT_SEGMENTS: usize = 10;

pub(crate) struct State {
    pub(crate) inner: proto::Connection,
    pub(super) driver: Option<Waker>,
    pub(super) handle: ConnectionHandle,
    on_handshake_data: Option<oneshot::Sender<()>>,
    on_outcome: Option<oneshot::Sender<HandshakeOutcome>>,
    timer: Option<Pin<Box<dyn AsyncTimer>>>,
    timer_deadline: Option<Instant>,
    conn_events: mpsc::UnboundedReceiver<ConnectionEvent>,
    endpoint_events: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
    pub(crate) blocked_writers: FxHashMap<StreamId, Waker>,
    pub(crate) blocked_readers: FxHashMap<StreamId, Waker>,
    pub(crate) stopped: FxHashMap<StreamId, Arc<Notify>>,
    /// Always set to Some before the connection becomes drained
    pub(crate) error: Option<ConnectionError>,
    /// Where to send; `None` once nothing drives the connection any more
    pub(super) output: Option<Output>,
    runtime: Arc<dyn Runtime>,
    send_buffer: Vec<u8>,
    /// We buffer a transmit when the underlying I/O would block
    buffered_transmit: Option<proto::Transmit>,
}

/// A socket, and what tells when it can send
pub(super) struct Output {
    socket: Arc<dyn AsyncUdpSocket>,
    poller: Pin<Box<dyn UdpPoller>>,
}

impl Output {
    fn new(socket: Arc<dyn AsyncUdpSocket>) -> Self {
        Self {
            poller: socket.clone().create_io_poller(),
            socket,
        }
    }
}

impl State {
    pub(super) fn new(
        handle: ConnectionHandle,
        conn: proto::Connection,
        channels: Channels,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        let Channels {
            conn_events,
            endpoint_events,
            on_handshake_data,
            on_outcome,
        } = channels;
        Self {
            inner: conn,
            driver: None,
            handle,
            on_handshake_data: Some(on_handshake_data),
            on_outcome: Some(on_outcome),
            timer: None,
            timer_deadline: None,
            conn_events,
            endpoint_events,
            blocked_writers: FxHashMap::default(),
            blocked_readers: FxHashMap::default(),
            stopped: FxHashMap::default(),
            error: None,
            output: Some(Output::new(socket)),
            runtime,
            send_buffer: Vec::new(),
            buffered_transmit: None,
        }
    }

    pub(super) fn drive_transmit(&mut self, cx: &mut Context) -> io::Result<bool> {
        let Some(Output { socket, poller }) = &mut self.output else {
            return Ok(false);
        };
        let now = self.runtime.now();
        let mut datagrams = 0;

        let max_datagrams = socket.max_transmit_segments().min(MAX_TRANSMIT_SEGMENTS);

        loop {
            // Retry the last transmit, or get a new one.
            let transmit = if let Some(transmit) = self.buffered_transmit.take() {
                transmit
            } else {
                self.send_buffer.clear();
                self.send_buffer.reserve(self.inner.current_mtu().into());
                match self
                    .inner
                    .poll_transmit(now, max_datagrams, &mut self.send_buffer)
                {
                    Some(transmit) => {
                        datagrams += transmit
                            .segment_size
                            .map_or(1, |segment_size| transmit.size.div_ceil(segment_size));
                        transmit
                    }
                    None => break,
                }
            };

            if poller.as_mut().poll_writable(cx)?.is_pending() {
                // Retry after a future wakeup
                self.buffered_transmit = Some(transmit);
                return Ok(false);
            }

            let retry = match socket.try_send(&udp_transmit(&transmit, &self.send_buffer)) {
                Ok(()) => false,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => true,
                Err(e) => return Err(e),
            };
            if retry {
                // We thought the socket was writable, but it wasn't. Retry so that either another
                // `poll_writable` call determines that the socket is indeed not writable and
                // registers us for a wakeup, or the send succeeds if this really was just a
                // transient failure.
                self.buffered_transmit = Some(transmit);
                continue;
            }

            if datagrams >= MAX_TRANSMIT_DATAGRAMS {
                // TODO: What isn't ideal here yet is that if we don't poll all
                // datagrams that could be sent we don't go into the `app_limited`
                // state and CWND continues to grow until we get here the next time.
                // See https://github.com/quinn-rs/quinn/issues/1126
                return Ok(true);
            }
        }

        Ok(false)
    }

    pub(super) fn forward_endpoint_events(&mut self) {
        while let Some(event) = self.inner.poll_endpoint_events() {
            // If the endpoint driver is gone, noop.
            drop(self.endpoint_events.send((self.handle, event)));
        }
    }

    /// If this returns `Err`, the endpoint is dead, so the driver should exit immediately.
    pub(super) fn process_conn_events(
        &mut self,
        shared: &Shared,
        cx: &mut Context,
    ) -> Result<(), ConnectionError> {
        loop {
            match self.conn_events.poll_recv(cx) {
                Poll::Ready(Some(ConnectionEvent::Rebind(socket))) => {
                    self.output = Some(Output::new(socket));
                    self.inner.local_address_changed();
                }
                Poll::Ready(Some(ConnectionEvent::Proto(event))) => {
                    self.inner.handle_event(event);
                }
                Poll::Ready(Some(ConnectionEvent::Close { reason, error_code })) => {
                    self.close(error_code, reason, shared);
                }
                Poll::Ready(None) => {
                    return Err(internal_error("endpoint driver future was dropped"));
                }
                Poll::Pending => {
                    return Ok(());
                }
            }
        }
    }

    pub(super) fn forward_app_events(&mut self, shared: &Shared) {
        while let Some(event) = self.inner.poll() {
            use proto::Event::{
                Connected, ConnectionLost, DatagramReceived, DatagramsUnblocked,
                HandshakeDataReady, Stream,
            };
            match event {
                HandshakeDataReady => {
                    if let Some(sender) = self.on_handshake_data.take() {
                        signal(sender, ());
                    }
                }
                Connected => {
                    let accepted_0rtt = self.inner.accepted_0rtt();
                    if let Some(sender) = self.on_outcome.take() {
                        signal(sender, HandshakeOutcome::Connected { accepted_0rtt });
                    }
                    if self.inner.side().is_client() && !accepted_0rtt {
                        // Wake up rejected 0-RTT streams so they can fail immediately with
                        // `ZeroRttRejected` errors.
                        wake_all(&mut self.blocked_writers);
                        wake_all(&mut self.blocked_readers);
                        wake_all_notify(&mut self.stopped);
                    }
                }
                ConnectionLost { reason } => {
                    self.terminate(reason, shared);
                }
                Stream(StreamEvent::Writable { id }) => wake_stream(id, &mut self.blocked_writers),
                Stream(StreamEvent::Opened { dir: Dir::Uni }) => {
                    shared.stream_incoming.of(Dir::Uni).notify_waiters();
                }
                Stream(StreamEvent::Opened { dir: Dir::Bi }) => {
                    shared.stream_incoming.of(Dir::Bi).notify_waiters();
                }
                DatagramReceived => {
                    shared.datagram_received.notify_waiters();
                }
                DatagramsUnblocked => {
                    shared.datagrams_unblocked.notify_waiters();
                }
                Stream(StreamEvent::Readable { id }) => wake_stream(id, &mut self.blocked_readers),
                Stream(StreamEvent::Available { dir }) => {
                    // Might mean any number of streams are ready, so we wake up everyone
                    shared.stream_budget_available.of(dir).notify_waiters();
                }
                Stream(StreamEvent::Finished { id }) => wake_stream_notify(id, &mut self.stopped),
                Stream(StreamEvent::Stopped { id, .. }) => {
                    wake_stream_notify(id, &mut self.stopped);
                    wake_stream(id, &mut self.blocked_writers);
                }
            }
        }
    }

    pub(super) fn drive_timer(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(deadline) = self.inner.poll_timeout() else {
            self.timer_deadline = None;
            return false;
        };

        // Use the clock rather than the async timer to detect expiry: Sleep::poll
        // respects Tokio's cooperative budget and can return Pending for elapsed
        // deadlines.
        let now = self.runtime.now();
        if now >= deadline {
            self.inner.handle_timeout(now);
            self.timer_deadline = None;
            return true;
        }

        // Avoid resetting the timer when the deadline is unchanged.
        let is_same = self.timer_deadline.replace(deadline) == Some(deadline);
        let delay = match &mut self.timer {
            Some(delay) => {
                if !is_same {
                    delay.as_mut().reset(deadline);
                }
                delay
            }
            none @ None => none.insert(self.runtime.new_timer(deadline)),
        };
        if delay.as_mut().poll(cx).is_pending() {
            return false;
        }

        // The deadline elapsed in the window between the clock check and poll.
        self.inner.handle_timeout(self.runtime.now());
        self.timer_deadline = None;
        true
    }

    /// Wake up a blocked `Driver` task to process I/O
    pub(crate) fn wake(&mut self) {
        if let Some(driver) = self.driver.take() {
            driver.wake();
        }
    }

    /// Used to wake up all blocked futures when the connection becomes closed for any reason
    pub(super) fn terminate(&mut self, reason: ConnectionError, shared: &Shared) {
        self.error = Some(reason);
        if let Some(sender) = self.on_handshake_data.take() {
            signal(sender, ());
        }
        wake_all(&mut self.blocked_writers);
        wake_all(&mut self.blocked_readers);
        shared.stream_budget_available.of(Dir::Uni).notify_waiters();
        shared.stream_budget_available.of(Dir::Bi).notify_waiters();
        shared.stream_incoming.of(Dir::Uni).notify_waiters();
        shared.stream_incoming.of(Dir::Bi).notify_waiters();
        shared.datagram_received.notify_waiters();
        shared.datagrams_unblocked.notify_waiters();
        if let Some(sender) = self.on_outcome.take() {
            signal(sender, HandshakeOutcome::Lost);
        }
        wake_all_notify(&mut self.stopped);
        shared.closed.notify_waiters();
    }

    pub(super) fn close(&mut self, error_code: VarInt, reason: Bytes, shared: &Shared) {
        self.inner.close(self.runtime.now(), error_code, reason);
        self.terminate(ConnectionError::LocallyClosed, shared);
        self.wake();
    }

    /// Close for a reason other than the application's explicit request
    pub(super) fn implicit_close(&mut self, shared: &Shared) {
        self.close(0u32.into(), Bytes::new(), shared);
    }

    /// Why the connection ended; only for a connection that has ended
    pub(super) fn close_reason(&self) -> ConnectionError {
        self.error.clone().unwrap_or_else(no_error)
    }
}

impl Drop for State {
    fn drop(&mut self) {
        if !self.inner.is_drained() {
            // Ensure the endpoint can tidy up
            drop(
                self.endpoint_events
                    .send((self.handle, proto::EndpointEvent::drained())),
            );
        }
    }
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("State")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

/// The error for a connection that ends for `reason`, and not because of the peer
pub(super) fn internal_error(reason: impl Into<String>) -> ConnectionError {
    ConnectionError::TransportError(proto::TransportError {
        code: proto::TransportErrorCode::INTERNAL_ERROR,
        frame: None,
        reason: reason.into(),
    })
}

/// The error for a connection that ended without one, which would be a bug in this crate
pub(super) fn no_error() -> ConnectionError {
    internal_error("connection ended without an error")
}

/// Sends `message` to a future that the application may have dropped, which is fine
fn signal<T>(sender: oneshot::Sender<T>, message: T) {
    drop(sender.send(message));
}

fn wake_stream(stream_id: StreamId, wakers: &mut FxHashMap<StreamId, Waker>) {
    if let Some(waker) = wakers.remove(&stream_id) {
        waker.wake();
    }
}

fn wake_all(wakers: &mut FxHashMap<StreamId, Waker>) {
    for (_, waker) in wakers.drain() {
        waker.wake();
    }
}

pub(crate) fn wake_stream_notify(
    stream_id: StreamId,
    wakers: &mut FxHashMap<StreamId, Arc<Notify>>,
) {
    if let Some(notify) = wakers.remove(&stream_id) {
        notify.notify_waiters();
    }
}

fn wake_all_notify(wakers: &mut FxHashMap<StreamId, Arc<Notify>>) {
    for (_, notify) in wakers.drain() {
        notify.notify_waiters();
    }
}
