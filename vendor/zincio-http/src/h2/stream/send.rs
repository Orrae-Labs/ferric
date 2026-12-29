//! The response data between the task of a stream, which produces it, and the
//! connection task, which sends it as the flow-control windows of the peer
//! allow (RFC 9113 Section 6.9).
//!
//! A peer that opens no window would otherwise decide how much memory its
//! responses take, so a stream task waits before it takes more from the
//! handler. A stream with nothing queued never waits: responses that nobody
//! reads can use up the limit of the connection, but not stop another one.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

use parking_lot::Mutex;

use super::StreamMsg;

/// How much one stream may have queued before its task waits. The last chunk
/// may exceed it.
const STREAM_LIMIT: usize = 256 * 1024;

/// The same for all streams of a connection. Above it, each stream may still
/// have one chunk.
const CONNECTION_LIMIT: usize = 4 * 1024 * 1024;

/// What the streams of a connection have queued together.
#[derive(Clone, Default)]
pub(in crate::h2) struct ConnectionQueue(Arc<AtomicUsize>);

/// What one stream has queued.
pub(in crate::h2) struct SendQueue {
    connection: ConnectionQueue,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    queued: usize,
    /// The stream task, while it waits for room.
    task: Option<Waker>,
}

impl State {
    /// Whether the stream may queue more, when `limit` is what it may have.
    fn has_room(&self, connection: &ConnectionQueue, limit: usize) -> bool {
        self.queued == 0
            || (self.queued < limit && connection.0.load(Ordering::Relaxed) < CONNECTION_LIMIT)
    }
}

impl SendQueue {
    pub(in crate::h2) fn new(connection: ConnectionQueue) -> Self {
        Self {
            connection,
            state: Mutex::default(),
        }
    }

    /// Is ready when the stream task may queue more data.
    #[expect(
        clippy::needless_pass_by_ref_mut,
        reason = "`cx` has the type that every `poll` function takes"
    )]
    #[inline]
    pub(in crate::h2) fn poll_room(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.state.lock();
        if state.has_room(&self.connection, STREAM_LIMIT) {
            return Poll::Ready(());
        }
        // Only its own data can make room, and it has some.
        state.task = Some(cx.waker().clone());
        Poll::Pending
    }

    /// The stream task queues data.
    #[inline]
    pub(in crate::h2) fn add(&self, octets: usize) {
        self.state.lock().queued += octets;
        self.connection.0.fetch_add(octets, Ordering::Relaxed);
    }

    /// The connection task has sent data. The stream task goes on once half of
    /// its room is free, so that it doesn't wake up for each frame.
    #[inline]
    pub(in crate::h2) fn remove(&self, octets: usize) {
        let mut state = self.state.lock();
        state.queued -= octets;
        self.connection.0.fetch_sub(octets, Ordering::Relaxed);
        if state.has_room(&self.connection, STREAM_LIMIT / 2)
            && let Some(task) = state.task.take()
        {
            drop(state);
            task.wake();
        }
    }
}

impl Drop for SendQueue {
    fn drop(&mut self) {
        let queued = self.state.get_mut().queued;
        self.connection.0.fetch_sub(queued, Ordering::Relaxed);
    }
}

/// How the task of a stream reaches the connection task.
#[derive(Clone)]
pub(in crate::h2) struct ToConnection {
    pub(in crate::h2) messages: kanal::AsyncSender<StreamMsg>,
    /// Makes the connection task look for messages, so that responses are
    /// delivered even while the peer idles.
    pub(in crate::h2) wake: kanal::AsyncSender<()>,
    pub(in crate::h2) queue: Arc<SendQueue>,
}

impl ToConnection {
    /// Wakes the connection task.
    #[inline]
    pub(in crate::h2) fn wake(&self) {
        // It fails when a wake-up is already on its way.
        let _full = self.wake.try_send(());
    }

    /// The message that carries `data`, which counts as queued from now on.
    #[inline]
    pub(in crate::h2) fn data(&self, data: bytes::Bytes, end_stream: bool) -> StreamMsg {
        self.queue.add(data.len());
        StreamMsg::Data { data, end_stream }
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::atomic::AtomicBool, task::Wake};

    use super::*;

    #[derive(Default)]
    struct Woken(AtomicBool);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    /// Whether the stream has room. If not, the result tells later whether its
    /// task was woken.
    fn wait(queue: &SendQueue) -> Option<Arc<Woken>> {
        let woken = Arc::new(Woken::default());
        let waker = Waker::from(Arc::clone(&woken));
        queue
            .poll_room(&mut Context::from_waker(&waker))
            .is_pending()
            .then_some(woken)
    }

    #[test]
    fn a_stream_waits_until_half_of_its_room_is_free() {
        let queue = SendQueue::new(ConnectionQueue::default());
        queue.add(STREAM_LIMIT - 1);
        assert!(wait(&queue).is_none());
        queue.add(1);
        let woken = wait(&queue).expect("no room");
        queue.remove(STREAM_LIMIT / 2);
        assert!(!woken.0.load(Ordering::Relaxed));
        queue.remove(1);
        assert!(woken.0.load(Ordering::Relaxed));
        assert!(wait(&queue).is_none());
    }

    // Requirement: streams that use up the limit of the connection never keep
    // another one from sending, and leave their room when they end.
    #[test]
    fn a_full_connection_leaves_each_stream_one_chunk() {
        let connection = ConnectionQueue::default();
        let stalled = SendQueue::new(connection.clone());
        stalled.add(CONNECTION_LIMIT);
        let stream = SendQueue::new(connection);
        for _ in 0..3 {
            assert!(wait(&stream).is_none(), "nothing is queued");
            stream.add(10);
            let woken = wait(&stream).expect("one chunk is queued");
            stream.remove(9);
            assert!(!woken.0.load(Ordering::Relaxed));
            stream.remove(1);
            assert!(woken.0.load(Ordering::Relaxed));
        }
        drop(stalled);
        stream.add(10);
        assert!(wait(&stream).is_none());
    }
}
