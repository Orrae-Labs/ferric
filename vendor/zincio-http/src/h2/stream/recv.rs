//! The request body between the connection task, which receives it, and its
//! reader (RFC 9113 Section 6.9).
//!
//! The connection never waits for a reader: what a stream holds is bounded by
//! its flow-control window, and what all of them hold by the window of the
//! connection. The peer gets new credit only for octets that the reader took
//! or that nobody will read.

use std::{
    collections::VecDeque,
    sync::Arc,
    task::{Context, Poll, Waker},
};

use bytes::{Bytes, BytesMut};
use http::HeaderMap;
use parking_lot::Mutex;

/// DATA below this size is copied behind data that already waits. Each chunk
/// keeps the read buffer it arrived in, so a queue of small ones would hold
/// far more memory than the window that it counts against.
const COPY_BELOW: usize = 4096;

/// Copied data becomes a chunk of its own at this size.
const COPIED_CHUNK: usize = 16 * 1024;

/// The length of (part of) a frame, which always fits: a frame has at most
/// 2^24-1 octets.
#[inline]
pub(in crate::h2) fn octets(length: usize) -> u32 {
    u32::try_from(length).unwrap_or(u32::MAX)
}

/// The window of the connection, and the credit that it owes the peer.
struct Credit {
    /// What the peer may still send on all streams together.
    window: u32,
    /// For the window of the connection.
    connection: u32,
    /// For the window of each of these streams.
    streams: Vec<(u32, u32)>,
}

/// Collects the credit of every stream of a connection.
pub(in crate::h2) struct Credits {
    owed: Mutex<Credit>,
    /// Credit for the connection is announced from this amount, or from what
    /// the peer has left if that is less. Bodies that nobody reads can hold so
    /// much of the window that the others never get to this amount.
    threshold: u32,
    /// Wakes the connection.
    wake_tx: kanal::AsyncSender<()>,
}

impl Credits {
    #[inline]
    pub(in crate::h2) const fn new(window: u32, wake_tx: kanal::AsyncSender<()>) -> Self {
        Self {
            owed: Mutex::new(Credit {
                window,
                connection: 0,
                streams: Vec::new(),
            }),
            threshold: announce_from(window),
            wake_tx,
        }
    }

    /// Takes received octets from the window of the connection. Returns whether
    /// the peer was allowed to send as many.
    #[inline]
    pub(in crate::h2) fn receive(&self, octets: u32) -> bool {
        let mut owed = self.owed.lock();
        let left = owed.window.checked_sub(octets);
        owed.window = left.unwrap_or_default();
        drop(owed);
        left.is_some()
    }

    /// Whether the credit for the connection is large enough to announce.
    fn is_due(&self, owed: &Credit) -> bool {
        owed.connection > 0 && owed.connection >= self.threshold.min(owed.window)
    }

    /// Credit for octets that nobody will read.
    #[inline]
    pub(in crate::h2) fn discard(&self, octets: u32) {
        self.add(octets, None);
    }

    /// Returns whether there is enough to announce.
    #[inline]
    fn add(&self, octets: u32, stream: Option<(u32, u32)>) -> bool {
        let mut owed = self.owed.lock();
        owed.connection = owed.connection.saturating_add(octets);
        owed.streams.extend(stream);
        let is_due = self.is_due(&owed);
        drop(owed);
        stream.is_some() || is_due
    }

    /// Like [`Self::add`], from outside of the connection task.
    #[inline]
    fn add_and_wake(&self, octets: u32, stream: Option<(u32, u32)>) {
        if self.add(octets, stream) {
            // It fails when a wake-up is already on its way.
            let _full = self.wake_tx.try_send(());
        }
    }

    /// Hands out the credit that is large enough to announce.
    #[inline]
    pub(in crate::h2) fn announce(&self, mut announce: impl FnMut(u32, u32)) {
        let mut owed = self.owed.lock();
        if self.is_due(&owed) {
            let octets = std::mem::take(&mut owed.connection);
            owed.window = owed.window.saturating_add(octets);
            announce(0, octets);
        }
        for (stream_id, octets) in owed.streams.drain(..) {
            announce(stream_id, octets);
        }
    }
}

/// Credit is announced once it reaches half of a window. The peer then always
/// has the other half, and small reads don't cost a frame each.
const fn announce_from(window: u32) -> u32 {
    if window < 2 { 1 } else { window / 2 }
}

/// How far the request body has come.
enum Phase {
    /// More may arrive.
    Open,
    /// The peer ended it, with these trailers.
    Ended(Option<HeaderMap>),
    /// The reader got all of it.
    Done,
    /// The stream ended before the body did.
    Broken,
}

struct State {
    chunks: VecDeque<Bytes>,
    /// Small data behind `chunks`.
    copied: BytesMut,
    phase: Phase,
    /// Credit for the stream that is not announced yet.
    owed: u32,
    reader: Reader,
}

enum Reader {
    Idle,
    Waiting(Waker),
    Gone,
}

struct Shared {
    stream_id: u32,
    /// Credit for the stream is announced from this amount.
    threshold: u32,
    credits: Arc<Credits>,
    state: Mutex<State>,
}

impl State {
    /// Drops what waits for the reader and returns its size.
    fn clear(&mut self) -> u32 {
        let waiting = self.chunks.iter().map(Bytes::len).sum::<usize>() + self.copied.len();
        self.chunks = VecDeque::new();
        self.copied = BytesMut::new();
        octets(waiting)
    }

    fn push(&mut self, data: Bytes) {
        let waiting = !self.chunks.is_empty() || !self.copied.is_empty();
        if waiting && data.len() < COPY_BELOW {
            self.copied.extend_from_slice(&data);
            if self.copied.len() >= COPIED_CHUNK {
                self.chunks.push_back(self.copied.split().freeze());
            }
            return;
        }
        if !self.copied.is_empty() {
            self.chunks.push_back(self.copied.split().freeze());
        }
        self.chunks.push_back(data);
    }

    fn pop(&mut self) -> Option<Bytes> {
        self.chunks
            .pop_front()
            .or_else(|| (!self.copied.is_empty()).then(|| self.copied.split().freeze()))
    }

    fn take_waker(&mut self) -> Option<Waker> {
        if matches!(self.reader, Reader::Waiting(_))
            && let Reader::Waiting(waker) = std::mem::replace(&mut self.reader, Reader::Idle)
        {
            return Some(waker);
        }
        None
    }
}

impl Shared {
    /// Adds credit for the stream, and returns it once there is enough to
    /// announce. The peer needs none after the end of the body.
    fn owe_stream(&self, state: &mut State, octets: u32) -> Option<(u32, u32)> {
        if !matches!(state.phase, Phase::Open) {
            return None;
        }
        state.owed = state.owed.saturating_add(octets);
        (state.owed >= self.threshold).then(|| (self.stream_id, std::mem::take(&mut state.owed)))
    }
}

/// The two halves of a request body. The peer may send `window` octets of it.
pub(in crate::h2) fn body_channel(
    stream_id: u32,
    window: u32,
    credits: Arc<Credits>,
) -> (BodySender, BodyReader) {
    let shared = Arc::new(Shared {
        stream_id,
        threshold: announce_from(window),
        credits,
        state: Mutex::new(State {
            chunks: VecDeque::new(),
            copied: BytesMut::new(),
            phase: Phase::Open,
            owed: 0,
            reader: Reader::Idle,
        }),
    });
    (BodySender(Arc::clone(&shared)), BodyReader(shared))
}

/// The connection's half. Dropping it before [`Self::end`] tells the reader
/// that the rest of the body is missing.
pub(in crate::h2) struct BodySender(Arc<Shared>);

impl BodySender {
    /// Queues the payload of a DATA frame, which also had `padding` octets.
    #[inline]
    pub(in crate::h2) fn push(&self, data: Bytes, padding: u32) {
        let mut state = self.0.state.lock();
        if matches!(state.reader, Reader::Gone) {
            drop(state);
            self.0
                .credits
                .discard(octets(data.len()).saturating_add(padding));
            return;
        }
        if padding > 0 {
            let stream = self.0.owe_stream(&mut state, padding);
            self.0.credits.add(padding, stream);
        }
        if data.is_empty() {
            return;
        }
        state.push(data);
        let waker = state.take_waker();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// The peer sent all of the body.
    #[inline]
    pub(in crate::h2) fn end(&self, trailers: Option<HeaderMap>) {
        self.finish(Phase::Ended(trailers));
    }

    fn finish(&self, phase: Phase) {
        let mut state = self.0.state.lock();
        if !matches!(state.phase, Phase::Open) {
            return;
        }
        if matches!(phase, Phase::Broken) {
            self.0.credits.add_and_wake(state.clear(), None);
        }
        state.phase = phase;
        let waker = state.take_waker();
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl Drop for BodySender {
    fn drop(&mut self) {
        self.finish(Phase::Broken);
    }
}

/// One step of a request body.
pub(in crate::h2) enum BodyEvent {
    Data(Bytes),
    Trailers(HeaderMap),
    End,
    /// The stream ended before the body did.
    Broken,
}

/// The reader's half. Dropping it early gives the peer credit for the rest.
pub(in crate::h2) struct BodyReader(Arc<Shared>);

impl BodyReader {
    #[expect(
        clippy::needless_pass_by_ref_mut,
        reason = "`cx` has the type that every `poll` function takes"
    )]
    pub(in crate::h2) fn poll_next(&self, cx: &mut Context<'_>) -> Poll<BodyEvent> {
        let mut state = self.0.state.lock();
        if let Some(data) = state.pop() {
            let length = octets(data.len());
            let stream = self.0.owe_stream(&mut state, length);
            drop(state);
            self.0.credits.add_and_wake(length, stream);
            return Poll::Ready(BodyEvent::Data(data));
        }
        let event = match &mut state.phase {
            Phase::Open => {
                if !matches!(&state.reader, Reader::Waiting(waker) if waker.will_wake(cx.waker())) {
                    state.reader = Reader::Waiting(cx.waker().clone());
                }
                Poll::Pending
            }
            Phase::Ended(trailers) => {
                let trailers = trailers.take();
                state.phase = Phase::Done;
                Poll::Ready(trailers.map_or(BodyEvent::End, BodyEvent::Trailers))
            }
            Phase::Done => Poll::Ready(BodyEvent::End),
            Phase::Broken => Poll::Ready(BodyEvent::Broken),
        };
        drop(state);
        event
    }
}

impl Drop for BodyReader {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.reader = Reader::Gone;
        let waiting = state.clear();
        drop(state);
        self.0.credits.add_and_wake(waiting, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel(window: u32) -> (BodySender, BodyReader, Arc<Credits>) {
        let (wake_tx, _) = kanal::bounded_async(1);
        let credits = Arc::new(Credits::new(1, wake_tx));
        // Everything is announced at once.
        assert!(credits.receive(1));
        let (sender, reader) = body_channel(1, window, Arc::clone(&credits));
        (sender, reader, credits)
    }

    fn announced(credits: &Credits) -> Vec<(u32, u32)> {
        let mut announced = Vec::new();
        credits.announce(|stream_id, octets| announced.push((stream_id, octets)));
        announced
    }

    fn next(reader: &BodyReader) -> Poll<BodyEvent> {
        reader.poll_next(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn credit_comes_with_the_reader_and_once() {
        let (sender, reader, credits) = channel(100);
        sender.push(Bytes::from(vec![0; 40]), 0);
        assert_eq!(announced(&credits), [], "nothing was read");
        assert!(matches!(next(&reader), Poll::Ready(BodyEvent::Data(_))));
        assert_eq!(announced(&credits), [(0, 40)], "below half of the window");
        sender.push(Bytes::from(vec![0; 10]), 0);
        assert!(matches!(next(&reader), Poll::Ready(BodyEvent::Data(_))));
        assert_eq!(announced(&credits), [(0, 10), (1, 50)]);
        assert_eq!(announced(&credits), []);
    }

    // Requirement: credit is announced in large amounts, but the peer never
    // waits for credit that is held back.
    #[test]
    fn a_peer_without_room_gets_all_of_its_credit() {
        let (wake_tx, _) = kanal::bounded_async(1);
        let credits = Credits::new(100, wake_tx);
        assert!(credits.receive(10));
        credits.discard(10);
        assert_eq!(announced(&credits), [], "90 are left");
        // Stalled bodies hold 80 of them.
        assert!(credits.receive(80));
        assert_eq!(announced(&credits), [(0, 10)], "10 are left");
        assert!(credits.receive(20));
        credits.discard(1);
        assert_eq!(announced(&credits), [(0, 1)], "none are left");
        assert!(!credits.receive(2));
    }

    #[test]
    fn padding_is_credited_at_once() {
        let (sender, _reader, credits) = channel(100);
        sender.push(Bytes::new(), 60);
        assert_eq!(announced(&credits), [(0, 60), (1, 60)]);
    }

    #[test]
    fn unread_data_is_credited_when_either_half_goes() {
        let (sender, reader, credits) = channel(100);
        sender.push(Bytes::from(vec![0; 40]), 0);
        drop(reader);
        assert_eq!(announced(&credits), [(0, 40)]);
        sender.push(Bytes::from(vec![0; 7]), 1);
        assert_eq!(announced(&credits), [(0, 8)], "nobody reads it");

        let (sender, reader, credits) = channel(100);
        sender.push(Bytes::from(vec![0; 40]), 0);
        drop(sender);
        assert_eq!(announced(&credits), [(0, 40)]);
        assert!(matches!(next(&reader), Poll::Ready(BodyEvent::Broken)));
        drop(reader);
        assert_eq!(announced(&credits), []);
    }

    #[test]
    fn a_complete_body_outlives_its_stream() {
        let (sender, reader, _credits) = channel(100);
        sender.push(Bytes::from_static(b"body"), 0);
        sender.end(None);
        drop(sender);
        assert!(matches!(
            next(&reader),
            Poll::Ready(BodyEvent::Data(data)) if data == "body"
        ));
        assert!(matches!(next(&reader), Poll::Ready(BodyEvent::End)));
        assert!(matches!(next(&reader), Poll::Ready(BodyEvent::End)));
    }

    #[test]
    fn small_waiting_data_is_joined_and_large_data_is_not_copied() {
        let (sender, reader, _credits) = channel(1 << 20);
        let large = Bytes::from(vec![1; COPY_BELOW]);
        sender.push(large.clone(), 0);
        for _ in 0..1000 {
            sender.push(Bytes::from_static(b"x"), 0);
        }
        sender.push(large.clone(), 0);
        sender.end(None);
        let mut chunks = Vec::new();
        while let Poll::Ready(BodyEvent::Data(data)) = next(&reader) {
            chunks.push(data);
        }
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].as_ptr(), large.as_ptr());
        assert_eq!(chunks[1], vec![b'x'; 1000]);
        assert_eq!(chunks[2].as_ptr(), large.as_ptr());
    }
}
