//! The order in which streams with data to send get their turn

use std::collections::BinaryHeap;

use crate::StreamId;

/// One in this many turns goes to the stream that has waited the longest, whatever its priority. So
/// each stream goes on, and its peer doesn't take it for dead.
const FAIR_TURN: u64 = 8;

/// A queue of streams with pending outgoing data, sorted by priority
pub(super) struct PendingStreamsQueue {
    streams: BinaryHeap<PendingStream>,
    /// The next stream to write out. This is `Some` when `TransportConfig::send_fairness(false)` and writing a stream is
    /// interrupted while the stream still has some pending data. See `reinsert_pending()`.
    next: Option<PendingStream>,
    /// A monotonically decreasing counter, used to implement round-robin scheduling for streams of the same priority.
    /// Underflowing is not a practical concern, as it is initialized to `u64::MAX` and only decremented by 1 in `push_pending`
    recency: u64,
    /// How many times a stream was taken from `streams`
    turns: u64,
}

impl PendingStreamsQueue {
    pub(super) const fn new() -> Self {
        Self {
            streams: BinaryHeap::new(),
            next: None,
            recency: u64::MAX,
            turns: 0,
        }
    }

    /// Reinsert a stream that was pending and still contains unsent data.
    pub(super) fn reinsert_pending(&mut self, id: StreamId, priority: i32) {
        assert!(self.next.is_none());

        self.next = Some(PendingStream {
            priority,
            recency: self.recency, // the value here doesn't really matter
            id,
        });
    }

    /// Push a pending stream ID with the given priority, queued after any already-queued streams for the priority
    pub(super) fn push_pending(&mut self, id: StreamId, priority: i32) {
        // Note that in the case where fairness is disabled, if we have a reinserted stream we don't
        // bump it even if priority > next.priority. In order to minimize fragmentation we
        // always try to complete a stream once part of it has been written.

        // As the recency counter is monotonically decreasing, we know that using its value to sort this stream will queue it
        // after all other queued streams of the same priority.
        // This is enough to implement round-robin scheduling for streams that are still pending even after being handled,
        // as in that case they are removed from the `BinaryHeap`, handled, and then immediately reinserted.
        self.recency -= 1;
        self.streams.push(PendingStream {
            priority,
            recency: self.recency,
            id,
        });
    }

    /// Applies the new priority of a stream that may be in the queue. It keeps its place among the
    /// streams that have the same one.
    pub(super) fn set_priority(&mut self, id: StreamId, priority: i32) {
        let Some(stream) = self.streams.iter().find(|stream| stream.id == id) else {
            return;
        };
        if stream.priority == priority {
            return;
        }
        let recency = stream.recency;
        self.streams.retain(|stream| stream.id != id);
        self.streams.push(PendingStream {
            priority,
            recency,
            id,
        });
    }

    pub(super) fn pop(&mut self) -> Option<PendingStream> {
        if let Some(next) = self.next.take() {
            return Some(next);
        }
        self.turns = self.turns.wrapping_add(1);
        let first = self.streams.peek()?;
        if self.turns.is_multiple_of(FAIR_TURN)
            && let Some(oldest) = self.streams.iter().max_by_key(|stream| stream.recency)
            && oldest.id != first.id
        {
            let oldest = oldest.clone();
            self.streams.retain(|stream| stream.id != oldest.id);
            return Some(oldest);
        }
        self.streams.pop()
    }

    pub(super) fn clear(&mut self) {
        self.next = None;
        self.streams.clear();
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &PendingStream> {
        self.next.iter().chain(self.streams.iter())
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.streams.len() + usize::from(self.next.is_some())
    }
}

/// The [`StreamId`] of a stream with pending data queued, ordered by its priority and recency
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct PendingStream {
    /// The priority of the stream
    // Note that this field should be kept above the `recency` field, in order for the `Ord` derive to be correct
    // (See https://doc.rust-lang.org/stable/std/cmp/trait.Ord.html#derivable)
    priority: i32,
    /// A tie-breaker for streams of the same priority, used to improve fairness by implementing round-robin scheduling:
    /// Larger values are prioritized, so it is initialised to `u64::MAX`, and when a stream writes data, we know
    /// that it currently has the highest recency value, so it is deprioritized by setting its recency to 1 less than the
    /// previous lowest recency value, such that all other streams of this priority will get processed once before we get back
    /// round to this one
    recency: u64,
    /// The ID of the stream
    // The way this type is used ensures that every instance has a unique `recency` value, so this field should be kept below
    // the `priority` and `recency` fields, so that it does not interfere with the behaviour of the `Ord` derive
    pub(super) id: StreamId,
}
