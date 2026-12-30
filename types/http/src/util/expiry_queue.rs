use std::cmp::Ordering;
use std::collections::BinaryHeap;

/// Keys ordered by deadline.
///
/// Finds the entries of a map that may have expired without a scan of the map.
/// When an entry gets a later deadline, its key can stay in the queue with the
/// old one: the owner looks at the entry once that is due, and queues the key
/// again if the entry has not expired.
#[derive(Debug)]
pub struct ExpiryQueue<K, T> {
    heap: BinaryHeap<QueuedKey<K, T>>,
}

impl<K, T: Ord> ExpiryQueue<K, T> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            heap: BinaryHeap::new(),
        }
    }

    pub fn push(&mut self, deadline: T, key: K) {
        self.heap.push(QueuedKey { deadline, key });
    }

    /// Takes the key with the earliest deadline if that is not after `now`.
    pub fn pop_due(&mut self, now: &T) -> Option<K> {
        if self.heap.peek()?.deadline > *now {
            return None;
        }
        self.heap.pop().map(|queued| queued.key)
    }

    /// The earliest deadline of all keys.
    #[must_use]
    pub fn next_deadline(&self) -> Option<&T> {
        self.heap.peek().map(|queued| &queued.deadline)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.heap.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }
}

impl<K, T: Ord> Default for ExpiryQueue<K, T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Ordered by deadline only, the earliest last, because `BinaryHeap` gives the
/// greatest first.
#[derive(Debug)]
struct QueuedKey<K, T> {
    deadline: T,
    key: K,
}

impl<K, T: Ord> Ord for QueuedKey<K, T> {
    fn cmp(&self, other: &Self) -> Ordering {
        other.deadline.cmp(&self.deadline)
    }
}

impl<K, T: Ord> PartialOrd for QueuedKey<K, T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<K, T: Ord> PartialEq for QueuedKey<K, T> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl<K, T: Ord> Eq for QueuedKey<K, T> {}

#[cfg(test)]
mod tests {
    use super::ExpiryQueue;

    #[test]
    fn due_keys_come_out_earliest_first() {
        let mut queue = ExpiryQueue::new();
        for (deadline, key) in [(5, "e"), (1, "a"), (3, "c")] {
            queue.push(deadline, key);
        }
        assert_eq!(queue.next_deadline(), Some(&1));
        assert_eq!(queue.pop_due(&0), None);
        assert_eq!(queue.pop_due(&3), Some("a"));
        assert_eq!(queue.pop_due(&3), Some("c"));
        assert_eq!(queue.pop_due(&3), None);
        assert_eq!(queue.len(), 1);
    }
}
