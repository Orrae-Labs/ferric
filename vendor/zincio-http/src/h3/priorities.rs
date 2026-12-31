//! The priorities of the requests of a connection (RFC 9218). QUIC sends in their
//! order.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, Weak};

use http::HeaderMap;
use parking_lot::Mutex;
use rustc_hash::FxHashMap;

use crate::h3::stream::RequestStream;
use crate::priority::Priority;

/// How many requests that have not come yet can have a priority. The client may send
/// more, which are ignored (Section 7).
const MAX_EARLY: usize = 128;

#[derive(Default)]
struct Entry {
    /// `None` until the headers of the request or a frame tell.
    priority: Option<Priority>,
    /// Set once the stream is known to be a request.
    stream: Option<Weak<Mutex<RequestStream>>>,
}

impl Entry {
    fn set(&mut self, id: u64, priority: Priority) {
        self.priority = Some(priority);
        if let Some(stream) = self.stream.as_ref().and_then(Weak::upgrade) {
            stream.lock().set_priority(priority.for_quic(id));
        }
    }
}

/// What the driver of a connection and its request tasks know of priorities.
#[derive(Default)]
pub(super) struct Priorities {
    /// The client has sent a priority on this connection.
    client_prioritizes: bool,
    /// The lowest request stream that has not been accepted yet.
    next_id: u64,
    entries: FxHashMap<u64, Entry>,
}

impl Priorities {
    /// A `PRIORITY_UPDATE` frame for a request stream (Section 7.2). It overrides the
    /// headers of the request, and those of a response that has begun. A malformed
    /// value has no effect.
    pub(super) fn update(&mut self, id: u64, value: &[u8]) {
        let Some(priority) = Priority::parse(value) else {
            return;
        };
        self.client_prioritizes = true;
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.set(id, priority);
            return;
        }
        let early = self.entries.keys().filter(|id| **id >= self.next_id);
        if id >= self.next_id && early.count() < MAX_EARLY {
            self.entries.entry(id).or_default().set(id, priority);
        }
    }
}

/// The priority of one request, until it is dropped.
pub(super) struct RequestPriority {
    id: u64,
    all: Rc<RefCell<Priorities>>,
}

impl RequestPriority {
    /// Registers an accepted stream. They come in the order of their IDs.
    pub(super) fn new(id: u64, all: Rc<RefCell<Priorities>>) -> Self {
        {
            let mut all = all.borrow_mut();
            all.next_id = all.next_id.max(id.saturating_add(4));
            all.entries.entry(id).or_default();
        }
        Self { id, all }
    }

    /// Lets the priorities take effect on the stream.
    pub(super) fn attach(&self, stream: &Arc<Mutex<RequestStream>>) {
        if let Some(entry) = self.all.borrow_mut().entries.get_mut(&self.id) {
            entry.stream = Some(Arc::downgrade(stream));
        }
    }

    /// Applies the headers of the request, unless a frame came before them. Returns
    /// the priority for other streams that belong to the request.
    pub(super) fn begin(&self, headers: &HeaderMap) -> i32 {
        let mut all = self.all.borrow_mut();
        let priority = Priority::of_request(headers, &mut all.client_prioritizes);
        let Some(entry) = all.entries.get_mut(&self.id) else {
            return priority.for_quic(self.id);
        };
        let priority = entry.priority.unwrap_or(priority);
        entry.set(self.id, priority);
        priority.for_quic(self.id)
    }

    /// Applies the headers of the response.
    pub(super) fn respond(&self, headers: &HeaderMap) {
        if let Some(entry) = self.all.borrow_mut().entries.get_mut(&self.id)
            && let Some(priority) = entry.priority
        {
            entry.set(self.id, priority.with_response(headers));
        }
    }
}

impl Drop for RequestPriority {
    fn drop(&mut self) {
        self.all.borrow_mut().entries.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(all: &Rc<RefCell<Priorities>>, id: u64) -> Option<Priority> {
        all.borrow().entries.get(&id)?.priority
    }

    #[test]
    fn a_frame_before_the_request_counts_more_than_its_headers() {
        let all = Rc::new(RefCell::new(Priorities::default()));
        all.borrow_mut().update(4, b"u=1");
        let headers = HeaderMap::from_iter([(
            http::HeaderName::from_static("priority"),
            http::HeaderValue::from_static("u=5, i"),
        )]);
        let first = RequestPriority::new(0, Rc::clone(&all));
        first.begin(&headers);
        let second = RequestPriority::new(4, Rc::clone(&all));
        second.begin(&headers);
        let urgency = |id| of(&all, id).map(|priority| priority.urgency);
        assert_eq!((urgency(0), urgency(4)), (Some(5), Some(1)));

        all.borrow_mut().update(0, b"u=");
        assert_eq!(urgency(0), Some(5), "a malformed value");
        all.borrow_mut().update(0, b"u=0");
        assert_eq!(urgency(0), Some(0));
        first.respond(&headers);
        assert_eq!(urgency(0), Some(5));

        drop(first);
        all.borrow_mut().update(0, b"u=0");
        assert_eq!(of(&all, 0), None, "the request is over");
    }

    #[test]
    fn early_priorities_are_limited() {
        let all = Rc::new(RefCell::new(Priorities::default()));
        for index in 0..1000 {
            all.borrow_mut().update(index * 4, b"u=1");
        }
        assert_eq!(all.borrow().entries.len(), MAX_EARLY);
    }
}
