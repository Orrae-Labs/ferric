use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Wake, Waker},
};

use parking_lot::Mutex;

/// One of those that wait for a socket, for as long as it exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct WaiterId(u64);

/// The tasks that wait until a socket is writable.
///
/// All connections of an endpoint send on one socket, for which the driver of `zincio` keeps one
/// waker.
#[derive(Debug, Default)]
pub(crate) struct WriteWakers {
    waiting: Mutex<BTreeMap<WaiterId, Waker>>,
    next_id: AtomicU64,
}

impl Wake for WriteWakers {
    fn wake(self: Arc<Self>) {
        let tasks = std::mem::take(&mut *self.waiting.lock());
        for task in tasks.into_values() {
            task.wake();
        }
    }
}

impl WriteWakers {
    pub(crate) fn new_waiter(&self) -> WaiterId {
        WaiterId(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    /// Lets the task of `cx` wait for the driver, in place of the one that waited as `waiter`.
    pub(crate) fn wait(&self, waiter: WaiterId, cx: &Context<'_>) {
        let replaced = self.waiting.lock().insert(waiter, cx.waker().clone());
        drop(replaced);
    }

    pub(crate) fn remove(&self, waiter: WaiterId) {
        let task = self.waiting.lock().remove(&waiter);
        drop(task);
    }
}
