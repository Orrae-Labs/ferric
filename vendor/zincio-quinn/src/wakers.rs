use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Wake, Waker},
};

use parking_lot::Mutex;

/// The tasks that wait until a socket is writable.
///
/// All connections of an endpoint send on one socket, for which the driver of `zincio` keeps one
/// waker.
#[derive(Debug, Default)]
pub(crate) struct WriteWakers {
    waiting: Mutex<BTreeMap<u64, Waker>>,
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
    /// An identity for one more that can wait.
    pub(crate) fn new_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Lets the task of `cx` wait for the driver, in place of the one that waited as `id`.
    pub(crate) fn wait(&self, id: u64, cx: &Context<'_>) {
        let replaced = self.waiting.lock().insert(id, cx.waker().clone());
        drop(replaced);
    }

    /// Forgets the task that waits as `id`.
    pub(crate) fn remove(&self, id: u64) {
        let task = self.waiting.lock().remove(&id);
        drop(task);
    }
}
