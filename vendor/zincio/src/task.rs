//! Tasks, and the queues through which they are woken.
//!
//! A [`Task`] is what a waker holds, so any thread can own the last reference to it. It
//! therefore only names its future. The future itself stays in the [`Scheduler`] of its
//! runtime, in a part that no other thread can reach.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::atomic::{fence, AtomicBool, Ordering};
use std::sync::Arc;
use std::task::Wake;

use crossbeam_queue::SegQueue;
use futures_util::future::LocalBoxFuture;
use slab::Slab;

use crate::driver::AnyInterruptor;

/// Inline capacity for the `next` fast-path queue, used to optimize the
/// runtime overhead for short task bursts.
const NEXT_TASK_INLINE_CAP: usize = 8;

/// The key of a future in [`Local::futures`]. It is valid as long as its [`Task`].
type FutureKey = usize;

/// What the runtime takes from its queues.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Message {
    /// Poll the task.
    Run(Arc<Task>),
    /// Nothing can wake the task of this future any more: drop it.
    Release(FutureKey),
}

/// A spawned task, as its wakers see it.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Task {
    pub(crate) future: FutureKey,
    queued: AtomicBool,
    scheduler: Arc<Scheduler>,
}

impl Wake for Task {
    #[inline]
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    #[inline]
    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(local) = self.scheduler.local() {
            if !self.queued.swap(true, Ordering::Relaxed) && !self.scheduler.is_closed() {
                local.push_woken(Arc::clone(self));
            }
        } else {
            self.wake_remotely();
        }
    }
}

impl Task {
    fn wake_remotely(self: &Arc<Self>) {
        // Pairs with `mark_dequeued`: if the task is queued already, the poll that takes it
        // off the queue sees everything written before this wake.
        if !self.queued.swap(true, Ordering::AcqRel) {
            self.scheduler.remote.push(Message::Run(Arc::clone(self)));
        }
        self.scheduler.notify();
    }

    #[inline]
    fn mark_dequeued(&self) {
        self.queued.swap(false, Ordering::AcqRel);
    }
}

impl Drop for Task {
    #[inline]
    fn drop(&mut self) {
        if self.scheduler.is_closed() {
            return;
        }
        if let Some(local) = self.scheduler.local() {
            local.release(self.future);
        } else {
            self.scheduler.remote.push(Message::Release(self.future));
            self.scheduler.notify();
        }
    }
}

/// The part of a [`Scheduler`] that belongs to the thread of the runtime.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Local {
    /// The first few tasks that were woken, polled before all others.
    next: RefCell<VecDeque<Arc<Task>>>,
    ready: RefCell<VecDeque<Message>>,
    /// The future of each task: `None` while it is polled and after it has finished.
    futures: RefCell<Slab<Option<LocalBoxFuture<'static, ()>>>>,
}

impl Local {
    #[inline]
    fn push_woken(&self, task: Arc<Task>) {
        let mut next = self.next.borrow_mut();
        if next.len() < NEXT_TASK_INLINE_CAP {
            next.push_back(task);
        } else {
            self.ready.borrow_mut().push_back(Message::Run(task));
        }
    }

    /// Frees the place of a future whose [`Task`] is gone.
    ///
    /// A future that has not finished is only dropped by the runtime loop: a waker can be
    /// dropped anywhere, also where the code of the future must not run.
    #[inline]
    fn release(&self, key: FutureKey) {
        let mut futures = self.futures.borrow_mut();
        if futures.get(key).is_some_and(Option::is_none) {
            futures.remove(key);
        } else {
            self.ready.borrow_mut().push_back(Message::Release(key));
        }
    }

    /// Takes the future of a task out, to poll it. Returns `None` if it has finished.
    #[inline]
    pub(crate) fn take_future(&self, key: FutureKey) -> Option<LocalBoxFuture<'static, ()>> {
        self.futures.borrow_mut().get_mut(key)?.take()
    }

    /// Puts a future back that has not finished.
    #[inline]
    pub(crate) fn put_future_back(&self, key: FutureKey, future: LocalBoxFuture<'static, ()>) {
        if let Some(place) = self.futures.borrow_mut().get_mut(key) {
            *place = Some(future);
        }
    }

    /// Drops the future of a [`Message::Release`].
    pub(crate) fn drop_future(&self, key: FutureKey) {
        let future = self.futures.borrow_mut().try_remove(key);
        // This runs the code of the future, which is why the futures are free again.
        drop(future);
    }
}

/// The queues of a runtime, shared with every waker of its tasks.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Scheduler {
    thread_id: std::thread::ThreadId,
    /// Reached only through [`Scheduler::local`].
    local: Local,
    /// What other threads have sent.
    remote: SegQueue<Message>,
    /// Whether the runtime waits in the driver, or is about to.
    waiting: AtomicBool,
    interrupt_pending: AtomicBool,
    /// Whether the runtime is gone. Nothing is queued any more then: a queued task and its
    /// scheduler would keep each other alive.
    closed: AtomicBool,
    interruptor: AnyInterruptor,
}

// SAFETY: all fields but `local` are `Send` and `Sync`. `local` is private, and only
// `Scheduler::local` hands out a reference to it, on the thread that created the scheduler.
// Another thread can still drop it with the last `Arc`. There is nothing in it by then that is
// bound to a thread: the runtime owns an `Arc` until it has called `close`, which drops every
// future, and `spawn` stores none after that.
#[expect(
    unsafe_code,
    clippy::non_send_fields_in_send_ty,
    reason = "the wakers of a task are `Send`, and they hold the scheduler of its `!Send` future"
)]
unsafe impl Send for Scheduler {}
// SAFETY: as for `Send`.
#[expect(
    unsafe_code,
    reason = "the wakers of a task are `Sync`, and they hold the scheduler of its `!Send` future"
)]
unsafe impl Sync for Scheduler {}

impl Scheduler {
    pub(crate) fn new(interruptor: AnyInterruptor) -> Self {
        Self {
            thread_id: std::thread::current().id(),
            local: Local {
                next: RefCell::new(VecDeque::with_capacity(NEXT_TASK_INLINE_CAP)),
                ready: RefCell::new(VecDeque::with_capacity(4096)),
                futures: RefCell::new(Slab::new()),
            },
            remote: SegQueue::new(),
            waiting: AtomicBool::new(false),
            interrupt_pending: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            interruptor,
        }
    }

    /// Returns whether the caller is on the thread of the runtime.
    #[inline]
    pub(crate) fn is_local(&self) -> bool {
        std::thread::current().id() == self.thread_id
    }

    /// Returns the part that belongs to the thread of the runtime, or `None` on another thread.
    #[inline]
    pub(crate) fn local(&self) -> Option<&Local> {
        self.is_local().then_some(&self.local)
    }

    #[inline]
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Wakes the runtime if it waits, after this thread has stored something for it.
    #[inline]
    pub(crate) fn notify(&self) {
        // Pairs with the fences in `start_waiting` and `close`: either this thread sees that
        // the runtime waits or is gone, or the runtime sees what was stored.
        fence(Ordering::SeqCst);
        if self.is_closed() {
            self.clear_remote();
        } else if self.waiting.load(Ordering::Acquire)
            && !self.interrupt_pending.swap(true, Ordering::AcqRel)
        {
            self.interruptor.interrupt();
        }
    }

    /// Announces that the runtime is about to wait. It must look for work once more after this.
    #[inline]
    pub(crate) fn start_waiting(&self) {
        self.interrupt_pending.store(false, Ordering::Release);
        self.waiting.store(true, Ordering::Release);
        // Another thread stores its work and then reads `waiting`. Without a full fence on
        // both sides, each side can miss the store of the other.
        fence(Ordering::SeqCst);
    }

    #[inline]
    pub(crate) fn stop_waiting(&self) {
        self.waiting.store(false, Ordering::Release);
        self.interrupt_pending.store(false, Ordering::Release);
    }

    /// Adds a task and queues it. A runtime that is gone drops the future at once.
    ///
    /// # Panics
    /// Panics on another thread than that of the runtime.
    #[expect(
        clippy::expect_used,
        reason = "only the runtime calls this, and it is `!Send`"
    )]
    #[inline]
    pub(crate) fn spawn(self: &Arc<Self>, future: LocalBoxFuture<'static, ()>) {
        let local = self.local().expect("a runtime stays on its thread");
        if self.is_closed() {
            return;
        }
        let future = local.futures.borrow_mut().insert(Some(future));
        let task = Arc::new(Task {
            future,
            queued: AtomicBool::new(true),
            scheduler: Arc::clone(self),
        });
        local.ready.borrow_mut().push_back(Message::Run(task));
    }

    /// Takes up to `budget` messages off the queues.
    #[inline]
    pub(crate) fn drain_ready(&self, local: &Local, batch: &mut Vec<Message>, budget: usize) {
        let next = std::iter::from_fn(|| local.next.borrow_mut().pop_front().map(Message::Run));
        let remote = std::iter::from_fn(|| self.remote.pop());
        let ready = std::iter::from_fn(|| local.ready.borrow_mut().pop_front());
        batch.extend(
            next.chain(remote)
                .chain(ready)
                .take(budget)
                .inspect(|message| {
                    if let Message::Run(task) = message {
                        task.mark_dequeued();
                    }
                }),
        );
    }

    #[inline]
    pub(crate) fn has_ready(&self, local: &Local) -> bool {
        !local.next.borrow().is_empty()
            || !self.remote.is_empty()
            || !local.ready.borrow().is_empty()
    }

    /// Drops the futures of all tasks, with what they hold (sockets, timers, wakers of other
    /// tasks), and refuses new ones. The runtime calls this before it goes.
    ///
    /// # Panics
    /// Panics on another thread than that of the runtime.
    #[expect(
        clippy::expect_used,
        reason = "only the runtime calls this, and it is `!Send`"
    )]
    pub(crate) fn close(&self) {
        let local = self.local().expect("a runtime stays on its thread");
        // A future dropped here may spawn more tasks.
        loop {
            let futures: Vec<_> = local
                .futures
                .borrow_mut()
                .iter_mut()
                .filter_map(|(_, future)| future.take())
                .collect();
            if futures.is_empty() {
                break;
            }
            drop(futures);
        }

        self.closed.store(true, Ordering::Release);
        // Pairs with the fence in `notify`: a thread that still queues something either sees
        // that the runtime is gone, or has its message removed here.
        fence(Ordering::SeqCst);
        local.futures.take();
        local.next.take();
        local.ready.take();
        self.clear_remote();
    }

    fn clear_remote(&self) {
        while self.remote.pop().is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::future::poll_fn;
    use std::rc::Rc;
    use std::sync::{mpsc, Arc, Weak};
    use std::task::{Poll, Waker};
    use std::thread::ThreadId;

    use super::{Message, Scheduler};
    use crate::driver::AnyDriver;
    use crate::executor::Runtime;

    /// Tells on which thread it is dropped.
    struct DropThread(
        mpsc::Sender<ThreadId>,
        #[expect(unused, reason = "it makes the future `!Send`")] Rc<()>,
    );

    impl Drop for DropThread {
        fn drop(&mut self) {
            self.0.send(std::thread::current().id()).unwrap();
        }
    }

    fn scheduler() -> Arc<Scheduler> {
        Arc::new(Scheduler::new(AnyDriver::new_mock().get_interruptor()))
    }

    /// Polls what is queued, and returns the wakers of the tasks that have not finished.
    fn run_ready(scheduler: &Scheduler) -> Vec<Waker> {
        let local = scheduler.local().unwrap();
        let mut batch = Vec::new();
        scheduler.drain_ready(local, &mut batch, 256);
        let mut waiting = Vec::new();
        for message in batch {
            match message {
                Message::Release(key) => local.drop_future(key),
                Message::Run(task) => {
                    let key = task.future;
                    let Some(mut future) = local.take_future(key) else {
                        continue;
                    };
                    let waker = Waker::from(task);
                    let mut context = std::task::Context::from_waker(&waker);
                    if future.as_mut().poll(&mut context).is_pending() {
                        local.put_future_back(key, future);
                        waiting.push(waker);
                    }
                }
            }
        }
        waiting
    }

    // Requirement: the future of a task runs and is dropped on the thread of its runtime only,
    // also if the last waker of the task goes away on another thread.
    #[test]
    fn future_is_dropped_on_its_own_thread() {
        let runtime = Runtime::new(AnyDriver::new_mock());
        let (dropped, drop_threads) = mpsc::channel();
        let (wakers, waker) = mpsc::channel::<Waker>();
        let (polled, is_polled) = mpsc::channel::<()>();
        let dropping_thread = std::thread::spawn(move || {
            let waker = waker.recv().unwrap();
            is_polled.recv().unwrap();
            drop(waker);
        });
        runtime.block_on(async move {
            crate::spawn_detached(async move {
                let _dropped = DropThread(dropped, Rc::new(()));
                poll_fn(|cx| {
                    wakers.send(cx.waker().clone()).unwrap();
                    Poll::<()>::Pending
                })
                .await;
            });
            // The root future is polled first, so the task has run after two rounds.
            for _ in 0..2 {
                let mut has_yielded = false;
                poll_fn(|cx| {
                    if std::mem::replace(&mut has_yielded, true) {
                        return Poll::Ready(());
                    }
                    cx.waker().wake_by_ref();
                    Poll::Pending
                })
                .await;
            }
            polled.send(()).unwrap();
            poll_fn(|cx| {
                if let Ok(thread) = drop_threads.try_recv() {
                    assert_eq!(thread, std::thread::current().id());
                    return Poll::Ready(());
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            })
            .await;
        });
        dropping_thread.join().unwrap();
    }

    // Requirement: wakers may outlive the runtime. Using them has no effect then, and the last
    // one frees what is left.
    #[test]
    fn wakers_outlive_the_runtime() {
        let scheduler = scheduler();
        let (dropped, drop_threads) = mpsc::channel();
        for _ in 0..3 {
            let held = DropThread(dropped.clone(), Rc::new(()));
            scheduler.spawn(Box::pin(async move {
                let _held = held;
                std::future::pending::<()>().await;
            }));
        }
        let mut wakers = run_ready(&scheduler);
        assert_eq!(wakers.len(), 3);

        // This thread wakes while the runtime goes, and the runtime goes while it wakes.
        let racing = wakers.pop().unwrap();
        let late = wakers.pop().unwrap();
        let (closed, is_closed) = mpsc::channel::<()>();
        let waking_thread = std::thread::spawn(move || {
            racing.wake_by_ref();
            drop(racing);
            is_closed.recv().unwrap();
            late.wake_by_ref();
            late.wake();
        });
        scheduler.close();
        closed.send(()).unwrap();
        assert_eq!(
            drop_threads.try_iter().collect::<Vec<_>>(),
            [std::thread::current().id(); 3]
        );
        waking_thread.join().unwrap();

        let scheduler_left: Weak<Scheduler> = Arc::downgrade(&scheduler);
        drop(scheduler);
        for waker in wakers {
            assert!(scheduler_left.upgrade().is_some());
            waker.wake_by_ref();
        }
        assert!(scheduler_left.upgrade().is_none());
    }

    // Requirement: a finished task leaves nothing behind, wherever its last waker is dropped.
    #[test]
    fn finished_tasks_are_freed() {
        let scheduler = scheduler();
        let (wakers, waker) = mpsc::channel::<Waker>();
        let dropping_thread = std::thread::spawn(move || waker.iter().for_each(drop));
        let polls = Rc::new(Cell::new(0));
        for _ in 0..20 {
            let wakers = wakers.clone();
            let polls = Rc::clone(&polls);
            scheduler.spawn(Box::pin(poll_fn(move |cx| {
                polls.set(polls.get() + 1);
                wakers.send(cx.waker().clone()).unwrap();
                Poll::Ready(())
            })));
        }
        assert!(run_ready(&scheduler).is_empty());
        assert_eq!(polls.get(), 20);
        drop(wakers);
        dropping_thread.join().unwrap();
        assert!(run_ready(&scheduler).is_empty());
        let local = scheduler.local().unwrap();
        assert!(!scheduler.has_ready(local));
        assert!(local.futures.borrow().is_empty());
        assert_eq!(Arc::strong_count(&scheduler), 1);
    }
}
