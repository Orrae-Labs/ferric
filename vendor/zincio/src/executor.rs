//! Async runtime and task execution utilities.
//!
//! This module provides the core async runtime infrastructure:
//! - `Runtime`: the main async runtime that drives futures to completion.
//! - `spawn`: spawn a task on the current runtime.
//! - `spawn_blocking`: spawn a blocking task on the thread pool.
//! - `JoinHandle`: a handle to a spawned task that can be awaited.
//! - `current_driver`: get the driver for the current runtime.
//!
//! # Examples
//!
//! ```ignore
//! use zincio::RuntimeBuilder;
//!
//! let runtime = RuntimeBuilder::new().build().unwrap();
//! let value = runtime.block_on(async {
//!     // Spawn a task and await its result
//!     let handle = zincio::spawn(async { 42 });
//!     handle.await + 10
//! });
//! assert_eq!(value, 52);
//! ```
//!
//! # Implementation notes
//! - The runtime is single-threaded.
//! - Tasks are polled in batches for better performance.
//! - The runtime supports timers, blocking pools, and file I/O offloading via features.

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

#[cfg(all(test, feature = "blocking-default"))]
use crate::blocking::DefaultBlockingThreadPool;
use crate::blocking::{BlockingThreadPool, SpawnBlockingError};
use crate::driver::AnyDriver;
#[cfg(feature = "process")]
use crate::process::{start_zombie_reaper, UnreapedChild};
use crate::task::{Message, Scheduler};
#[cfg(feature = "time")]
use crate::timer::Timer;

thread_local! {
    static CURRENT_RUNTIME: RefCell<Option<Rc<RuntimeInner>>> = const { RefCell::new(None) };
}

/// Internal state for a spawned task.
///
/// Stores the task's output and a waker to notify when the task completes.
struct JoinState<T> {
    output: Option<T>,
    waker: Option<Waker>,
    canceled: bool,
}

#[inline]
fn update_waker_slot(waiter_slot: &mut Option<Waker>, waker: &Waker) {
    if !waiter_slot
        .as_ref()
        .is_some_and(|waiter| waiter.will_wake(waker))
    {
        *waiter_slot = Some(waker.clone());
    }
}

struct SpawnFuture<F, T> {
    future: F,
    state: Rc<RefCell<JoinState<T>>>,
}

impl<F, T> Future for SpawnFuture<F, T>
where
    F: Future<Output = T>,
{
    type Output = ();

    #[inline]
    #[expect(
        unsafe_code,
        reason = "projection of the pin to `future`; no crate for it is a dependency"
    )]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: nothing here moves `future` out of `self`.
        let this = unsafe { self.get_unchecked_mut() };

        if this.state.borrow().canceled {
            return Poll::Ready(());
        }

        // SAFETY: `future` is pinned together with `self`.
        match unsafe { Pin::new_unchecked(&mut this.future) }.poll(cx) {
            Poll::Ready(output) => {
                let mut state = this.state.borrow_mut();
                state.output = Some(output);
                if let Some(waker) = state.waker.take() {
                    waker.wake();
                }
                Poll::Ready(())
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Detached task wrapper, which saves one Rc+RefCell alloc per spawned tasks
/// for tasks that do not need to be joined.
struct DetachedFuture<F> {
    future: F,
}

impl<F> Future for DetachedFuture<F>
where
    F: Future,
{
    type Output = ();

    #[inline]
    #[expect(
        unsafe_code,
        reason = "projection of the pin to `future`; no crate for it is a dependency"
    )]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: nothing here moves `future` out of `self`.
        let this = unsafe { self.get_unchecked_mut() };
        // SAFETY: `future` is pinned together with `self`.
        match unsafe { Pin::new_unchecked(&mut this.future) }.poll(cx) {
            Poll::Ready(_) => Poll::Ready(()),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// A handle to a spawned asynchronous task.
///
/// This handle implements `Future` and can be `await`ed to retrieve the task's output.
/// It allows you to wait for a spawned task to complete and get its result.
///
/// # Examples
/// ```ignore
/// let handle = zincio::spawn(async { 42 });
/// let result = handle.await;  // result == 42
/// ```
pub struct JoinHandle<T> {
    state: Rc<RefCell<JoinState<T>>>,
}

impl<T> JoinHandle<T> {
    /// Creates a new `JoinHandle` with the given state.
    #[inline]
    const fn new(state: Rc<RefCell<JoinState<T>>>) -> Self {
        Self { state }
    }

    /// Cancels the task associated with this handle.
    ///
    /// The task will be interrupted and not resumed.
    #[inline]
    pub fn cancel(self) {
        self.state.borrow_mut().canceled = true;
    }
}

impl<T> Future for JoinHandle<T> {
    type Output = T;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self.state.borrow_mut();
        if let Some(output) = state.output.take() {
            Poll::Ready(output)
        } else {
            update_waker_slot(&mut state.waker, cx.waker());
            Poll::Pending
        }
    }
}

struct BlockOnNotify {
    ready: AtomicBool,
    scheduler: Arc<Scheduler>,
}

impl BlockOnNotify {
    #[inline]
    fn new(scheduler: Arc<Scheduler>) -> Arc<Self> {
        Arc::new(Self {
            ready: AtomicBool::new(true),
            scheduler,
        })
    }

    #[inline]
    fn is_ready(&self) -> bool {
        // Only ever read on the scheduler thread that owns this notify.
        self.ready.load(Ordering::Relaxed)
    }

    #[inline]
    fn take_ready(&self) -> bool {
        self.ready.swap(false, Ordering::AcqRel)
    }

    #[inline]
    fn waker(self: &Arc<Self>) -> Waker {
        Waker::from(self.clone())
    }
}

impl std::task::Wake for BlockOnNotify {
    #[inline]
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    #[inline]
    fn wake_by_ref(self: &Arc<Self>) {
        self.ready.store(true, Ordering::Release);

        if !self.scheduler.is_local() {
            self.scheduler.notify();
        }
    }
}

/// Makes a runtime the current one of the thread until it is dropped.
struct CurrentRuntimeGuard {
    previous: Option<Rc<RuntimeInner>>,
}

impl CurrentRuntimeGuard {
    /// Enter a runtime, making it available for spawning tasks.
    ///
    /// Panics if called while already inside a runtime.
    #[inline]
    fn enter(runtime_inner: Rc<RuntimeInner>) -> Self {
        assert!(
            CURRENT_RUNTIME.with_borrow(Option::is_none),
            "can't spawn a runtime inside another runtime"
        );
        Self::replace_current(runtime_inner)
    }

    /// Enter a runtime, also inside another one, which is the current one again after this.
    #[inline]
    fn replace_current(runtime_inner: Rc<RuntimeInner>) -> Self {
        Self {
            previous: CURRENT_RUNTIME.replace(Some(runtime_inner)),
        }
    }
}

impl Drop for CurrentRuntimeGuard {
    /// Exit the runtime, and return to the one before it, if any.
    #[inline]
    fn drop(&mut self) {
        let left = CURRENT_RUNTIME.replace(self.previous.take());
        drop(left);
    }
}

/// Get the I/O driver for the current runtime.
///
/// Returns `None` if called outside a runtime context.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn current_driver() -> Option<Rc<AnyDriver>> {
    CURRENT_RUNTIME
        .with_borrow(|runtime| runtime.as_ref().map(|runtime| Rc::clone(&runtime.driver)))
}

/// Get the I/O driver for the current runtime if it supports completion-based I/O.
#[cfg(feature = "fs")]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn completion_driver() -> Option<Rc<AnyDriver>> {
    current_driver().filter(|driver| driver.supports_completion())
}

/// Get the current runtime, for something that only a runtime can spawn.
///
/// # Panics
/// Panics if called outside a runtime context.
#[expect(
    clippy::panic,
    reason = "the functions that spawn document this panic, and most of them have no error to return"
)]
fn runtime_to_spawn(what: &str) -> Rc<RuntimeInner> {
    let Some(runtime) = CURRENT_RUNTIME.with_borrow(Clone::clone) else {
        panic!("can't spawn {what} outside runtime");
    };
    runtime
}

/// Get the timer for the current runtime.
///
/// Returns `None` if called outside a runtime context or if timers are not enabled.
#[cfg(feature = "time")]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn current_timer() -> Option<Rc<Timer>> {
    CURRENT_RUNTIME.with_borrow(|runtime| runtime.as_ref()?.timer.clone())
}

/// Get the zombie reaper channel for the current runtime.
///
/// Returns `None` if called outside a runtime context or if process support is not enabled.
#[cfg(feature = "process")]
#[expect(
    clippy::future_not_send,
    reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn current_zombie_reaper() -> Option<async_channel::Sender<UnreapedChild>> {
    let runtime = CURRENT_RUNTIME.with_borrow(Clone::clone)?;
    let option = runtime
        .zombie_reaper
        .try_borrow()
        .ok()
        .and_then(|e| e.as_ref().cloned());
    if let Some(option) = option {
        Some(option)
    } else {
        let reaper = runtime.spawn(start_zombie_reaper()).await;
        if let Ok(mut option) = runtime.zombie_reaper.try_borrow_mut() {
            *option = Some(reaper.clone());
        }
        Some(reaper)
    }
}

/// Spawn a task on the current runtime.
///
/// This function spawns the given future on the runtime and returns a `JoinHandle`
/// that can be awaited to get the task's output.
///
/// # Panics
/// Panics if called outside a runtime context.
///
/// # Examples
/// ```ignore
/// let handle = zincio::spawn(async { 42 });
/// let result = handle.await;
/// ```
pub fn spawn<T>(future: impl Future<Output = T> + 'static) -> JoinHandle<T>
where
    T: 'static,
{
    runtime_to_spawn("a task").spawn(future)
}

/// Spawn a detached task on the current runtime without a `JoinHandle`.
///
/// Use this for fire-and-forget handlers (like per-connection http tasks)
/// where the handle is never awaited. Saves one `Rc<RefCell<JoinState>>`
/// allocation and atomic wake per connection.
///
/// # Panics
/// Panics if called outside a runtime context.
#[inline]
pub fn spawn_detached(future: impl Future<Output = ()> + 'static) {
    runtime_to_spawn("a task").spawn_detached(future);
}

/// Spawn a blocking task on the thread pool.
///
/// This function spawns the given closure on a blocking thread pool and returns
/// a future that resolves to the result.
///
/// # Errors
/// Returns an error if spawning the blocking task fails, or if the runtime has no thread pool.
///
/// # Panics
/// Panics if called outside a runtime context.
///
/// # Examples
/// ```ignore
/// let result = zincio::spawn_blocking(|| {
///     // blocking work
///     42
/// }).await?;
/// ```
#[expect(
    clippy::future_not_send,
    reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
)]
pub async fn spawn_blocking<T, F>(f: F) -> Result<T, SpawnBlockingError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    runtime_to_spawn("a blocking task").spawn_blocking(f).await
}

/// Check if file I/O should be offloaded to blocking threads.
///
/// Returns `true` if fs offload is enabled and we're inside a runtime.
#[cfg(feature = "fs")]
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn offload_fs() -> bool {
    CURRENT_RUNTIME
        .with_borrow(|runtime| runtime.as_ref().is_some_and(|runtime| runtime.fs_offload))
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RuntimeInner {
    scheduler: Arc<Scheduler>,
    driver: Rc<AnyDriver>,
    blocking_pool: Option<Box<dyn BlockingThreadPool>>,
    batch_size: usize,
    #[cfg(feature = "fs")]
    fs_offload: bool,
    #[cfg(feature = "time")]
    timer: Option<Rc<Timer>>,
    #[cfg(feature = "process")]
    zombie_reaper: RefCell<Option<async_channel::Sender<UnreapedChild>>>,
}

/// The async runtime that drives futures to completion.
///
/// The runtime provides:
/// - Task spawning via `spawn()` and `block_on()`.
/// - Blocking task support via `spawn_blocking()`.
/// - Timer support (when the `time` feature is enabled).
/// - File I/O offloading (when the `fs` feature is enabled).
///
/// # Examples
/// ```ignore
/// let runtime = RuntimeBuilder::new().build().unwrap();
/// let value = runtime.block_on(async { 42 });
/// assert_eq!(value, 42);
/// ```
pub struct Runtime {
    inner: Rc<RuntimeInner>,
}

impl RuntimeInner {
    /// Spawn a task on this runtime.
    #[inline]
    pub(crate) fn spawn<T>(&self, future: impl Future<Output = T> + 'static) -> JoinHandle<T>
    where
        T: 'static,
    {
        let state = Rc::new(RefCell::new(JoinState {
            output: None,
            waker: None,
            canceled: false,
        }));
        let future = Box::pin(SpawnFuture {
            future,
            state: state.clone(),
        });

        self.scheduler.spawn(future);
        JoinHandle::new(state)
    }

    /// Spawn a detached task without a `JoinHandle`. Avoids the `Rc<RefCell<JoinState>>`
    /// alloc/wake traffic for fire-and-forget handlers (e.g. hyper per-connection
    /// tasks where the handle is dropped immediately).
    #[inline]
    pub(crate) fn spawn_detached(&self, future: impl Future<Output = ()> + 'static) {
        self.scheduler.spawn(Box::pin(DetachedFuture { future }));
    }

    /// Spawn a blocking task on this runtime's thread pool.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    pub(crate) async fn spawn_blocking<T, F>(&self, f: F) -> Result<T, SpawnBlockingError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let pool = self.blocking_pool.as_deref().ok_or(SpawnBlockingError)?;
        crate::blocking::spawn_blocking(pool, f).await
    }
}

impl Runtime {
    /// Create a new runtime with the given driver.
    ///
    /// By default, this enables the timer and file I/O offload.
    #[cfg(test)]
    pub(crate) fn new(driver: AnyDriver) -> Self {
        #[cfg(not(feature = "blocking-default"))]
        let blocking_pool = None;
        #[cfg(feature = "blocking-default")]
        let blocking_pool: Option<Box<dyn BlockingThreadPool>> =
            Some(Box::new(DefaultBlockingThreadPool::new()));
        Self::with_options(driver, true, blocking_pool, true, 256)
    }

    /// Create a new runtime with the given driver and options.
    #[inline]
    pub(crate) fn with_options(
        driver: AnyDriver,
        #[cfg_attr(
            not(feature = "time"),
            expect(unused_variables, reason = "only this feature uses it")
        )]
        enable_timer: bool,
        blocking_pool: Option<Box<dyn BlockingThreadPool>>,
        #[cfg_attr(
            not(feature = "fs"),
            expect(unused_variables, reason = "only this feature uses it")
        )]
        fs_offload: bool,
        batch_size: usize,
    ) -> Self {
        Self {
            inner: Rc::new(RuntimeInner {
                scheduler: Arc::new(Scheduler::new(driver.get_interruptor())),
                driver: Rc::new(driver),
                blocking_pool,
                batch_size,
                #[cfg(feature = "fs")]
                fs_offload,
                #[cfg(feature = "time")]
                timer: if enable_timer {
                    Some(Rc::new(Timer::new()))
                } else {
                    None
                },
                #[cfg(feature = "process")]
                zombie_reaper: RefCell::new(None),
            }),
        }
    }

    /// Spawn a task on this runtime.
    ///
    /// Returns a `JoinHandle` that can be awaited to get the task's output.
    #[inline]
    pub fn spawn<T>(&self, future: impl Future<Output = T> + 'static) -> JoinHandle<T>
    where
        T: 'static,
    {
        self.inner.spawn(future)
    }

    /// Spawn a detached task without a `JoinHandle`.
    ///
    /// Saves one `Rc<RefCell<JoinState>>` alloc per task; use for http
    /// per-connection handlers.
    #[inline]
    pub fn spawn_detached(&self, future: impl Future<Output = ()> + 'static) {
        self.inner.spawn_detached(future);
    }

    /// Spawn a blocking task on this runtime's thread pool.
    ///
    /// # Errors
    /// Returns an error if spawning the blocking task fails, or if the runtime has no thread pool.
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    pub async fn spawn_blocking<T, F>(&self, f: F) -> Result<T, SpawnBlockingError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        self.inner.spawn_blocking(f).await
    }

    /// Run the runtime and execute the given future to completion.
    ///
    /// This method blocks the current thread and drives the runtime until
    /// the provided future completes.
    ///
    /// # Panics
    /// Panics if the caller is inside a runtime, or on another thread than that of this one.
    #[inline]
    #[expect(
        clippy::expect_used,
        reason = "a `Runtime` is `!Send`, so it is still on the thread that made its scheduler"
    )]
    pub fn block_on<T>(&self, future: impl Future<Output = T> + 'static) -> T
    where
        T: 'static,
    {
        let inner = &self.inner;
        let _runtime_guard = CurrentRuntimeGuard::enter(inner.clone());

        let mut future = std::pin::pin!(future);
        let scheduler = &inner.scheduler;
        let local = scheduler.local().expect("a runtime stays on its thread");
        let root_notify = BlockOnNotify::new(Arc::clone(scheduler));
        let root_waker = root_notify.waker();
        let mut batch = Vec::with_capacity(inner.batch_size);

        loop {
            if root_notify.take_ready() {
                let mut context = Context::from_waker(&root_waker);
                if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
                    return output;
                }
            }

            // Opportunistic timer spin: wakes timers before draining so they
            // are included in the same batch.
            #[cfg(feature = "time")]
            if let Some(timer) = inner.timer.as_ref() {
                timer.spin_and_get_deadline();
            }

            batch.clear();
            scheduler.drain_ready(local, &mut batch, inner.batch_size);

            if batch.is_empty() {
                if root_notify.is_ready() {
                    // A future that is always ready does not keep the tasks from their I/O.
                    if inner.driver.should_flush() {
                        inner.driver.flush();
                    }
                    continue;
                }

                scheduler.start_waiting();

                if root_notify.is_ready() || scheduler.has_ready(local) {
                    scheduler.stop_waiting();
                    continue;
                }

                #[cfg(feature = "time")]
                let (deadline, woken_up) = inner
                    .timer
                    .as_ref()
                    .map_or((None, false), |timer| timer.spin_and_get_deadline());

                #[cfg(feature = "time")]
                if woken_up {
                    scheduler.stop_waiting();
                    continue;
                }

                #[cfg(feature = "time")]
                inner.driver.wait(deadline);
                #[cfg(not(feature = "time"))]
                inner.driver.wait(None);

                scheduler.stop_waiting();
                continue;
            }

            #[expect(
                clippy::iter_with_drain,
                reason = "the next round of the loop uses the buffer again"
            )]
            for message in batch.drain(..) {
                let task = match message {
                    Message::Run(task) => task,
                    Message::Release(future) => {
                        local.drop_future(future);
                        continue;
                    }
                };
                let key = task.future;
                let Some(mut future) = local.take_future(key) else {
                    continue;
                };
                let waker = Waker::from(task);
                let mut context = Context::from_waker(&waker);
                if future.as_mut().poll(&mut context).is_pending() {
                    local.put_future_back(key, future);
                }
            }

            // Flush i/o_uring submissions promptly even for small batches.
            // Previously gated on batch.len()>64, which added up to 256 polls
            // of latency to first write in the batch (p99 regression for H1/H2).
            //
            // Also, the readiness checks avoid executing two wait operations.
            if inner.driver.should_flush() && (scheduler.has_ready(local) || root_notify.is_ready())
            {
                inner.driver.flush();
            }
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        #[cfg(feature = "process")]
        if let Some(zombie_reaper) = self.inner.zombie_reaper.borrow_mut().take() {
            zombie_reaper.close();
        }
        // The code of the futures that are dropped here may use the runtime. A runtime can also go
        // inside another one, for example with a future that owns it.
        let _runtime_guard = CurrentRuntimeGuard::replace_current(Rc::clone(&self.inner));
        self.inner.scheduler.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_on_repolls_root_future_after_self_wake() {
        let runtime = crate::executor::Runtime::new(AnyDriver::new_mock());
        let mut polled_once = false;
        let value = runtime.block_on(std::future::poll_fn(move |cx| {
            if polled_once {
                Poll::Ready(11usize)
            } else {
                polled_once = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }));
        assert_eq!(value, 11);
    }

    #[cfg(feature = "blocking-default")]
    #[cfg_attr(miri, ignore)]
    #[test]
    fn spawn_blocking_returns_task_output() {
        let runtime = crate::executor::Runtime::new(AnyDriver::new_mock());
        let value = runtime.block_on(async {
            let handle = spawn_blocking(|| 21usize).await.unwrap();
            handle * 2
        });
        assert_eq!(value, 42);
    }

    #[test]
    fn test_park_unpark_roundtrip() {
        let (tx, rx) = oneshot::async_channel();

        // Spawn a separate thread with a `zincio` runtime to test cross-thread
        // wakes.
        let rt_thread = std::thread::spawn(|| {
            let runtime = crate::executor::Runtime::new(AnyDriver::new_mock());
            runtime.block_on(async {
                rx.await.unwrap();
            });
        });

        tx.send(()).unwrap();
        rt_thread.join().unwrap();
    }

    // Requirement: a runtime can go inside another one, also while tasks of it are left. Their code
    // finds the runtime that they belong to, and the outer one goes on after that.
    #[test]
    fn a_runtime_can_be_dropped_inside_another_one() {
        struct NotesRuntime(Rc<RefCell<Option<Rc<AnyDriver>>>>);

        impl Drop for NotesRuntime {
            fn drop(&mut self) {
                self.0.replace(current_driver());
            }
        }

        let inner = Runtime::new(AnyDriver::new_mock());
        let inner_driver = Rc::clone(&inner.inner.driver);
        let seen = Rc::new(RefCell::new(None));
        let left = NotesRuntime(Rc::clone(&seen));
        inner.spawn_detached(async move {
            let _left = left;
            std::future::pending::<()>().await;
        });

        let outer = Runtime::new(AnyDriver::new_mock());
        let outer_driver = Rc::clone(&outer.inner.driver);
        let value = outer.block_on(async move {
            drop(inner);
            assert!(Rc::ptr_eq(&current_driver().unwrap(), &outer_driver));
            spawn(async { 7 }).await
        });
        assert_eq!(value, 7);
        assert!(Rc::ptr_eq(seen.borrow().as_ref().unwrap(), &inner_driver));
        assert!(current_driver().is_none());
    }

    // Requirement: a wake from another thread is never lost, neither for a task nor for the
    // root future. The race is far too rare for a normal run: Miri reports a deadlock with
    // `MIRIFLAGS="-Zmiri-many-seeds=0..256"`.
    #[test]
    fn wakes_from_another_thread_are_not_lost() {
        async fn wait_for_wakes(wakers: std::sync::mpsc::Sender<Waker>, woken: Arc<AtomicBool>) {
            for _ in 0..5 {
                let mut is_sent = false;
                std::future::poll_fn(|cx| {
                    if !std::mem::replace(&mut is_sent, true) {
                        wakers.send(cx.waker().clone()).unwrap();
                    }
                    if woken.swap(false, Ordering::Relaxed) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
        }

        for is_root in [false, true] {
            let runtime = crate::executor::Runtime::new(AnyDriver::new_mock());
            let (sender, receiver) = std::sync::mpsc::channel::<Waker>();
            let woken = Arc::new(AtomicBool::new(false));
            let waking_thread = std::thread::spawn({
                let woken = Arc::clone(&woken);
                move || {
                    let mut wakes = 0;
                    // Kept, so that dropping them does not synchronize the threads.
                    #[expect(
                        clippy::collection_is_never_read,
                        reason = "it only delays the drop of the wakers"
                    )]
                    let mut used = Vec::new();
                    while let Ok(waker) = receiver.recv() {
                        woken.store(true, Ordering::Relaxed);
                        waker.wake_by_ref();
                        used.push(waker);
                        wakes += 1;
                    }
                    wakes
                }
            });
            let waiting = wait_for_wakes(sender, woken);
            if is_root {
                runtime.block_on(waiting);
            } else {
                runtime.block_on(async move { spawn(waiting).await });
            }
            assert_eq!(waking_thread.join().unwrap(), 5);
            drop(runtime);
        }
    }
}
