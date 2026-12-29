//! The timers of a runtime.

use std::{
    cell::RefCell,
    collections::BTreeMap,
    task::Waker,
    time::{Duration, Instant},
};

const NANOS_PER_MILLI: u32 = 1_000_000;

/// Identifies a submitted timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TimerHandle {
    /// First, so that the timers are ordered by it.
    tick: u64,
    id: u64,
}

/// The pending timers, ordered by the tick at which they expire.
struct TimerQueue {
    wakers: BTreeMap<TimerHandle, Waker>,
    next_id: u64,
}

impl TimerQueue {
    const fn new() -> Self {
        Self {
            wakers: BTreeMap::new(),
            next_id: 0,
        }
    }

    fn insert(&mut self, waker: Waker, tick: u64) -> TimerHandle {
        let handle = TimerHandle {
            tick,
            id: self.next_id,
        };
        self.next_id = self.next_id.wrapping_add(1);
        self.wakers.insert(handle, waker);
        handle
    }

    fn remove(&mut self, handle: TimerHandle) -> Option<Waker> {
        self.wakers.remove(&handle)
    }

    /// Takes a timer that has expired at `tick`.
    fn pop_expired(&mut self, tick: u64) -> Option<Waker> {
        self.wakers
            .first_entry()
            .filter(|first| first.key().tick <= tick)
            .map(std::collections::btree_map::OccupiedEntry::remove)
    }

    /// The tick at which the next timer expires.
    fn next_tick(&self) -> Option<u64> {
        self.wakers.first_key_value().map(|(first, _)| first.tick)
    }
}

/// Wakes tasks at their deadlines.
///
/// A tick is a millisecond since `start`. Every time is converted from there, and never from the
/// time before it, so that no fraction of a tick is lost, however often the runtime looks.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Timer {
    start: Instant,
    queue: RefCell<TimerQueue>,
}

impl Timer {
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            start: Instant::now(),
            queue: RefCell::new(TimerQueue::new()),
        }
    }

    /// Wakes `waker` at `deadline`, or up to a tick later. Returns `None` if that is over already.
    #[inline]
    pub(crate) fn submit(&self, deadline: Instant, waker: Waker) -> Option<TimerHandle> {
        self.submit_at(Instant::now(), deadline, waker)
    }

    fn submit_at(&self, now: Instant, deadline: Instant, waker: Waker) -> Option<TimerHandle> {
        if deadline <= now {
            return None;
        }
        let since_start = deadline.saturating_duration_since(self.start);
        // Rounded up: a timer is never early.
        let tick = whole_millis(since_start).saturating_add(u64::from(
            !since_start.subsec_nanos().is_multiple_of(NANOS_PER_MILLI),
        ));
        Some(self.queue.borrow_mut().insert(waker, tick))
    }

    #[inline]
    pub(crate) fn cancel(&self, handle: TimerHandle) {
        let waker = self.queue.borrow_mut().remove(handle);
        // This can drop a task with other timers, which is why the queue is free again.
        drop(waker);
    }

    /// Wakes the tasks whose deadlines are over. Returns the time until the next deadline, and
    /// whether it has woken a task.
    #[inline]
    pub(crate) fn spin_and_get_deadline(&self) -> (Option<Duration>, bool) {
        self.spin_at(Instant::now())
    }

    fn spin_at(&self, now: Instant) -> (Option<Duration>, bool) {
        let since_start = now.saturating_duration_since(self.start);
        let tick = whole_millis(since_start);
        let mut has_woken = false;
        loop {
            // Not held while the waker runs, which can cancel other timers.
            let expired = self.queue.borrow_mut().pop_expired(tick);
            let Some(waker) = expired else { break };
            waker.wake();
            has_woken = true;
        }
        let next_tick = self.queue.borrow().next_tick();
        (
            next_tick.map(|next| Duration::from_millis(next).saturating_sub(since_start)),
            has_woken,
        )
    }
}

fn whole_millis(duration: Duration) -> u64 {
    duration
        .as_secs()
        .saturating_mul(1000)
        .saturating_add(u64::from(duration.subsec_millis()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use std::sync::Arc;
    use std::task::Waker;
    use std::time::Duration;

    struct MockWakerInner(Arc<Mutex<u32>>);

    impl std::task::Wake for MockWakerInner {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            *self.0.lock() += 1;
        }
    }

    fn mock_waker(counter: Arc<Mutex<u32>>) -> Waker {
        Waker::from(Arc::new(MockWakerInner(counter)))
    }

    /// A queue that counts its own ticks.
    struct Ticks {
        queue: TimerQueue,
        now: u64,
    }

    impl Ticks {
        fn new() -> Self {
            Self {
                queue: TimerQueue::new(),
                now: 0,
            }
        }

        fn insert(&mut self, waker: Waker, tick: u64) -> TimerHandle {
            self.queue.insert(waker, tick)
        }

        fn remove(&mut self, handle: TimerHandle) {
            self.queue.remove(handle);
        }

        fn advance(&mut self, ticks: u64) -> Vec<Waker> {
            self.now += ticks;
            std::iter::from_fn(|| self.queue.pop_expired(self.now)).collect()
        }

        fn is_empty(&self) -> bool {
            self.queue.wakers.is_empty()
        }

        fn now(&self) -> u64 {
            self.now
        }

        fn nearest_wakeup(&self) -> Option<std::num::NonZeroU64> {
            self.queue.next_tick().and_then(std::num::NonZeroU64::new)
        }
    }

    #[test]
    fn test_timer_submit_and_deadline() {
        let timer = Timer::new();
        let counter = Arc::new(Mutex::new(0));
        let waker = mock_waker(counter);

        let _handle = timer.submit(Instant::now() + Duration::from_millis(50), waker);

        let (deadline, _woken_up) = timer.spin_and_get_deadline();
        assert!(deadline.is_some());
        let ms = deadline.unwrap().as_millis();
        assert!(
            (40..=50).contains(&ms),
            "Deadline should be between 45ms and 50ms, got {ms}"
        );
    }

    #[test]
    fn test_timer_cancel() {
        let timer = Timer::new();
        let counter = Arc::new(Mutex::new(0));
        let waker = mock_waker(counter);

        let handle = timer
            .submit(Instant::now() + Duration::from_millis(100), waker)
            .expect("Failed to submit timer");
        timer.cancel(handle);

        let (deadline, _woken_up) = timer.spin_and_get_deadline();
        assert!(deadline.is_none());
    }

    #[test]
    fn test_queue_empty() {
        let ticks = Ticks::new();
        assert!(ticks.is_empty());
        assert_eq!(ticks.now(), 0);
        assert!(ticks.nearest_wakeup().is_none());
    }

    #[test]
    fn test_queue_insert_and_expire_single() {
        let mut ticks = Ticks::new();
        let counter = Arc::new(Mutex::new(0));
        let waker = mock_waker(counter);

        let _handle = ticks.insert(waker, 10);
        assert!(!ticks.is_empty());
        assert_eq!(
            ticks.nearest_wakeup(),
            Some(std::num::NonZeroU64::new(10).unwrap())
        );

        let expired = ticks.advance(9);
        assert!(expired.is_empty());
        assert_eq!(ticks.now(), 9);

        let expired = ticks.advance(1);
        assert_eq!(expired.len(), 1);
        assert!(ticks.is_empty());
        assert!(ticks.nearest_wakeup().is_none());
    }

    #[test]
    fn test_queue_insert_and_expire_immediate() {
        let mut ticks = Ticks::new();
        let counter = Arc::new(Mutex::new(0));
        let waker = mock_waker(counter);

        let _handle = ticks.insert(waker, 0);
        // Note: nearest_wakeup returns None for tick 0 because NonZeroU64 can't represent 0
        // But the timer is still in the ticks
        assert!(!ticks.is_empty());

        let expired = ticks.advance(1);
        assert_eq!(expired.len(), 1);
        assert!(ticks.is_empty());
        assert!(ticks.nearest_wakeup().is_none());
    }

    #[test]
    fn test_queue_cancel() {
        let mut ticks = Ticks::new();
        let counter = Arc::new(Mutex::new(0));
        let waker = mock_waker(counter);

        let handle = ticks.insert(waker, 100);
        assert!(!ticks.is_empty());

        ticks.remove(handle);
        assert!(ticks.is_empty());
        assert!(ticks.nearest_wakeup().is_none());
    }

    #[test]
    fn test_queue_cancel_wrong_generation() {
        let mut ticks = Ticks::new();
        let counter = Arc::new(Mutex::new(0));
        let waker = mock_waker(counter.clone());

        let first_handle = ticks.insert(waker, 100);
        ticks.remove(first_handle);

        // The first handle does not stand for the second timer
        let waker2 = mock_waker(counter);
        let second_handle = ticks.insert(waker2, 200);

        ticks.remove(first_handle);
        assert!(!ticks.is_empty());
        assert_eq!(
            ticks.nearest_wakeup(),
            Some(std::num::NonZeroU64::new(200).unwrap())
        );

        ticks.remove(second_handle);
        assert!(ticks.is_empty());
    }

    #[test]
    fn test_queue_multiple_timers_same_tick() {
        let mut ticks = Ticks::new();
        let counter1 = Arc::new(Mutex::new(0));
        let counter2 = Arc::new(Mutex::new(0));
        let counter3 = Arc::new(Mutex::new(0));

        let _h1 = ticks.insert(mock_waker(counter1.clone()), 50);
        let _h2 = ticks.insert(mock_waker(counter2.clone()), 50);
        let _h3 = ticks.insert(mock_waker(counter3.clone()), 50);

        assert_eq!(
            ticks.nearest_wakeup(),
            Some(std::num::NonZeroU64::new(50).unwrap())
        );

        let expired = ticks.advance(50);
        assert_eq!(expired.len(), 3);

        for waker in expired {
            waker.wake();
        }

        assert_eq!(*counter1.lock(), 1);
        assert_eq!(*counter2.lock(), 1);
        assert_eq!(*counter3.lock(), 1);
    }

    #[test]
    fn test_queue_multiple_timers_different_ticks() {
        let mut ticks = Ticks::new();
        let counter1 = Arc::new(Mutex::new(0));
        let counter2 = Arc::new(Mutex::new(0));
        let counter3 = Arc::new(Mutex::new(0));

        // Level 0: 1-63ms
        let _h1 = ticks.insert(mock_waker(counter1.clone()), 10);
        // Level 1: 64-4095ms
        let _h2 = ticks.insert(mock_waker(counter2.clone()), 100);
        // Level 2: 4096-262143ms
        let _h3 = ticks.insert(mock_waker(counter3.clone()), 5000);

        assert_eq!(
            ticks.nearest_wakeup(),
            Some(std::num::NonZeroU64::new(10).unwrap())
        );

        // 4900 + 90 + 10 = 5000
        let expired = ticks.advance(10);
        assert_eq!(expired.len(), 1);
        expired.into_iter().for_each(std::task::Waker::wake);
        assert_eq!(*counter1.lock(), 1);

        let expired = ticks.advance(90);
        assert_eq!(expired.len(), 1);
        expired.into_iter().for_each(std::task::Waker::wake);
        assert_eq!(*counter2.lock(), 1);

        let expired = ticks.advance(4900);
        assert_eq!(expired.len(), 1);
        expired.into_iter().for_each(std::task::Waker::wake);
        assert_eq!(*counter3.lock(), 1);
    }

    #[test]
    fn test_queue_large_advance() {
        let mut ticks = Ticks::new();
        let counter = Arc::new(Mutex::new(0));
        let waker = mock_waker(counter);

        let _handle = ticks.insert(waker, 1000);

        let expired = ticks.advance(1000);
        assert_eq!(expired.len(), 1);
        assert_eq!(ticks.now(), 1000);
    }

    #[test]
    fn test_queue_after_an_advance() {
        let mut ticks = Ticks::new();
        let counter1 = Arc::new(Mutex::new(0));
        let counter2 = Arc::new(Mutex::new(0));

        let _h1 = ticks.insert(mock_waker(counter1), 63);
        // Insert timer that wraps around
        let _h2 = ticks.insert(mock_waker(counter2), 65);

        let expired = ticks.advance(65);
        assert_eq!(expired.len(), 2);
    }

    #[test]
    fn test_queue_nearest_wakeup_updates() {
        let mut ticks = Ticks::new();
        let counter = Arc::new(Mutex::new(0));

        let _h1 = ticks.insert(mock_waker(counter.clone()), 100);
        assert_eq!(
            ticks.nearest_wakeup(),
            Some(std::num::NonZeroU64::new(100).unwrap())
        );

        let _h2 = ticks.insert(mock_waker(counter.clone()), 50);
        assert_eq!(
            ticks.nearest_wakeup(),
            Some(std::num::NonZeroU64::new(50).unwrap())
        );

        let _h3 = ticks.insert(mock_waker(counter), 200);
        assert_eq!(
            ticks.nearest_wakeup(),
            Some(std::num::NonZeroU64::new(50).unwrap())
        );

        ticks.advance(50);
        assert_eq!(
            ticks.nearest_wakeup(),
            Some(std::num::NonZeroU64::new(100).unwrap())
        );
    }

    #[test]
    fn test_queue_boundary_values() {
        let mut ticks = Ticks::new();
        let counter = Arc::new(Mutex::new(0));

        let _h1 = ticks.insert(mock_waker(counter.clone()), 63);
        let expired = ticks.advance(63);
        assert_eq!(expired.len(), 1);

        let _h2 = ticks.insert(mock_waker(counter.clone()), 64);
        let expired = ticks.advance(64);
        assert_eq!(expired.len(), 1);

        let _h3 = ticks.insert(mock_waker(counter.clone()), 4095);
        let expired = ticks.advance(4095);
        assert_eq!(expired.len(), 1);

        let _h4 = ticks.insert(mock_waker(counter), 4096);
        let expired = ticks.advance(4096);
        assert_eq!(expired.len(), 1);
    }

    #[test]
    fn test_queue_zero_advance() {
        let mut ticks = Ticks::new();
        let counter = Arc::new(Mutex::new(0));
        let waker = mock_waker(counter);

        let _handle = ticks.insert(waker, 100);
        let expired = ticks.advance(0);
        assert!(expired.is_empty());
        assert_eq!(ticks.now(), 0);
    }

    #[test]
    fn test_queue_far_timer() {
        let mut ticks = Ticks::new();
        let counter = Arc::new(Mutex::new(0));

        let _handle = ticks.insert(mock_waker(counter), 5000);

        let expired = ticks.advance(5000);
        assert_eq!(expired.len(), 1);
    }

    #[test]
    fn test_queue_many_timers() {
        let mut ticks = Ticks::new();
        let mut handles = Vec::new();
        let counter = Arc::new(Mutex::new(0));

        for i in 1..=100 {
            let waker = mock_waker(counter.clone());
            let handle = ticks.insert(waker, i * 10);
            handles.push(handle);
        }

        assert_eq!(
            ticks.nearest_wakeup(),
            Some(std::num::NonZeroU64::new(10).unwrap())
        );

        for (i, handle) in handles.iter().enumerate() {
            if i % 2 == 0 {
                ticks.remove(*handle);
            }
        }

        let expired = ticks.advance(1000);
        assert_eq!(expired.len(), 50);
    }

    #[test]
    fn test_queue_cancelled_timers_do_not_pile_up() {
        let mut ticks = Ticks::new();
        let counter = Arc::new(Mutex::new(0));

        let _live = ticks.insert(mock_waker(counter.clone()), 10);

        // A `Sleep` polled again before its deadline cancels and resubmits its
        // timer: a busy connection with an hour-long timeout does this on every
        // wakeup.
        for _ in 0..10_000 {
            let handle = ticks.insert(mock_waker(counter.clone()), 3_600_000);
            ticks.remove(handle);
        }

        assert!(
            ticks.queue.wakers.len() < 100,
            "the queue holds {} entries for 1 live timer",
            ticks.queue.wakers.len()
        );
        assert_eq!(
            ticks.nearest_wakeup(),
            Some(std::num::NonZeroU64::new(10).unwrap())
        );
    }

    #[test]
    fn test_queue_reinsert_on_early_wake() {
        let mut ticks = Ticks::new();
        let counter = Arc::new(Mutex::new(0));
        let waker = mock_waker(counter);

        let _handle = ticks.insert(waker, 100);

        let expired = ticks.advance(50);
        assert!(expired.is_empty());
        assert!(!ticks.is_empty());

        assert_eq!(
            ticks.nearest_wakeup(),
            Some(std::num::NonZeroU64::new(100).unwrap())
        );

        let expired = ticks.advance(50);
        assert_eq!(expired.len(), 1);
    }

    /// Runs `timer` like the executor, which waits as long as it is told to, but never longer than
    /// `spin`. Returns when the timer fired and how often it spun.
    fn run_until_fired(
        timer: &Timer,
        start: Instant,
        fired: &Mutex<u32>,
        spin: Duration,
    ) -> (Duration, u32) {
        let mut now = start;
        let mut spins = 0;
        loop {
            let (wait, _) = timer.spin_at(now);
            spins += 1;
            if *fired.lock() > 0 {
                return (now - start, spins);
            }
            now += wait.expect("a timer is pending").min(spin);
        }
    }

    // Requirement: a busy runtime spins many times per millisecond, and its timers still fire.
    #[test]
    fn spins_shorter_than_a_tick_add_up() {
        let timer = Timer::new();
        let start = Instant::now();
        timer.spin_at(start);
        let fired = Arc::new(Mutex::new(0));
        let deadline = Duration::from_millis(300);
        timer.submit_at(start, start + deadline, mock_waker(Arc::clone(&fired)));
        for spin in 1..=310 * 7 {
            let now = Duration::from_micros(spin * 143);
            timer.spin_at(start + now);
            if *fired.lock() > 0 {
                assert!(now >= deadline, "fired early, after {now:?}");
                return;
            }
        }
        panic!("the timer did not fire");
    }

    // Requirement: a timer never fires early and at most 2 ms late, whatever its delay is and
    // whenever it starts, and the runtime does not spin while it waits.
    #[test]
    fn timers_fire_on_time() {
        const LATE: Duration = Duration::from_millis(2);
        let borders = [64, 64 * 64, 64 * 64 * 64, 64 * 64 * 64 * 64];
        let delays = borders
            .into_iter()
            .flat_map(|border| border - 3..=border + 3)
            .chain([1, 2, 5, 10, 31, 32, 33, 100, 127, 128, 129, 5000, 3_600_000]);
        for delay in delays.map(Duration::from_millis) {
            for age in [
                0, 400, 999, 1000, 10_000, 63_500, 64_000, 100_000, 4_095_900,
            ] {
                for spin in [Duration::MAX, delay / 7 + Duration::from_micros(300)] {
                    let timer = Timer::new();
                    let created = Instant::now();
                    timer.spin_at(created);
                    // Another timer keeps the clock of the timers running.
                    let other = Arc::new(Mutex::new(0));
                    timer.submit_at(created, created + 9 * delay, mock_waker(other));
                    let start = created + Duration::from_micros(age).min(8 * delay);
                    timer.spin_at(start);
                    let fired = Arc::new(Mutex::new(0));
                    timer.submit_at(start, start + delay, mock_waker(Arc::clone(&fired)));
                    let (elapsed, spins) = run_until_fired(&timer, start, &fired, spin);
                    let case = format!("{delay:?} after {age} us, spin {spin:?}: {elapsed:?}");
                    assert!(elapsed >= delay, "early: {case}");
                    assert!(elapsed <= delay + LATE, "late: {case}");
                    assert!(spins <= 12, "{spins} spins: {case}");
                }
            }
        }
    }

    // Requirement: a wakeup can end a task, and what the task held can cancel its timers.
    #[test]
    fn a_wakeup_can_cancel_timers() {
        thread_local! {
            static TIMER: Timer = Timer::new();
            static HANDLE: std::cell::Cell<Option<TimerHandle>> = const { std::cell::Cell::new(None) };
        }
        struct Canceller;
        impl std::task::Wake for Canceller {
            fn wake(self: Arc<Self>) {
                let handle = HANDLE.take().expect("fired once");
                TIMER.with(|timer| timer.cancel(handle));
            }
        }
        TIMER.with(|timer| {
            let now = Instant::now();
            let second = Duration::from_secs(1);
            timer.submit_at(now, now + second, Waker::from(Arc::new(Canceller)));
            let cancelled = Arc::new(Mutex::new(0));
            let waker = mock_waker(Arc::clone(&cancelled));
            HANDLE.set(timer.submit_at(now, now + 2 * second, waker));
            assert_eq!(timer.spin_at(now + 2 * second), (None, true));
            assert_eq!(*cancelled.lock(), 0);
        });
    }
}
