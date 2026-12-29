//! A small `time` utility module for `zincio`.
//!
//! This module provides:
//! - `Sleep`: a Future that completes after a duration.
//! - `Interval`: a convenience type with a `tick().await` method to await periodic ticks.
//! - `timeout`: a function / `Timeout` future that races a future against a timeout.
//!
//! Implementation notes:
//! - The runtime's `Timer` driver (in `crate::timer`) is accessed through
//!   `crate::executor::current_timer()` which returns an `Rc<Timer>` when called
//!   from inside a runtime. Calling these time utilities outside a runtime will
//!   panic (matching the library's general behavior for runtime-only APIs).
//! - The `Timer` driver accepts a `Waker` and returns an optional `TimerHandle`.
//!   We store the `TimerHandle` and cancel it if the Sleep is dropped before firing.

mod interval;
mod sleep;
mod timeout;

// Re-export public types and functions
pub use interval::{Interval, MissedTickBehavior};
pub use sleep::{Sleep, ZeroBehavior};
pub use timeout::{timeout, Timeout, TimeoutError};

use std::time::{Duration, Instant};

/// About 30 years.
const FAR_FUTURE: Duration = Duration::from_hours(30 * 365 * 24);

/// Returns the time `duration` after `start`, or one in the far future if the system cannot
/// express it.
fn deadline_after(start: Instant, duration: Duration) -> Instant {
    start
        .checked_add(duration)
        .or_else(|| start.checked_add(FAR_FUTURE))
        .unwrap_or(start)
}

/// Convenience builder: returns a `Sleep` future.
#[inline]
#[must_use]
pub fn sleep(duration: Duration) -> Sleep {
    Sleep::new(duration)
}

/// Convenience builder allowing zero-behavior control for tiny durations.
#[inline]
#[must_use]
pub fn sleep_with_zero_behavior(duration: Duration, behavior: ZeroBehavior) -> Sleep {
    Sleep::new_with_zero_behavior(duration, behavior)
}

/// Convenience builder: returns an `Interval`.
#[inline]
#[must_use]
pub const fn interval(period: Duration) -> Interval {
    Interval::new(period)
}

/// Convenience builder: returns a `Sleep` that completes at the provided absolute `Instant`.
#[inline]
#[must_use]
pub const fn sleep_until(deadline: Instant) -> Sleep {
    Sleep::sleep_until(deadline)
}

/// Convenience async function that awaits `future` but returns an error if it
/// does not complete before the absolute `deadline` Instant.
///
/// # Errors
/// Returns an error if `future` does not complete before `deadline`.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
)]
pub async fn timeout_at<T>(
    deadline: Instant,
    future: impl std::future::Future<Output = T>,
) -> Result<T, TimeoutError> {
    let dur = deadline.saturating_duration_since(Instant::now());
    timeout(dur, future).await
}

/// Convenience builder: returns an `Interval` with the first tick scheduled to
/// complete at `first_tick_instant` and subsequent ticks every `period`.
#[inline]
#[must_use]
pub const fn interval_at(first_tick_instant: Instant, period: Duration) -> Interval {
    let mut iv = Interval::new(period);
    iv.next_deadline = Some(first_tick_instant);
    iv
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::AnyDriver;
    use std::cell::Cell;
    use std::future::poll_fn;
    use std::rc::Rc;
    use std::task::Poll;

    #[test]
    fn timeout_expires() {
        let rt = crate::executor::Runtime::new(AnyDriver::new_mock());
        let res = rt.block_on(async {
            let never = async {
                futures_util::future::pending::<()>().await;
            };
            timeout(Duration::from_millis(1), never).await
        });
        assert!(res.is_err());
    }

    #[test]
    fn timeout_succeeds_if_future_completes() {
        let rt = crate::executor::Runtime::new(AnyDriver::new_mock());
        let res = rt.block_on(async { timeout(Duration::from_secs(1), async { 123usize }).await });
        assert_eq!(res, Ok(123usize));
    }

    // Requirement: a duration that is too long for the clock means "never", also in a setting.
    #[test]
    fn the_longest_durations_do_not_end() {
        let drivers = [
            std::io::Result::Ok(AnyDriver::new_mock()),
            #[cfg(unix)]
            AnyDriver::new_mio(),
            #[cfg(target_os = "linux")]
            AnyDriver::new_uring(),
        ];
        for driver in drivers.into_iter().flatten() {
            crate::executor::Runtime::new(driver).block_on(async {
                let short = Duration::from_millis(20);
                for long in [Duration::MAX, Duration::from_secs(u64::MAX / 2 - 1_000_000)] {
                    assert!(timeout(short, sleep(long)).await.is_err());
                    let yielding = sleep_with_zero_behavior(long, ZeroBehavior::Yield);
                    assert!(timeout(short, yielding).await.is_err());
                    for behavior in [MissedTickBehavior::Skip, MissedTickBehavior::CatchUp] {
                        let mut ticks = interval(long);
                        ticks.set_missed_tick_behavior(behavior);
                        assert!(timeout(short, ticks.tick()).await.is_err());
                    }
                    let mut started = interval_at(Instant::now(), long);
                    assert!(timeout(short, started.tick()).await.is_err());
                }
                assert_eq!(timeout(Duration::MAX, async { 1 }).await, Ok(1));
            });
        }
    }

    #[test]
    fn interval_catchup_returns_multiple() {
        let rt = crate::executor::Runtime::new(AnyDriver::new_mock());
        rt.block_on(async {
            let mut interval = Interval::new(Duration::from_millis(1));
            interval.set_missed_tick_behavior(MissedTickBehavior::CatchUp);
            // Initialise baseline
            let _ = interval.tick().await;
            // Artificially push next_deadline into the past to simulate missed ticks
            interval.next_deadline = Some(
                Instant::now()
                    .checked_sub(Duration::from_millis(10))
                    .unwrap(),
            );
            let missed = interval.tick().await;
            assert!(missed >= 10); // - at least 10 ticks per 1 ms
        });
    }

    // Requirement: ticks fall on multiples of the period after the start, also the first one after
    // missed ticks (as with `MissedTickBehavior::Burst` of tokio, which returns them one by one).
    #[test]
    fn an_interval_that_catches_up_keeps_its_cadence() {
        const PERIOD: Duration = Duration::from_secs(2);
        let runtime = crate::executor::Runtime::new(AnyDriver::new_mock());
        runtime.block_on(async {
            let start = Instant::now()
                .checked_sub(PERIOD * 5 / 2)
                .expect("the system runs for longer than this test looks back");
            let mut ticks = interval_at(start, PERIOD);
            ticks.set_missed_tick_behavior(MissedTickBehavior::CatchUp);
            assert_eq!(ticks.tick().await, 3);
            assert_eq!(ticks.next_deadline, Some(start + PERIOD * 3));
        });
    }

    // Requirement: a task that is always ready does not hold up the timers of the others.
    #[test]
    fn timers_fire_on_a_busy_runtime() {
        const DELAY: Duration = Duration::from_millis(300);
        const LIMIT: Duration = Duration::from_secs(5);
        let rt = crate::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .expect("a runtime");
        let elapsed = rt.block_on(async {
            let start = Instant::now();
            let is_done = Rc::new(Cell::new(false));
            crate::spawn({
                let is_done = Rc::clone(&is_done);
                async move {
                    while !is_done.get() && start.elapsed() < LIMIT {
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
                }
            });
            // The root future is polled on its own, so this waits in a task.
            crate::spawn(async move {
                sleep(DELAY).await;
                is_done.set(true);
            })
            .await;
            start.elapsed()
        });
        assert!(elapsed >= DELAY && elapsed < DELAY * 3 / 2, "{elapsed:?}");
    }
}
