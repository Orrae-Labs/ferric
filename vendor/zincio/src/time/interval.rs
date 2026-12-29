//! Interval for periodic tick scheduling with drift compensation.

use std::time::{Duration, Instant};

use super::{deadline_after, sleep::Sleep};

/// How to handle missed ticks for `Interval`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissedTickBehavior {
    /// Skip missed ticks and schedule the next tick at the next future multiple.
    Skip,
    /// Return the number of missed ticks so the caller can run catch-up loop.
    CatchUp,
}

/// Periodic ticks at a steady cadence.
///
/// Each tick tries to occur at an integer multiple of the period after the start of the
/// interval, so that delays do not add up.
///
/// Example:
/// ```ignore
/// let mut interval = Interval::new(Duration::from_millis(100));
/// loop {
///     let ticks = interval.tick().await;
///     for _ in 0..ticks { /* handle tick */ }
/// }
/// ```
pub struct Interval {
    period: Duration,
    /// The next absolute deadline for the interval. If `None`, the next tick
    /// will be scheduled relative to the current time.
    pub next_deadline: Option<Instant>,
    /// Behavior when ticks are missed.
    missed_tick_behavior: MissedTickBehavior,
}

impl Interval {
    #[inline]
    #[must_use]
    pub const fn new(period: Duration) -> Self {
        Self {
            period,
            next_deadline: None,
            missed_tick_behavior: MissedTickBehavior::Skip,
        }
    }

    /// Configure how missed ticks are handled.
    #[inline]
    pub const fn set_missed_tick_behavior(&mut self, behavior: MissedTickBehavior) {
        self.missed_tick_behavior = behavior;
    }

    /// Reset the interval schedule so the next tick is computed relative to
    /// the time when `tick()` is next called (useful when you want to restart
    /// the cadence).
    #[inline]
    pub const fn reset(&mut self) {
        self.next_deadline = None;
    }

    /// Await the next tick. Returns the number of ticks that should be processed:
    /// - For `MissedTickBehavior::Skip` this will be `1`.
    /// - For `MissedTickBehavior::CatchUp` this may be `> 1` if several periods were missed.
    ///
    /// # Panics
    ///
    /// Panics if the number of missed ticks when catching up overflows `u64`
    /// (only possible with an extremely large elapsed time and tiny period).
    #[expect(
        clippy::expect_used,
        reason = "a documented panic: even a period of 1 ns has to be late by 584 years"
    )]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    pub async fn tick(&mut self) -> u64 {
        let now = Instant::now();

        // Determine base next (the previous next_deadline or now+period)
        let base_next = self
            .next_deadline
            .unwrap_or_else(|| deadline_after(now, self.period));

        match self.missed_tick_behavior {
            MissedTickBehavior::Skip => {
                // Advance target forward until it's in the future.
                let mut target = base_next;
                if target <= now {
                    if self.period.as_nanos() == 0 {
                        target = now;
                    } else {
                        // Advance by whole periods until target > now.
                        // The number of iterations is typically small.
                        let mut cnt: u64 = 0;
                        while target <= now {
                            target = deadline_after(target, self.period);
                            cnt = cnt.saturating_add(1);
                            // `deadline_after` cannot advance a target at the end of the clock.
                            if cnt == u64::MAX {
                                break;
                            }
                        }
                    }
                }

                let remaining = target.saturating_duration_since(Instant::now());
                if remaining.as_millis() == 0 {
                    // For immediate remaining, yield once to avoid busy-looping.
                    Sleep::new_with_zero_behavior(remaining, super::sleep::ZeroBehavior::Yield)
                        .await;
                } else {
                    Sleep::new(remaining).await;
                }

                // Schedule next deadline for subsequent tick
                self.next_deadline = Some(deadline_after(target, self.period));
                1
            }
            MissedTickBehavior::CatchUp => {
                if base_next > now {
                    // Not missed yet: sleep until base_next and return 1
                    let remaining = base_next.saturating_duration_since(Instant::now());
                    if remaining.as_millis() == 0 {
                        Sleep::new_with_zero_behavior(remaining, super::sleep::ZeroBehavior::Yield)
                            .await;
                    } else {
                        Sleep::new(remaining).await;
                    }
                    self.next_deadline = Some(deadline_after(base_next, self.period));
                    1
                } else {
                    // We missed one or more ticks. Compute how many.
                    if self.period.as_nanos() == 0 {
                        // If period is zero, avoid infinite loops; treat as a single tick.
                        self.next_deadline = Some(Instant::now());
                        return 1;
                    }

                    let elapsed = now.duration_since(base_next);
                    let missed = u64::try_from(elapsed.as_nanos() / self.period.as_nanos())
                        .expect("tick count fits in u64")
                        + 1;

                    // Advance base_next by `missed` periods to compute the next deadline.
                    let mut new_next = base_next;
                    for _ in 0..missed {
                        new_next = deadline_after(new_next, self.period);
                    }

                    // Set next_deadline to the instant after the catch-up window.
                    self.next_deadline = Some(deadline_after(new_next, self.period));

                    missed
                }
            }
        }
    }
}
