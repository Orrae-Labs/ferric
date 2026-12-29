//! What this process knows about the renewal of a certificate. A new
//! configuration starts without it.

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime};

/// When to ask for renewal information again after an error (RFC 9773
/// section 4.3.3).
const CHECK_INTERVAL_AFTER_ERROR: Duration = Duration::from_hours(6);
/// Limits for the interval that the ACME server asks for (RFC 9773 section
/// 4.3.2).
const MIN_CHECK_INTERVAL: Duration = Duration::from_mins(1);
const MAX_CHECK_INTERVAL: Duration = Duration::from_hours(24);

/// Renewal state of one [`AcmeConfig`](crate::config::AcmeConfig).
#[derive(Default)]
pub struct RenewalState {
    /// By certificate DER: the installed certificate, and the cached one while
    /// it differs.
    schedules: HashMap<Vec<u8>, RenewalSchedule>,
    pub(crate) orders: OrderBackoff,
}

/// Delay before an order is repeated for the first time. A short one, because
/// the server may only have started.
const FIRST_ORDER_DELAY: Duration = Duration::from_secs(30);
/// With this factor, no more than five orders fail within an hour, which is a
/// common limit of ACME servers.
const ORDER_DELAY_FACTOR: u32 = 4;
const MAX_ORDER_DELAY: Duration = Duration::from_hours(4);

/// How soon after the end of a delay the order after a successful one counts as
/// repeated, in addition to the length of that delay.
const REPEATED_ORDER_TOLERANCE: Duration = Duration::from_mins(1);

/// Holds back orders after failed ones, and orders that repeat too soon.
///
/// Orders repeat when each new certificate is due for renewal at once, because
/// the clock is wrong or because the ACME server says so.
#[derive(Default)]
pub struct OrderBackoff {
    last_order: LastOrder,
}

#[derive(Default)]
enum LastOrder {
    #[default]
    None,
    Succeeded(OrderDelay),
    Failed(OrderDelay),
}

/// The delay after an order.
#[derive(Clone, Copy)]
struct OrderDelay {
    length: Duration,
    end: Instant,
}

impl OrderDelay {
    fn first(now: Instant) -> Self {
        Self::new(FIRST_ORDER_DELAY, now)
    }

    /// A longer delay than `self`, up to [`MAX_ORDER_DELAY`].
    fn increased(self, now: Instant) -> Self {
        let length = self.length.saturating_mul(ORDER_DELAY_FACTOR);
        Self::new(length.min(MAX_ORDER_DELAY), now)
    }

    fn new(length: Duration, now: Instant) -> Self {
        Self {
            length,
            end: now + length,
        }
    }
}

impl OrderBackoff {
    pub(super) fn is_order_allowed(&self, now: Instant) -> bool {
        match &self.last_order {
            LastOrder::None => true,
            LastOrder::Succeeded(delay) | LastOrder::Failed(delay) => delay.end <= now,
        }
    }

    /// Increases the delay after the last failure, up to [`MAX_ORDER_DELAY`].
    pub(super) fn record_failure(&mut self, now: Instant) {
        self.last_order = LastOrder::Failed(match self.last_order {
            LastOrder::Failed(last) => last.increased(now),
            LastOrder::None | LastOrder::Succeeded(_) => OrderDelay::first(now),
        });
    }

    /// Increases the delay after the last success if this order came right after
    /// that delay.
    pub(super) fn record_success(&mut self, now: Instant) {
        self.last_order = LastOrder::Succeeded(match self.last_order {
            LastOrder::Succeeded(last)
                if now <= last.end + last.length + REPEATED_ORDER_TOLERANCE =>
            {
                last.increased(now)
            }
            LastOrder::None | LastOrder::Succeeded(_) | LastOrder::Failed(_) => {
                OrderDelay::first(now)
            }
        });
    }

    pub(crate) const fn delay_after_failure(&self) -> Option<Duration> {
        match &self.last_order {
            LastOrder::Failed(delay) => Some(delay.length),
            LastOrder::None | LastOrder::Succeeded(_) => None,
        }
    }
}

/// What the ACME server last said about the renewal of a certificate.
struct RenewalSchedule {
    last_check: LastCheck,
    next_check: Instant,
}

enum LastCheck {
    Answered {
        renew_at: SystemTime,
    },
    Failed {
        /// From the last check with an answer, if there was one.
        earlier_renew_at: Option<SystemTime>,
    },
}

impl LastCheck {
    const fn renew_at(&self) -> Option<SystemTime> {
        match self {
            Self::Answered { renew_at } => Some(*renew_at),
            Self::Failed { earlier_renew_at } => *earlier_renew_at,
        }
    }
}

impl RenewalState {
    /// Whether to ask the ACME server for the renewal information of
    /// `certificate`.
    pub(super) fn is_check_due(&self, certificate: &[u8], now: Instant) -> bool {
        self.schedules
            .get(certificate)
            .is_none_or(|schedule| schedule.next_check <= now)
    }

    /// Records the answer to a check, or `None` when it failed.
    pub(super) fn record_check(
        &mut self,
        certificate: &[u8],
        answer: Option<(instant_acme::RenewalInfo, Duration)>,
        now: Instant,
    ) {
        let answer = answer.and_then(|(info, retry_after)| {
            let window = info.suggested_window;
            let renew_at = renewal_time(certificate, window.start.into(), window.end.into())?;
            Some((renew_at, retry_after))
        });
        let schedule = match answer {
            Some((renew_at, retry_after)) => RenewalSchedule {
                last_check: LastCheck::Answered { renew_at },
                next_check: now + retry_after.clamp(MIN_CHECK_INTERVAL, MAX_CHECK_INTERVAL),
            },
            None => RenewalSchedule {
                last_check: LastCheck::Failed {
                    earlier_renew_at: self
                        .schedules
                        .get(certificate)
                        .and_then(|schedule| schedule.last_check.renew_at()),
                },
                next_check: now + CHECK_INTERVAL_AFTER_ERROR,
            },
        };
        self.schedules.insert(certificate.to_vec(), schedule);
    }

    /// Whether to renew `certificate`. `is_due_by_lifetime` decides while the
    /// ACME server gives no current information.
    pub(super) fn is_renewal_due(
        &self,
        certificate: &[u8],
        is_due_by_lifetime: bool,
        now: SystemTime,
    ) -> bool {
        self.schedules
            .get(certificate)
            .map_or(is_due_by_lifetime, |schedule| match schedule.last_check {
                LastCheck::Answered { renew_at } => renew_at <= now,
                LastCheck::Failed { earlier_renew_at } => {
                    is_due_by_lifetime || earlier_renew_at.is_some_and(|renew_at| renew_at <= now)
                }
            })
    }

    /// Forgets every certificate other than `certificate`.
    pub(super) fn keep_only(&mut self, certificate: &[u8]) {
        self.schedules.retain(|known, _| known == certificate);
    }
}

/// A random point in the suggested window (RFC 9773 section 4.2), or `None` for
/// an empty or reversed window. It depends only on the certificate and the
/// window, so that later checks and instances that share a cache agree.
fn renewal_time(certificate: &[u8], start: SystemTime, end: SystemTime) -> Option<SystemTime> {
    let window = end.duration_since(start).ok()?;
    if window.is_zero() {
        return None;
    }
    let hash = xxhash_rust::xxh3::xxh3_64(certificate);
    // The hash is a fraction of 2^64, so the offset is less than the window.
    let offset_secs = (u128::from(window.as_secs()) * u128::from(hash)) >> 64;
    start.checked_add(Duration::from_secs(u64::try_from(offset_secs).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERTIFICATE: &[u8] = b"certificate";

    fn info(start: SystemTime, end: SystemTime) -> instant_acme::RenewalInfo {
        instant_acme::RenewalInfo {
            suggested_window: instant_acme::SuggestedWindow {
                start: start.into(),
                end: end.into(),
            },
            explanation_url: None,
        }
    }

    /// Asserts that the check after `checked` is due after `interval`.
    fn assert_next_check(state: &RenewalState, checked: Instant, interval: Duration) {
        let second = Duration::from_secs(1);
        assert!(!state.is_check_due(CERTIFICATE, checked + interval.saturating_sub(second)));
        assert!(state.is_check_due(CERTIFICATE, checked + interval));
    }

    // Requirement (RFC 9773 section 4.3.2): the next check is at the time in
    // Retry-After, within reasonable limits. The section names one minute and
    // one day.
    #[test]
    fn the_next_check_follows_retry_after() {
        let hour = Duration::from_hours(1);
        let (checked, start) = (Instant::now(), SystemTime::now() + hour);
        for (retry_after, interval) in [
            (Duration::ZERO, Duration::from_mins(1)),
            (hour, hour),
            (Duration::from_secs(u64::MAX), Duration::from_hours(24)),
        ] {
            let mut state = RenewalState::default();
            assert!(state.is_check_due(CERTIFICATE, checked));
            let answer = (info(start, start + hour), retry_after);
            state.record_check(CERTIFICATE, Some(answer), checked);
            assert_next_check(&state, checked, interval);
        }
    }

    // Requirement (RFC 9773 sections 4.2 and 4.3.3): after an error, which an
    // empty or reversed window also is, the next check is after six hours, and
    // the lifetime of the certificate decides about the renewal.
    #[test]
    fn errors_are_followed_by_a_check_after_six_hours() {
        let hour = Duration::from_hours(1);
        let (checked, now) = (Instant::now(), SystemTime::now());
        for answer in [
            None,
            Some((info(now, now), hour)),
            Some((info(now, now - hour), hour)),
        ] {
            let mut state = RenewalState::default();
            state.record_check(CERTIFICATE, answer, checked);
            assert_next_check(&state, checked, Duration::from_hours(6));
            assert!(state.is_renewal_due(CERTIFICATE, true, now));
            assert!(!state.is_renewal_due(CERTIFICATE, false, now));
        }
    }

    // Requirement: the first order is immediate, failed orders are repeated
    // after 30 seconds, then after four times as long each time, up to 4 hours,
    // and an issued certificate ends the delay.
    #[test]
    fn failed_orders_are_repeated_after_growing_delays() {
        let mut orders = OrderBackoff::default();
        let mut now = Instant::now();
        assert!(orders.is_order_allowed(now));
        for seconds in [30, 120, 480, 1920, 7680, 14400, 14400] {
            orders.record_failure(now);
            let delay = Duration::from_secs(seconds);
            assert_eq!(orders.delay_after_failure(), Some(delay));
            assert!(!orders.is_order_allowed(now + delay.saturating_sub(Duration::from_secs(1))));
            now += delay;
            assert!(orders.is_order_allowed(now));
        }

        orders.record_success(now);
        assert_eq!(orders.delay_after_failure(), None);
        now += FIRST_ORDER_DELAY;
        assert!(orders.is_order_allowed(now));
    }

    // Requirement: certificates that are due for renewal as soon as they are
    // issued do not use up the limits of the ACME server. Short-lived
    // certificates are renewed in time.
    #[test]
    fn orders_right_after_a_success_are_delayed_more_and_more() {
        let mut orders = OrderBackoff::default();
        let mut now = Instant::now();
        for seconds in [30, 120, 480, 1920, 7680, 14400, 14400] {
            orders.record_success(now);
            let delay = Duration::from_secs(seconds);
            assert!(!orders.is_order_allowed(now + delay.saturating_sub(Duration::from_secs(1))));
            now += delay;
            assert!(orders.is_order_allowed(now));
            // The check runs every 10 seconds, and the order takes some time.
            now += Duration::from_secs(20);
        }

        let mut orders = OrderBackoff::default();
        for _ in 0..10 {
            assert!(orders.is_order_allowed(now));
            orders.record_success(now);
            now += Duration::from_mins(3);
        }
    }

    // Requirement (RFC 9773 section 4.2): the renewal time is a uniform random
    // time within the window. The same certificate always gets the same one.
    #[test]
    fn the_renewal_time_is_a_stable_point_in_the_window() {
        let start = SystemTime::now();
        let window = Duration::from_hours(48);
        let offsets: Vec<Duration> = (0..1000_u32)
            .map(|serial| {
                let certificate = serial.to_be_bytes();
                let time = renewal_time(&certificate, start, start + window).unwrap();
                assert_eq!(
                    renewal_time(&certificate, start, start + window),
                    Some(time)
                );
                time.duration_since(start).unwrap()
            })
            .collect();
        assert!(offsets.iter().all(|offset| *offset < window));
        // Each quarter of the window gets about 250 of the 1000 certificates.
        for quarter in 0..4 {
            let from = window / 4 * quarter;
            let quarter = from..from + window / 4;
            let count = offsets
                .iter()
                .filter(|offset| quarter.contains(*offset))
                .count();
            assert!((200..=300).contains(&count), "{count}");
        }
    }

    // Requirement: a failed check does not lose a time that the server gave.
    #[test]
    fn a_failed_check_keeps_the_last_schedule() {
        let hour = Duration::from_hours(1);
        let (checked, now) = (Instant::now(), SystemTime::now());
        let mut state = RenewalState::default();
        let answer = (info(now + hour, now + hour * 2), hour);
        state.record_check(CERTIFICATE, Some(answer), checked);
        // The information of the server has priority over the lifetime.
        assert!(!state.is_renewal_due(CERTIFICATE, true, now));

        state.record_check(CERTIFICATE, None, checked);
        assert!(!state.is_renewal_due(CERTIFICATE, false, now));
        assert!(state.is_renewal_due(CERTIFICATE, false, now + hour * 2));
        assert!(state.is_renewal_due(CERTIFICATE, true, now));
    }
}
