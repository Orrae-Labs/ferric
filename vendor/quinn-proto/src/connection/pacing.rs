//! Pacing of packet transmissions.

use crate::{
    Duration, Instant,
    cast::{from_f64, from_u128},
};

use tracing::warn;

/// A simple token-bucket pacer
///
/// The pacer's capacity is derived from a fraction of the congestion window
/// which can be sent in regular intervals.
/// Once the bucket is empty, further transmission is blocked.
/// The bucket refills at a rate slightly faster
/// than one congestion window per RTT, as recommended in
/// <https://www.rfc-editor.org/rfc/rfc9002.html#section-7.7>
pub(super) struct Pacer {
    capacity: u64,
    last_window: u64,
    last_mtu: u16,
    tokens: u64,
    prev: Instant,
}

impl Pacer {
    /// Obtains a new [`Pacer`].
    pub(super) fn new(smoothed_rtt: Duration, window: u64, mtu: u16, now: Instant) -> Self {
        let capacity = optimal_capacity(smoothed_rtt, window, mtu);
        Self {
            capacity,
            last_window: window,
            last_mtu: mtu,
            tokens: capacity,
            prev: now,
        }
    }

    /// Record that a packet has been transmitted.
    pub(super) fn on_transmit(&mut self, packet_length: u16) {
        self.tokens = self.tokens.saturating_sub(packet_length.into());
    }

    /// Return how long we need to wait before sending `bytes_to_send`
    ///
    /// If we can send a packet right away, this returns `None`. Otherwise, returns `Some(d)`,
    /// where `d` is the time before this function should be called again.
    pub(super) fn delay(
        &mut self,
        smoothed_rtt: Duration,
        bytes_to_send: u64,
        mtu: u16,
        window: u64,
        now: Instant,
    ) -> Option<Instant> {
        debug_assert_ne!(
            window, 0,
            "zero-sized congestion control window is nonsense"
        );

        if window != self.last_window || mtu != self.last_mtu {
            self.capacity = optimal_capacity(smoothed_rtt, window, mtu);

            // Clamp the tokens to what a late wake-up may carry, so a shrinking window does not keep
            // a burst larger than that
            self.tokens = self
                .tokens
                .min(burst_limit(self.capacity, smoothed_rtt, window));
            self.last_window = window;
            self.last_mtu = mtu;
        }

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        // we disable pacing for extremely large windows
        let window = u32::try_from(window).ok()?;

        let time_elapsed = now.checked_duration_since(self.prev).unwrap_or_else(|| {
            warn!("received a timestamp earlier than a previous recorded time, ignoring");
            Duration::ZERO
        });

        if smoothed_rtt.as_nanos() == 0 {
            return None;
        }

        let elapsed_rtts = time_elapsed.as_secs_f64() / smoothed_rtt.as_secs_f64();
        let earned = f64::from(window) * 1.25 * elapsed_rtts;
        let new_tokens = from_f64(earned);
        // A late wake-up may carry more than one capacity, so let the bucket hold what the elapsed
        // time earned, bounded so a long idle cannot build an unbounded burst
        let limit = burst_limit(self.capacity, smoothed_rtt, u64::from(window));
        self.tokens = self.tokens.saturating_add(new_tokens).min(limit);

        // The time of a fraction of a token counts at the next call
        if self.tokens >= self.capacity {
            self.prev = now;
        } else if new_tokens > 0 {
            self.prev += time_elapsed.mul_f64(earned.floor() / earned);
        }

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        let missing_tokens = bytes_to_send.max(self.capacity).saturating_sub(self.tokens);
        let unscaled_delay = smoothed_rtt
            .checked_mul(u32::try_from(missing_tokens).unwrap_or(u32::MAX))
            .unwrap_or(Duration::MAX)
            / window;

        // divisions come before multiplications to prevent overflow
        // this is the time at which the pacing window becomes empty
        Some(now + (unscaled_delay / 5) * 4)
    }
}

/// The most tokens the bucket may hold, so a wake-up later than [`BURST_INTERVAL_NANOS`] does not
/// throw away the time it was late by
///
/// The bucket earns [`f64::from(window) * 1.25`] tokens per `smoothed_rtt`, so this is the tokens
/// of [`MAX_WAKEUP_DELAY_NANOS`] at that rate, never below `capacity`. It caps the catch-up burst,
/// so a long idle cannot build an unbounded one.
fn burst_limit(capacity: u64, smoothed_rtt: Duration, window: u64) -> u64 {
    let rtt = smoothed_rtt.as_nanos().max(1);
    let late = from_u128(u128::from(window) * MAX_WAKEUP_DELAY_NANOS * 5 / 4 / rtt);
    capacity.max(late)
}

/// Calculates a pacer capacity for a certain window and RTT
///
/// The goal is to emit a burst (of size `capacity`) in timer intervals
/// which compromise between
/// - ideally distributing datagrams over time
/// - constantly waking up the connection to produce additional datagrams
///
/// Too short burst intervals means we will never meet them since the timer
/// accuracy in user-space is not high enough. A wake-up that is late by more than 25% of the
/// interval still keeps the time it was late by, up to [`burst_limit`], so grouped acknowledgments
/// no longer force the rate down.
///
/// Too long burst intervals make pacing less effective.
fn optimal_capacity(smoothed_rtt: Duration, window: u64, mtu: u16) -> u64 {
    let rtt = smoothed_rtt.as_nanos().max(1);

    let capacity = from_u128(u128::from(window) * BURST_INTERVAL_NANOS / rtt);

    // Small bursts are less efficient (no GSO), could increase latency and don't effectively
    // use the channel's buffer capacity. Large bursts might block the connection on sending.
    capacity.clamp(
        MIN_BURST_SIZE * u64::from(mtu),
        MAX_BURST_SIZE * u64::from(mtu),
    )
}

/// The burst interval
///
/// The capacity will be refilled in 4/5 of that time.
/// 2ms is chosen here since framework timers might have 1ms precision.
/// If kernel-level pacing is supported later a higher time here might be
/// more applicable.
const BURST_INTERVAL_NANOS: u128 = 2_000_000; // 2ms

/// How late a wake-up may be without losing the time it was late by
///
/// Framework timers fire late under load (tokio resolves to about 1ms and adds more when busy).
/// The bucket may grow to this much time worth of tokens so a late wake-up catches up instead of
/// throwing away the window. It also bounds the burst that a long idle can build.
const MAX_WAKEUP_DELAY_NANOS: u128 = 10_000_000; // 10ms

/// Allows some usage of GSO, and doesn't slow down the handshake.
const MIN_BURST_SIZE: u64 = 10;

/// Creating 256 packets took 1ms in a benchmark, so larger bursts don't make sense.
const MAX_BURST_SIZE: u64 = 256;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn does_not_panic_on_bad_instant() {
        let old_instant = Instant::now();
        let new_instant = old_instant + Duration::from_micros(15);
        let rtt = Duration::from_micros(400);

        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(Duration::from_micros(0), 0, 1500, 1, old_instant)
                .is_none()
        );
        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(Duration::from_micros(0), 1600, 1500, 1, old_instant)
                .is_none()
        );
        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(Duration::from_micros(0), 1500, 1500, 3000, old_instant)
                .is_none()
        );
    }

    #[test]
    fn derives_initial_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let pacer = Pacer::new(rtt, window, mtu, now);
        assert_eq!(
            pacer.capacity,
            from_u128(u128::from(window) * BURST_INTERVAL_NANOS / rtt.as_nanos())
        );
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(Duration::from_millis(0), window, mtu, now);
        assert_eq!(pacer.capacity, MAX_BURST_SIZE * u64::from(mtu));
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(rtt, 1, mtu, now);
        assert_eq!(pacer.capacity, MIN_BURST_SIZE * u64::from(mtu));
        assert_eq!(pacer.tokens, pacer.capacity);
    }

    #[test]
    fn adjusts_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, now);
        assert_eq!(
            pacer.capacity,
            from_u128(u128::from(window) * BURST_INTERVAL_NANOS / rtt.as_nanos())
        );
        assert_eq!(pacer.tokens, pacer.capacity);
        let initial_tokens = pacer.tokens;

        pacer.delay(rtt, u64::from(mtu), mtu, window * 2, now);
        assert_eq!(
            pacer.capacity,
            from_u128(2 * u128::from(window) * BURST_INTERVAL_NANOS / rtt.as_nanos())
        );
        assert_eq!(pacer.tokens, initial_tokens);

        pacer.delay(rtt, u64::from(mtu), mtu, window / 2, now);
        assert_eq!(
            pacer.capacity,
            from_u128(u128::from(window) / 2 * BURST_INTERVAL_NANOS / rtt.as_nanos())
        );
        // A smaller window trims the bucket only to what a late wake-up may carry, which here still
        // holds the tokens from before
        assert_eq!(
            pacer.tokens,
            initial_tokens.min(burst_limit(pacer.capacity, rtt, window / 2))
        );
        assert_eq!(pacer.tokens, initial_tokens);

        pacer.delay(rtt, u64::from(mtu), mtu * 2, window, now);
        assert_eq!(
            pacer.capacity,
            from_u128(u128::from(window) * BURST_INTERVAL_NANOS / rtt.as_nanos())
        );

        pacer.delay(rtt, u64::from(mtu), 20_000, window, now);
        assert_eq!(pacer.capacity, 20_000_u64 * MIN_BURST_SIZE);
    }

    #[test]
    fn computes_pause_correctly() {
        let window = 2_000_000u64;
        let mtu = 1000;
        let rtt = Duration::from_millis(50);
        let old_instant = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, old_instant);
        let packet_capacity = pacer.capacity / u64::from(mtu);

        for _ in 0..packet_capacity {
            assert_eq!(
                pacer.delay(rtt, u64::from(mtu), mtu, window, old_instant),
                None,
                "When capacity is available packets should be sent immediately"
            );

            pacer.on_transmit(mtu);
        }

        let pace_duration = Duration::from_nanos(from_u128(BURST_INTERVAL_NANOS * 4 / 5));

        assert_eq!(
            pacer
                .delay(rtt, u64::from(mtu), mtu, window, old_instant)
                .expect("Send must be delayed")
                .duration_since(old_instant),
            pace_duration
        );

        // Refill half of the tokens
        assert_eq!(
            pacer.delay(
                rtt,
                u64::from(mtu),
                mtu,
                window,
                old_instant + pace_duration / 2
            ),
            None
        );
        assert_eq!(pacer.tokens, pacer.capacity / 2);

        for _ in 0..packet_capacity / 2 {
            assert_eq!(
                pacer.delay(rtt, u64::from(mtu), mtu, window, old_instant),
                None,
                "When capacity is available packets should be sent immediately"
            );

            pacer.on_transmit(mtu);
        }

        // Refill all capacity by waiting more than the expected duration
        assert_eq!(
            pacer.delay(
                rtt,
                u64::from(mtu),
                mtu,
                window,
                old_instant + pace_duration * 3 / 2
            ),
            None
        );
        assert_eq!(pacer.tokens, pacer.capacity);
    }

    /// The time between two calls can be too short for one byte
    #[test]
    fn frequent_calls_do_not_lose_time() {
        let mut now = Instant::now();
        let rtt = Duration::from_millis(100);
        let window = 12_000;
        let mut pacer = Pacer::new(rtt, window, 1200, now);
        while pacer.delay(rtt, 1200, 1200, window, now).is_none() {
            pacer.on_transmit(1200);
        }
        let start = now;
        while pacer.delay(rtt, 1200, 1200, window, now).is_some() {
            now += Duration::from_micros(1);
            assert!(now - start < rtt, "never sends again");
        }
        // 1200 bytes are a tenth of the window, which is sent in 4/5 of a round trip
        let waited = now - start;
        assert!(
            waited > Duration::from_millis(7) && waited < Duration::from_millis(9),
            "{waited:?}"
        );
    }

    /// RFC 9002 section 7.7: pacing spreads a window over a round trip. A wake-up that the framework
    /// fires late must not throw away the time it was late by, or grouped acknowledgments collapse
    /// the rate. Here the only thing that wakes the sender is its own pacing timer, fired late, with
    /// acknowledgments that arrive in groups. The sender must still reach close to the paced rate.
    #[test]
    fn late_wakeups_with_grouped_acks_keep_the_rate() {
        let rtt = Duration::from_millis(100);
        let window = 1_250_000u64;
        let mtu = 1200u16;
        let ack_interval = Duration::from_millis(25);
        let lateness = Duration::from_millis(5);
        let duration = Duration::from_secs(2);

        let start = Instant::now();
        let mut pacer = Pacer::new(rtt, window, mtu, start);
        let mut now = start;
        let mut next_ack = start + ack_interval;
        let mut sent = 0u64;

        while now < start + duration {
            // Send everything the bucket allows at this wake-up, then learn when the pacing timer
            // asks to be woken next. The framework fires it late.
            let next_pacing = loop {
                match pacer.delay(rtt, u64::from(mtu), mtu, window, now) {
                    None => {
                        pacer.on_transmit(mtu);
                        sent += u64::from(mtu);
                    }
                    Some(target) => break target + lateness,
                }
            };
            // The driver next wakes either for a group of acknowledgments or for the late timer
            while next_ack <= now {
                next_ack += ack_interval;
            }
            now = next_ack.min(next_pacing.max(now + Duration::from_micros(1)));
        }

        let achieved = crate::cast::to_f64(sent) / duration.as_secs_f64();
        // The paced rate is 5/4 of a window per round trip
        let paced_rate = crate::cast::to_f64(window) * 1.25 / rtt.as_secs_f64();
        // Without carrying the late time the bucket is capped at one 2 ms burst per wake-up, so the
        // rate falls to roughly a third. The fix keeps it near the paced rate.
        assert!(
            achieved > paced_rate * 0.9,
            "rate {achieved:.0} B/s collapsed below the paced {paced_rate:.0} B/s"
        );
    }
}
