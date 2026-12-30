use std::any::Any;
use std::cmp;
use std::sync::Arc;

use super::{BASE_DATAGRAM_SIZE, Controller, ControllerFactory, SendState};
use crate::cast::{from_f64, to_f64};
use crate::connection::RttEstimator;
use crate::{Duration, Instant};

/// What the window is multiplied with after a loss (RFC 9438 section 4.6)
const BETA_CUBIC: f64 = 0.7;

/// How fast the window grows (RFC 9438 section 5.1)
const C: f64 = 0.4;

/// The variables of RFC 9438 section 4.1.2
#[derive(Debug, Default, Clone)]
pub(super) struct State {
    k: f64,

    w_max: f64,

    // The window that Reno would have by now.
    w_est: f64,

    // The window before the last congestion event.
    window_prior: f64,

    // Store cwnd increment during congestion avoidance.
    cwnd_inc: u64,

    // Since when the application has not used the window.
    app_limited_since: Option<Instant>,

    // How long that was the case since the last congestion event, without `app_limited_since`.
    app_limited: Duration,
}

/// The windows are in bytes, where the RFC counts in segments.
impl State {
    // K = cbrt(w_max * (1 - beta_cubic) / C) (Eq. 2)
    fn cubic_k(&self, max_datagram_size: u64) -> f64 {
        let w_max = self.w_max / to_f64(max_datagram_size);
        (w_max * (1.0 - BETA_CUBIC) / C).cbrt()
    }

    // W_cubic(t) = C * (t - K)^3 + w_max (Eq. 1)
    fn w_cubic(&self, t: Duration, max_datagram_size: u64) -> f64 {
        let w_max = self.w_max / to_f64(max_datagram_size);

        C.mul_add((t.as_secs_f64() - self.k).powi(3), w_max) * to_f64(max_datagram_size)
    }

    // W_est = W_est + alpha * segments_acked / cwnd (Figure 4)
    fn update_w_est(&mut self, bytes: u64, window: u64, max_datagram_size: u64) {
        let alpha = if self.w_est >= self.window_prior {
            1.0
        } else {
            3.0 * (1.0 - BETA_CUBIC) / (1.0 + BETA_CUBIC)
        };
        self.w_est =
            (alpha * to_f64(bytes) / to_f64(window)).mul_add(to_f64(max_datagram_size), self.w_est);
    }
}

/// The RFC 9438 congestion controller, as widely used for TCP
#[derive(Debug, Clone)]
pub struct Cubic {
    config: Arc<CubicConfig>,
    /// Maximum number of bytes in flight that may be sent.
    window: u64,
    /// Slow start threshold in bytes. When the congestion window is below ssthresh, the mode is
    /// slow start and the window grows by the number of bytes acknowledged.
    ssthresh: u64,
    /// The time when QUIC first detects a loss, causing it to enter recovery. When a packet sent
    /// after this time is acknowledged, QUIC exits recovery.
    recovery_start_time: Option<Instant>,
    state: State,
    current_mtu: u64,
}

impl Cubic {
    /// Construct a state using the given `config` and current time `now`
    #[must_use]
    pub fn new(config: Arc<CubicConfig>, _now: Instant, current_mtu: u16) -> Self {
        Self {
            window: config.initial_window.max(2 * u64::from(current_mtu)),
            ssthresh: u64::MAX,
            recovery_start_time: None,
            config,
            state: State::default(),
            current_mtu: u64::from(current_mtu),
        }
    }

    const fn minimum_window(&self) -> u64 {
        2 * self.current_mtu
    }
}

impl Controller for Cubic {
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
        _send_state: SendState,
    ) {
        if app_limited {
            self.state.app_limited_since.get_or_insert(now);
            return;
        }
        if let Some(since) = self.state.app_limited_since.take() {
            self.state.app_limited += now.saturating_duration_since(since);
        }
        if self
            .recovery_start_time
            .is_some_and(|recovery_start_time| sent <= recovery_start_time)
        {
            return;
        }

        if self.window < self.ssthresh {
            // Slow start
            self.window += bytes;
        } else {
            // Congestion avoidance.
            let ca_start_time = if let Some(t) = self.recovery_start_time {
                t
            } else {
                // When we come here without congestion_event() triggered,
                // initialize congestion_recovery_start_time, w_max and k.
                self.recovery_start_time = Some(now);

                self.state.w_max = to_f64(self.window);
                self.state.w_est = self.state.w_max;
                self.state.window_prior = self.state.w_max;
                self.state.k = 0.0;
                self.state.app_limited = Duration::ZERO;
                now
            };

            let t = now
                .saturating_duration_since(ca_start_time)
                .saturating_sub(self.state.app_limited);

            // w_cubic(t + rtt)
            let w_cubic = self
                .state
                .w_cubic(t + rtt.get(), self.current_mtu)
                .min(1.5 * to_f64(self.window));

            self.state
                .update_w_est(bytes, self.window, self.current_mtu);
            let w_est = self.state.w_est;

            if w_cubic < w_est {
                // Reno-friendly region (RFC 9438 section 4.3)
                self.window = cmp::max(self.window, from_f64(w_est));
                return;
            }

            // The concave and the convex region have the same increment, at most half a datagram
            let window = to_f64(self.window);
            let increment = (w_cubic - window).max(0.0) / window * to_f64(self.current_mtu);
            self.state.cwnd_inc += from_f64(increment);
            if self.state.cwnd_inc >= self.current_mtu {
                self.window += self.current_mtu;
                self.state.cwnd_inc -= self.current_mtu;
            }
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
        if self
            .recovery_start_time
            .is_some_and(|recovery_start_time| sent <= recovery_start_time)
        {
            return;
        }

        self.recovery_start_time = Some(now);
        self.state.app_limited_since = None;
        self.state.app_limited = Duration::ZERO;
        let window = to_f64(self.window);

        // Fast convergence lowers W_max first; the 0.7 loss reduction still
        // applies to the old window, not to that already-reduced W_max.
        // https://www.rfc-editor.org/rfc/rfc9438.html#section-4.7
        // https://www.rfc-editor.org/rfc/rfc9438.html#section-4.6
        if window < self.state.w_max {
            self.state.w_max = window * (1.0 + BETA_CUBIC) / 2.0;
        } else {
            self.state.w_max = window;
        }

        self.ssthresh = cmp::max(from_f64(window * BETA_CUBIC), self.minimum_window());
        self.window = self.ssthresh;
        self.state.window_prior = window;
        self.state.w_est = to_f64(self.window);
        self.state.k = self.state.cubic_k(self.current_mtu);

        self.state.cwnd_inc = from_f64(to_f64(self.state.cwnd_inc) * BETA_CUBIC);

        if is_persistent_congestion {
            self.recovery_start_time = None;
            self.state.w_max = to_f64(self.window);

            self.state.cwnd_inc = 0;

            self.window = self.minimum_window();
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu);
        self.window = self.window.max(self.minimum_window());
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.config.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Configuration for the `Cubic` congestion controller
#[derive(Debug, Clone)]
pub struct CubicConfig {
    initial_window: u64,
}

impl CubicConfig {
    /// Default limit on the amount of outstanding data in bytes.
    ///
    /// Recommended value: `min(10 * max_datagram_size, max(2 * max_datagram_size, 14720))`
    pub const fn initial_window(&mut self, value: u64) -> &mut Self {
        self.initial_window = value;
        self
    }
}

impl Default for CubicConfig {
    fn default() -> Self {
        Self {
            initial_window: 14720.clamp(2 * BASE_DATAGRAM_SIZE, 10 * BASE_DATAGRAM_SIZE),
        }
    }
}

impl ControllerFactory for CubicConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Cubic::new(self, now, current_mtu))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`BASE_DATAGRAM_SIZE`]
    const MTU: u16 = 1200;

    #[test]
    fn fast_convergence_reduces_w_max_without_double_reducing_window() {
        let now = Instant::now();
        let config = Arc::new(CubicConfig::default());
        let mut cubic = Cubic::new(config, now, MTU);
        let window = 8 * BASE_DATAGRAM_SIZE;

        cubic.window = window;
        cubic.ssthresh = window;
        cubic.state.w_max = 12.0 * to_f64(BASE_DATAGRAM_SIZE);

        cubic.on_congestion_event(now, now + Duration::from_millis(1), false, 0);

        assert_eq!(cubic.state.w_max, to_f64(window) * (1.0 + BETA_CUBIC) / 2.0);
        assert_eq!(cubic.ssthresh, from_f64(to_f64(window) * BETA_CUBIC));
        assert_eq!(cubic.window, cubic.ssthresh);
    }

    /// RFC 9438 section 4.8: a timeout lowers the threshold as a loss does, only once.
    #[test]
    fn persistent_congestion_reduces_threshold_once() {
        let now = Instant::now();
        let mut cubic = Cubic::new(Arc::new(CubicConfig::default()), now, MTU);
        let window = to_f64(cubic.window);
        cubic.on_congestion_event(now, now, true, 0);
        assert_eq!(cubic.ssthresh, from_f64(window * BETA_CUBIC));
        assert_eq!(cubic.window, 2 * BASE_DATAGRAM_SIZE);
    }

    /// RFC 9438 section 4.2: time in which the application had nothing to send does not count.
    #[test]
    fn idle_time_does_not_grow_window() {
        let start = Instant::now();
        let rtt = RttEstimator::new(Duration::from_millis(100));
        let later = |idle: Duration| {
            let mut cubic = Cubic::new(Arc::new(CubicConfig::default()), start, MTU);
            cubic.on_congestion_event(start, start, false, 0);
            let limited = start + Duration::from_millis(100);
            cubic.on_ack(
                limited,
                limited,
                BASE_DATAGRAM_SIZE,
                true,
                &rtt,
                SendState::default(),
            );
            for number in 0..20 {
                let now = limited + idle + number * Duration::from_millis(10);
                cubic.on_ack(
                    now,
                    now,
                    BASE_DATAGRAM_SIZE,
                    false,
                    &rtt,
                    SendState::default(),
                );
            }
            cubic.window
        };
        assert_eq!(later(Duration::from_mins(1)), later(Duration::ZERO));
    }

    /// RFC 9438 section 4.2: the window grows by at most a half for each window acknowledged.
    #[test]
    fn growth_is_limited() {
        let start = Instant::now();
        let rtt = RttEstimator::new(Duration::from_millis(100));
        let mut cubic = Cubic::new(Arc::new(CubicConfig::default()), start, MTU);
        cubic.on_congestion_event(start, start, false, 0);
        let window = cubic.window;
        let now = start + Duration::from_mins(1);
        for _ in 0..window / BASE_DATAGRAM_SIZE {
            cubic.on_ack(
                now,
                now,
                BASE_DATAGRAM_SIZE,
                false,
                &rtt,
                SendState::default(),
            );
        }
        assert!(cubic.window > window);
        assert!(cubic.window <= window * 3 / 2);
    }

    /// RFC 9438 section 4.3: where Reno would be faster, the window is that of Reno, and only as
    /// much of it as was acknowledged counts.
    #[test]
    fn window_follows_reno() {
        let start = Instant::now();
        let rtt = RttEstimator::new(Duration::from_millis(10));
        let mut cubic = Cubic::new(Arc::new(CubicConfig::default()), start, MTU);
        cubic.on_congestion_event(start, start, false, 0);
        for number in 1..200 {
            let now = start + number * Duration::from_millis(1);
            cubic.on_ack(
                now,
                now,
                BASE_DATAGRAM_SIZE,
                false,
                &rtt,
                SendState::default(),
            );
            assert_eq!(cubic.window, from_f64(cubic.state.w_est));
        }
    }

    /// RFC 9438 section 4.4: what an acknowledgment allows beyond a datagram counts for the next.
    #[test]
    fn rest_of_increment_is_kept() {
        let start = Instant::now();
        let rtt = RttEstimator::new(Duration::from_millis(100));
        let mut cubic = Cubic::new(Arc::new(CubicConfig::default()), start, MTU);
        cubic.window = 100 * BASE_DATAGRAM_SIZE;
        cubic.on_congestion_event(start, start, false, 0);
        cubic.state.cwnd_inc = BASE_DATAGRAM_SIZE - 1;
        let window = cubic.window;
        let now = start + Duration::from_millis(1);
        cubic.on_ack(
            now,
            now,
            BASE_DATAGRAM_SIZE,
            false,
            &rtt,
            SendState::default(),
        );
        assert_eq!(cubic.window, window + BASE_DATAGRAM_SIZE);
        assert_ne!(cubic.state.cwnd_inc, 0);
    }

    #[test]
    fn congestion_avoidance_does_not_overflow_after_long_lossless_period() {
        let now = Instant::now();
        let rtt = RttEstimator::new(Duration::from_millis(100));
        let config = Arc::new(CubicConfig::default());
        let mut cubic = Cubic::new(config, now, MTU);

        // Put CUBIC directly into congestion avoidance.
        cubic.ssthresh = cubic.window;
        cubic.recovery_start_time = Some(now);
        let window = cubic.window;

        // After ten days without a congestion event, w_cubic exceeds u64::MAX.
        // The increment must not overflow.
        let later = now + Duration::from_hours(240);
        for _ in 0..2 {
            cubic.on_ack(
                later,
                later,
                BASE_DATAGRAM_SIZE,
                false,
                &rtt,
                SendState::default(),
            );
        }

        assert_eq!(cubic.window, window + BASE_DATAGRAM_SIZE);
    }
}
