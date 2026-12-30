use std::any::Any;
use std::fmt::Debug;
use std::sync::Arc;

use rand::{RngExt, SeedableRng};
use rand_pcg::Pcg32;

use crate::cast::{as_micros, from_f64, to_f64};
use crate::congestion::bbr::bw_estimation::BandwidthEstimation;
use crate::congestion::bbr::min_max::MinMax;
use crate::connection::RttEstimator;
use crate::{Duration, Instant};

use super::{BASE_DATAGRAM_SIZE, Controller, ControllerFactory, SendState};

mod bw_estimation;
mod min_max;

/// Experimental! Use at your own risk.
///
/// Aims for reduced buffer bloat and improved performance over high bandwidth-delay product networks.
/// Based on Google's quiche implementation <https://source.chromium.org/chromium/chromium/src/+/master:net/third_party/quiche/src/quic/core/congestion_control/bbr_sender.cc>
/// of BBR <https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control>.
/// More discussion and links at <https://groups.google.com/g/bbr-dev>.
#[derive(Debug, Clone)]
pub struct Bbr {
    config: Arc<BbrConfig>,
    current_mtu: u64,
    max_bandwidth: BandwidthEstimation,
    mode: Mode,
    loss_state: LossState,
    recovery_state: RecoveryState,
    recovery_window: u64,
    is_at_full_bandwidth: bool,
    pacing_gain: f32,
    high_gain: f32,
    drain_gain: f32,
    cwnd_gain: f32,
    high_cwnd_gain: f32,
    last_cycle_start: Option<Instant>,
    current_cycle_offset: usize,
    init_cwnd: u64,
    min_cwnd: u64,
    min_rtt: Option<MinRtt>,
    exiting_quiescence: bool,
    pacing_rate: u64,
    max_acked_packet_number: u64,
    max_sent_packet_number: u64,
    end_recovery_at_packet_number: u64,
    cwnd: u64,
    current_round_trip_end_packet_number: u64,
    round_count: u64,
    bw_at_last_round: u64,
    round_wo_bw_gain: u64,
    ack_aggregation: AckAggregationState,
    random_number_generator: Pcg32,
}

impl Bbr {
    /// Construct a state using the given `config` and current time `now`
    #[must_use]
    pub fn new(config: Arc<BbrConfig>, current_mtu: u16) -> Self {
        let initial_window = config.initial_window;
        Self {
            config,
            current_mtu: u64::from(current_mtu),
            max_bandwidth: BandwidthEstimation::default(),
            mode: Mode::Startup,
            loss_state: LossState::default(),
            recovery_state: RecoveryState::NotInRecovery,
            recovery_window: 0,
            is_at_full_bandwidth: false,
            pacing_gain: HIGH_GAIN,
            high_gain: HIGH_GAIN,
            drain_gain: 1.0 / HIGH_GAIN,
            cwnd_gain: HIGH_GAIN,
            high_cwnd_gain: HIGH_GAIN,
            last_cycle_start: None,
            current_cycle_offset: 0,
            init_cwnd: initial_window,
            min_cwnd: calculate_min_window(u64::from(current_mtu)),
            min_rtt: None,
            exiting_quiescence: false,
            pacing_rate: 0,
            max_acked_packet_number: 0,
            max_sent_packet_number: 0,
            end_recovery_at_packet_number: 0,
            cwnd: initial_window,
            current_round_trip_end_packet_number: 0,
            round_count: 0,
            bw_at_last_round: 0,
            round_wo_bw_gain: 0,
            ack_aggregation: AckAggregationState::default(),
            random_number_generator: Pcg32::from_rng(&mut rand::rng()),
        }
    }

    const fn enter_startup_mode(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = self.high_gain;
        self.cwnd_gain = self.high_cwnd_gain;
    }

    fn enter_probe_bandwidth_mode(&mut self, now: Instant) {
        self.mode = Mode::ProbeBw;
        self.cwnd_gain = HIGH_CWND_GAIN;
        self.last_cycle_start = Some(now);
        // Pick a random offset for the gain cycle out of {0, 2..7} range. 1 is
        // excluded because in that case increased gain and decreased gain would not
        // follow each other.
        let mut rand_index = self
            .random_number_generator
            .random_range(0..PACING_GAIN.len() - 1);
        if rand_index >= 1 {
            rand_index += 1;
        }
        self.current_cycle_offset = rand_index;
        self.pacing_gain = gain_of_cycle(rand_index);
    }

    fn update_recovery_state(&mut self, is_round_start: bool) {
        // Exit recovery when there are no losses for a round.
        if self.loss_state.has_losses() {
            self.end_recovery_at_packet_number = self.max_sent_packet_number;
        }
        match self.recovery_state {
            // Enter conservation on the first loss.
            RecoveryState::NotInRecovery if self.loss_state.has_losses() => {
                self.recovery_state = RecoveryState::Conservation;
                // This will cause the `recovery_window` to be set to the
                // correct value in CalculateRecoveryWindow().
                self.recovery_window = 0;
                // Since the conservation phase is meant to be lasting for a whole
                // round, extend the current round as if it were started right now.
                self.current_round_trip_end_packet_number = self.max_sent_packet_number;
            }
            RecoveryState::Growth | RecoveryState::Conservation => {
                if self.recovery_state == RecoveryState::Conservation && is_round_start {
                    self.recovery_state = RecoveryState::Growth;
                }
                // Exit recovery if appropriate.
                if !self.loss_state.has_losses()
                    && self.max_acked_packet_number > self.end_recovery_at_packet_number
                {
                    self.recovery_state = RecoveryState::NotInRecovery;
                }
            }
            RecoveryState::NotInRecovery => {}
        }
    }

    fn update_gain_cycle_phase(&mut self, now: Instant, in_flight: u64, bytes_acked: u64) {
        // In most cases, the cycle is advanced after an RTT passes.
        let min_rtt_passed =
            self.last_cycle_start
                .zip(self.min_rtt)
                .is_some_and(|(last_cycle_start, min_rtt)| {
                    now.saturating_duration_since(last_cycle_start) > min_rtt.value
                });
        // If the pacing gain is above 1.0, the connection is trying to probe the
        // bandwidth by increasing the number of bytes in flight to at least
        // pacing_gain * BDP.  Make sure that it actually reaches the target, as
        // long as there are no losses suggesting that the buffers are not able to
        // hold that much.
        let probing = self.pacing_gain > 1.0
            && !self.loss_state.has_losses()
            && in_flight + bytes_acked < self.get_target_cwnd(self.pacing_gain);

        // If pacing gain is below 1.0, the connection is trying to drain the extra
        // queue which could have been incurred by probing prior to it.  If the
        // number of bytes in flight falls down to the estimated BDP value earlier,
        // conclude that the queue has been successfully drained and exit this cycle
        // early.
        let drained = self.pacing_gain < 1.0 && in_flight <= self.get_target_cwnd(1.0);

        if drained || (min_rtt_passed && !probing) {
            self.current_cycle_offset = (self.current_cycle_offset + 1) % PACING_GAIN.len();
            self.last_cycle_start = Some(now);
            // Stay in low gain mode until the target BDP is hit.  Low gain mode
            // will be exited immediately when the target BDP is achieved.
            if self.pacing_gain < 1.0
                && (gain_of_cycle(self.current_cycle_offset) - 1.0).abs() < f32::EPSILON
                && in_flight > self.get_target_cwnd(1.0)
            {
                return;
            }
            self.pacing_gain = gain_of_cycle(self.current_cycle_offset);
        }
    }

    fn maybe_exit_startup_or_drain(&mut self, now: Instant, in_flight: u64) {
        if self.mode == Mode::Startup && self.is_at_full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = self.drain_gain;
            self.cwnd_gain = self.high_cwnd_gain;
        }
        if self.mode == Mode::Drain && in_flight <= self.get_target_cwnd(1.0) {
            self.enter_probe_bandwidth_mode(now);
        }
    }

    /// Takes a measurement of the round-trip time over if it is the lowest or if the lowest one is
    /// too old, and returns whether it was too old
    fn update_min_rtt(&mut self, now: Instant, rtt: Duration) -> bool {
        let is_expired = self.min_rtt.is_some_and(|min_rtt| {
            now.saturating_duration_since(min_rtt.confirmed_at) > MIN_RTT_EXPIRY
        });
        if is_expired || self.min_rtt.is_none_or(|min_rtt| rtt <= min_rtt.value) {
            self.min_rtt = Some(MinRtt {
                value: rtt,
                confirmed_at: now,
            });
        }
        is_expired
    }

    fn maybe_enter_or_exit_probe_rtt(
        &mut self,
        now: Instant,
        is_round_start: bool,
        in_flight: u64,
        is_min_rtt_expired: bool,
    ) {
        if is_min_rtt_expired && !self.exiting_quiescence && !matches!(self.mode, Mode::ProbeRtt(_))
        {
            self.mode = Mode::ProbeRtt(ProbeRttPhase::Draining);
            self.pacing_gain = 1.0;
        }
        self.exiting_quiescence = false;

        let Mode::ProbeRtt(phase) = self.mode else {
            return;
        };
        // The small window keeps the rate low, which says nothing about the bandwidth
        self.max_bandwidth.on_app_limited(in_flight);
        match phase {
            ProbeRttPhase::Draining if in_flight <= self.min_cwnd => {
                self.mode = Mode::ProbeRtt(ProbeRttPhase::Measuring {
                    until: now + PROBE_RTT_TIME,
                    is_round_over: false,
                });
            }
            ProbeRttPhase::Draining => {}
            ProbeRttPhase::Measuring {
                until,
                is_round_over,
            } => {
                let is_round_over = is_round_over || is_round_start;
                if !is_round_over || now < until {
                    self.mode = Mode::ProbeRtt(ProbeRttPhase::Measuring {
                        until,
                        is_round_over,
                    });
                    return;
                }
                if let Some(min_rtt) = &mut self.min_rtt {
                    min_rtt.confirmed_at = now;
                }
                if self.is_at_full_bandwidth {
                    self.enter_probe_bandwidth_mode(now);
                } else {
                    self.enter_startup_mode();
                }
            }
        }
    }

    fn get_target_cwnd(&self, gain: f32) -> u64 {
        let bw = self.max_bandwidth.get_estimate();
        let min_rtt = self.min_rtt.map_or(Duration::ZERO, |min_rtt| min_rtt.value);
        let bdp = to_f64(as_micros(min_rtt).saturating_mul(bw));
        let cwnd = from_f64((f64::from(gain) * bdp) / 1_000_000f64);
        // BDP estimate will be zero if no bandwidth samples are available yet.
        if cwnd == 0 {
            return self.init_cwnd;
        }
        cwnd.max(self.min_cwnd)
    }

    fn calculate_pacing_rate(&mut self) {
        let bw = self.max_bandwidth.get_estimate();
        if bw == 0 {
            return;
        }
        let target_rate = from_f64(to_f64(bw) * f64::from(self.pacing_gain));
        if self.is_at_full_bandwidth {
            self.pacing_rate = target_rate;
            return;
        }

        // Pace at the rate of initial_window / RTT as soon as RTT measurements are
        // available.
        if self.pacing_rate == 0
            && let Some(min_rtt) = self.min_rtt
            && let Some(rate) = BandwidthEstimation::bw_from_delta(self.init_cwnd, min_rtt.value)
        {
            self.pacing_rate = rate;
            return;
        }

        // Do not decrease the pacing rate during startup.
        if self.pacing_rate < target_rate {
            self.pacing_rate = target_rate;
        }
    }

    fn calculate_cwnd(&mut self, bytes_acked: u64, excess_acked: u64) {
        if matches!(self.mode, Mode::ProbeRtt(_)) {
            return;
        }
        let mut target_window = self.get_target_cwnd(self.cwnd_gain);
        if self.is_at_full_bandwidth {
            // Add the max recently measured ack aggregation to CWND.
            target_window += self.ack_aggregation.max_ack_height.get();
        } else {
            // Add the most recent excess acked.  Because CWND never decreases in
            // STARTUP, this will automatically create a very localized max filter.
            target_window += excess_acked;
        }
        // Instead of immediately setting the target CWND as the new one, BBR grows
        // the CWND towards `target_window` by only increasing it `bytes_acked` at a
        // time.
        if self.is_at_full_bandwidth {
            self.cwnd = target_window.min(self.cwnd + bytes_acked);
        } else if self.cwnd < target_window || self.max_bandwidth.delivered() < self.init_cwnd {
            // If the connection is not yet out of startup phase, do not decrease
            // the window.
            self.cwnd += bytes_acked;
        }

        // Enforce the limits on the congestion window.
        if self.cwnd < self.min_cwnd {
            self.cwnd = self.min_cwnd;
        }
    }

    fn calculate_recovery_window(&mut self, bytes_acked: u64, bytes_lost: u64, in_flight: u64) {
        if !self.recovery_state.in_recovery() {
            return;
        }
        // Set up the initial recovery window.
        if self.recovery_window == 0 {
            self.recovery_window = self.min_cwnd.max(in_flight + bytes_acked);
            return;
        }

        // Remove losses from the recovery window, while accounting for a potential
        // integer underflow.
        if self.recovery_window >= bytes_lost {
            self.recovery_window -= bytes_lost;
        } else {
            // k_max_segment_size = current_mtu
            self.recovery_window = self.current_mtu;
        }
        // In CONSERVATION mode, just subtracting losses is sufficient.  In GROWTH,
        // release additional `bytes_acked` to achieve a slow-start-like behavior.
        if self.recovery_state == RecoveryState::Growth {
            self.recovery_window += bytes_acked;
        }

        // Sanity checks.  Ensure that we always allow to send at least an MSS or
        // `bytes_acked` in response, whichever is larger.
        self.recovery_window = self
            .recovery_window
            .max(in_flight + bytes_acked)
            .max(self.min_cwnd);
    }

    /// <https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control#section-4.3.2.2>
    ///
    /// As in quiche, a round trip with losses and without growth is enough too.
    fn check_if_full_bw_reached(&mut self, app_limited: bool) {
        if app_limited {
            return;
        }
        let target = from_f64(to_f64(self.bw_at_last_round) * f64::from(STARTUP_GROWTH_TARGET));
        let bw = self.max_bandwidth.get_estimate();
        if bw >= target {
            self.bw_at_last_round = bw;
            self.round_wo_bw_gain = 0;
            self.ack_aggregation.max_ack_height.reset();
            return;
        }

        self.round_wo_bw_gain += 1;
        if self.round_wo_bw_gain >= u64::from(ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP)
            || (self.recovery_state.in_recovery())
        {
            self.is_at_full_bandwidth = true;
        }
    }
}

impl Controller for Bbr {
    fn on_sent(&mut self, now: Instant, packet_number: u64, in_flight: u64) -> SendState {
        self.max_sent_packet_number = packet_number;
        if in_flight == 0 && self.max_bandwidth.is_app_limited() {
            self.exiting_quiescence = true;
            // Section 4.3.4.4 of the draft: the pipe is empty, so there is nothing to probe or drain
            if self.mode == Mode::ProbeBw {
                self.pacing_rate = self.max_bandwidth.get_estimate();
            }
        }
        self.max_bandwidth.on_sent(now, in_flight)
    }

    fn on_app_limited(&mut self, in_flight: u64) {
        // With less than a packet of room in the window, the window is the limit
        if in_flight + self.current_mtu <= self.window() {
            self.max_bandwidth.on_app_limited(in_flight);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        _app_limited: bool,
        _rtt: &RttEstimator,
        send_state: SendState,
    ) {
        self.max_bandwidth.on_ack(now, sent, bytes, send_state);
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, largest_packet_num_acked: Option<u64>) {
        let Some(sample) = self.max_bandwidth.end_acks(now) else {
            return;
        };
        let bytes_acked = sample.bytes;
        if let Some(largest_acked_packet) = largest_packet_num_acked {
            self.max_acked_packet_number = largest_acked_packet;
        }

        let is_round_start =
            self.max_acked_packet_number > self.current_round_trip_end_packet_number;
        if is_round_start {
            self.current_round_trip_end_packet_number = self.max_sent_packet_number;
            self.round_count += 1;
        }

        self.update_recovery_state(is_round_start);

        self.max_bandwidth.update(&sample, self.round_count);
        let is_min_rtt_expired = self.update_min_rtt(now, sample.rtt);
        let excess_acked = self.ack_aggregation.update_ack_aggregation_bytes(
            bytes_acked,
            now,
            self.round_count,
            self.max_bandwidth.get_estimate(),
        );

        if self.mode == Mode::ProbeBw {
            self.update_gain_cycle_phase(now, in_flight, bytes_acked);
        }

        if is_round_start && !self.is_at_full_bandwidth {
            self.check_if_full_bw_reached(sample.is_app_limited);
        }

        self.maybe_exit_startup_or_drain(now, in_flight);

        self.maybe_enter_or_exit_probe_rtt(now, is_round_start, in_flight, is_min_rtt_expired);

        // After the model is updated, recalculate the pacing rate and congestion window.
        self.calculate_pacing_rate();
        self.calculate_cwnd(bytes_acked, excess_acked);
        self.calculate_recovery_window(bytes_acked, self.loss_state.lost_bytes, in_flight);

        self.loss_state.reset();
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.loss_state.lost_bytes += lost_bytes;
        if is_persistent_congestion {
            self.cwnd = self.min_cwnd;
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu);
        self.min_cwnd = calculate_min_window(self.current_mtu);
        self.init_cwnd = self.config.initial_window.max(self.min_cwnd);
        self.cwnd = self.cwnd.max(self.min_cwnd);
    }

    fn window(&self) -> u64 {
        if matches!(self.mode, Mode::ProbeRtt(_)) {
            return self.min_cwnd;
        } else if self.recovery_state.in_recovery() && self.mode != Mode::Startup {
            return self.cwnd.min(self.recovery_window);
        }
        self.cwnd
    }

    fn pacing_rate(&self) -> Option<u64> {
        (self.pacing_rate > 0).then_some(self.pacing_rate)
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

/// Configuration for the [`Bbr`] congestion controller
#[derive(Debug, Clone)]
pub struct BbrConfig {
    initial_window: u64,
}

impl BbrConfig {
    /// Default limit on the amount of outstanding data in bytes.
    ///
    /// Recommended value: `min(10 * max_datagram_size, max(2 * max_datagram_size, 14720))`
    pub const fn initial_window(&mut self, value: u64) -> &mut Self {
        self.initial_window = value;
        self
    }
}

impl Default for BbrConfig {
    fn default() -> Self {
        Self {
            initial_window: MAX_INITIAL_CONGESTION_WINDOW * BASE_DATAGRAM_SIZE,
        }
    }
}

impl ControllerFactory for BbrConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Bbr::new(self, current_mtu))
    }
}

#[derive(Debug, Default, Copy, Clone)]
struct AckAggregationState {
    max_ack_height: MinMax,
    aggregation_epoch_start_time: Option<Instant>,
    aggregation_epoch_bytes: u64,
}

impl AckAggregationState {
    fn update_ack_aggregation_bytes(
        &mut self,
        newly_acked_bytes: u64,
        now: Instant,
        round: u64,
        max_bandwidth: u64,
    ) -> u64 {
        // Compute how many bytes are expected to be delivered, assuming max
        // bandwidth is correct.
        let epoch = now.saturating_duration_since(self.aggregation_epoch_start_time.unwrap_or(now));
        let expected_bytes_acked = max_bandwidth.saturating_mul(as_micros(epoch)) / 1_000_000;

        // Reset the current aggregation epoch as soon as the ack arrival rate is
        // less than or equal to the max bandwidth.
        if self.aggregation_epoch_bytes <= expected_bytes_acked {
            // Reset to start measuring a new aggregation epoch.
            self.aggregation_epoch_bytes = newly_acked_bytes;
            self.aggregation_epoch_start_time = Some(now);
            return 0;
        }

        // Compute how many extra bytes were delivered vs max bandwidth.
        // Include the bytes most recently acknowledged to account for stretch acks.
        self.aggregation_epoch_bytes += newly_acked_bytes;
        let diff = self.aggregation_epoch_bytes - expected_bytes_acked;
        self.max_ack_height.update_max(round, diff);
        diff
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum Mode {
    // Startup phase of the connection.
    Startup,
    // After achieving the highest possible bandwidth during the startup, lower
    // the pacing rate in order to drain the queue.
    Drain,
    // Cruising mode.
    ProbeBw,
    // Temporarily slow down sending in order to empty the buffer and measure
    // the real minimum RTT.
    ProbeRtt(ProbeRttPhase),
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum ProbeRttPhase {
    // More is in flight than the window allows.
    Draining,
    // Only a few packets are in flight, for a while and at least for one round trip.
    Measuring { until: Instant, is_round_over: bool },
}

/// The lowest round-trip time of late
#[derive(Debug, Clone, Copy)]
struct MinRtt {
    value: Duration,
    /// When it was measured, or when the last `ProbeRtt` stage ended
    confirmed_at: Instant,
}

// Indicates how the congestion control limits the amount of bytes in flight.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum RecoveryState {
    // Do not limit.
    NotInRecovery,
    // Allow an extra outstanding byte for each byte acknowledged.
    Conservation,
    // Allow two extra outstanding bytes for each byte acknowledged (slow
    // start).
    Growth,
}

impl RecoveryState {
    pub(super) const fn in_recovery(self) -> bool {
        !matches!(self, Self::NotInRecovery)
    }
}

#[derive(Debug, Clone, Default)]
struct LossState {
    lost_bytes: u64,
}

impl LossState {
    pub(super) const fn reset(&mut self) {
        self.lost_bytes = 0;
    }

    pub(super) const fn has_losses(&self) -> bool {
        self.lost_bytes != 0
    }
}

const fn calculate_min_window(current_mtu: u64) -> u64 {
    4 * current_mtu
}

// The gain used for the STARTUP, equal to 2/ln(2).
const HIGH_GAIN: f32 = 2.885;
// The newly derived CWND gain for STARTUP, 2.
const HIGH_CWND_GAIN: f32 = 2.0;
// The cycle of gains used during the ProbeBw stage.
const PACING_GAIN: [f32; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

fn gain_of_cycle(offset: usize) -> f32 {
    PACING_GAIN.get(offset).copied().unwrap_or(1.0)
}

const STARTUP_GROWTH_TARGET: f32 = 1.25;
const ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP: u8 = 3;

// Do not allow initial congestion window to be greater than 200 packets.
const MAX_INITIAL_CONGESTION_WINDOW: u64 = 200;

// How long that stage lasts at least.
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
// How long a measurement of the lowest round-trip time is good for.
const MIN_RTT_EXPIRY: Duration = Duration::from_secs(10);

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::ops::RangeInclusive;

    use super::*;

    fn bbr() -> Bbr {
        Bbr::new(Arc::new(BbrConfig::default()), 1200)
    }

    /// A path without loss, whose bottleneck lets one packet of 1200 bytes through in
    /// `packet_time`, and a sender that always has data
    struct Path {
        now: Instant,
        /// When a test has failed that waits for something
        deadline: Instant,
        packet_time: Duration,
        round_trip_time: Duration,
        packets_per_ack: usize,
        /// When the bottleneck is done with the last packet
        free_at: Instant,
        /// When pacing allows the next packet
        next_send: Instant,
        in_flight: VecDeque<SentPacket>,
        next_number: u64,
        /// The lowest and the highest number of packets in flight since the last look
        occupancy: RangeInclusive<usize>,
    }

    struct SentPacket {
        number: u64,
        sent: Instant,
        send_state: SendState,
        acknowledged: Instant,
    }

    impl Path {
        /// 12 MB/s with a round-trip time of 50 ms, which has room for 500 packets
        fn new() -> Self {
            let now = Instant::now();
            Self {
                now,
                deadline: now + Duration::from_mins(5),
                packet_time: Duration::from_micros(100),
                round_trip_time: Duration::from_millis(50),
                packets_per_ack: 2,
                free_at: now,
                next_send: now,
                in_flight: VecDeque::new(),
                next_number: 0,
                occupancy: 0..=0,
            }
        }

        fn send(&mut self, bbr: &mut Bbr) {
            self.now = self.now.max(self.next_send);
            let send_state = bbr.on_sent(self.now, self.next_number, self.bytes_in_flight());
            self.free_at = self.free_at.max(self.now) + self.packet_time;
            self.in_flight.push_back(SentPacket {
                number: self.next_number,
                sent: self.now,
                send_state,
                acknowledged: self.free_at + self.round_trip_time,
            });
            self.next_number += 1;
            self.next_send = self.now
                + bbr.pacing_rate().map_or(Duration::ZERO, |rate| {
                    Duration::from_secs(PACKET).div_f64(to_f64(rate))
                });
        }

        /// The peer acknowledges some packets when the last of them arrives
        fn acknowledge(&mut self, bbr: &mut Bbr) {
            let count = self.packets_per_ack.min(self.in_flight.len());
            self.now = self.in_flight[count - 1].acknowledged.max(self.now);
            let rtt = RttEstimator::new(self.round_trip_time);
            let mut largest = None;
            for packet in self.in_flight.drain(..count) {
                largest = Some(packet.number);
                bbr.on_ack(
                    self.now,
                    packet.sent,
                    PACKET,
                    false,
                    &rtt,
                    packet.send_state,
                );
            }
            bbr.on_end_acks(self.now, self.bytes_in_flight(), largest);
        }

        fn bytes_in_flight(&self) -> u64 {
            PACKET * self.in_flight.len() as u64
        }

        fn run(&mut self, bbr: &mut Bbr, time: Duration) {
            assert!(self.now < self.deadline, "still {:?}", bbr.mode);
            let end = self.now + time;
            self.occupancy = self.in_flight.len()..=self.in_flight.len();
            while self.now < end {
                let next_ack = self
                    .in_flight
                    .get(
                        self.packets_per_ack
                            .min(self.in_flight.len())
                            .wrapping_sub(1),
                    )
                    .map(|packet| packet.acknowledged);
                let has_room = self.bytes_in_flight() + PACKET <= bbr.window();
                if has_room && next_ack.is_none_or(|next_ack| self.next_send <= next_ack) {
                    self.send(bbr);
                } else {
                    self.acknowledge(bbr);
                }
                let count = self.in_flight.len();
                self.occupancy =
                    count.min(*self.occupancy.start())..=count.max(*self.occupancy.end());
            }
        }
    }

    const PACKET: u64 = 1200;
    /// The bandwidth-delay product of [`Path::new`]
    const PATH_CAPACITY: u64 = 600_000;

    fn is_close(value: u64, expected: u64) -> bool {
        value.abs_diff(expected) <= expected / 20
    }

    /// Section 2.2 of the draft about delivery rates: the bandwidth is what arrived within a flight,
    /// however many packets one acknowledgment covers.
    #[test]
    fn bandwidth_does_not_depend_on_the_packets_per_acknowledgment() {
        for packets_per_ack in [1, 2, 10] {
            let mut path = Path::new();
            path.packets_per_ack = packets_per_ack;
            let mut bbr = bbr();
            path.run(&mut bbr, Duration::from_secs(3));
            let estimate = bbr.max_bandwidth.get_estimate();
            assert!(
                is_close(estimate, 12_000_000),
                "{packets_per_ack} per acknowledgment: {estimate}"
            );
        }
    }

    /// Section 4.1.1.2: the estimate is the maximum of the last 10 round trips.
    #[test]
    fn bandwidth_follows_the_path_in_both_directions() {
        let mut path = Path::new();
        let mut bbr = bbr();
        path.run(&mut bbr, Duration::from_secs(3));
        path.packet_time = Duration::from_millis(2);
        path.run(&mut bbr, Duration::from_secs(60));
        let estimate = bbr.max_bandwidth.get_estimate();
        assert!(is_close(estimate, 600_000), "slower: {estimate}");
        path.packet_time = Duration::from_micros(200);
        path.run(&mut bbr, Duration::from_secs(60));
        let estimate = bbr.max_bandwidth.get_estimate();
        assert!(is_close(estimate, 6_000_000), "faster: {estimate}");
    }

    /// Section 4.1.1.4: what arrives while the sender has little to send does not lower the estimate.
    #[test]
    fn a_sender_without_data_keeps_the_estimate() {
        let mut path = Path::new();
        let mut bbr = bbr();
        path.run(&mut bbr, Duration::from_secs(3));
        while !path.in_flight.is_empty() {
            path.acknowledge(&mut bbr);
        }
        let before = bbr.max_bandwidth.get_estimate();
        assert!(is_close(before, 12_000_000), "{before}");
        for _ in 0..50 {
            bbr.on_app_limited(path.bytes_in_flight());
            path.send(&mut bbr);
            path.acknowledge(&mut bbr);
        }
        assert_eq!(bbr.max_bandwidth.get_estimate(), before);
    }

    /// Section 4.2.3.6: before the pipe is full, the window grows up to its target, which is 2.885
    /// times the bandwidth-delay product.
    #[test]
    fn the_window_stops_at_its_target_in_startup() {
        let mut path = Path::new();
        let mut bbr = bbr();
        while bbr.mode == Mode::Startup {
            path.run(&mut bbr, Duration::from_millis(1));
            assert!(bbr.window() <= 3 * PATH_CAPACITY, "{} bytes", bbr.window());
        }
        assert!(bbr.window() > 2 * PATH_CAPACITY);
    }

    /// Section 4.3.5: only a measurement that is 10 seconds old has to be repeated.
    #[test]
    fn probe_rtt_starts_after_ten_seconds() {
        let mut path = Path::new();
        let mut bbr = bbr();
        let start = path.now;
        path.run(&mut bbr, Duration::from_millis(1));
        while !matches!(bbr.mode, Mode::ProbeRtt(_)) {
            // A queue keeps the round-trip time above the lowest one
            path.run(&mut bbr, Duration::from_millis(1));
            path.round_trip_time = Duration::from_millis(51);
        }
        let waited = path.now - start;
        assert!(waited > Duration::from_secs(10), "{waited:?}");
        assert!(waited < Duration::from_secs(11), "{waited:?}");
    }

    /// Section 4.3.5: at most four packets are in flight for 200 ms and one round trip. The result
    /// can be higher than the last one.
    #[test]
    fn probe_rtt_empties_the_queue_and_measures() {
        let mut path = Path::new();
        let mut bbr = bbr();
        path.run(&mut bbr, Duration::from_secs(3));
        assert_eq!(bbr.mode, Mode::ProbeBw);
        path.round_trip_time = Duration::from_millis(80);
        let until = loop {
            path.run(&mut bbr, Duration::from_millis(1));
            if let Mode::ProbeRtt(ProbeRttPhase::Measuring { until, .. }) = bbr.mode {
                break until;
            }
        };
        assert_eq!(bbr.window(), 4 * PACKET);
        let estimate = bbr.max_bandwidth.get_estimate();
        while matches!(bbr.mode, Mode::ProbeRtt(_)) {
            path.run(&mut bbr, Duration::from_millis(1));
            assert!(*path.occupancy.end() <= 4, "{:?}", path.occupancy);
        }
        assert!(path.now >= until);
        assert!(path.now <= until + 2 * path.round_trip_time);
        assert_eq!(bbr.mode, Mode::ProbeBw);
        let min_rtt = bbr.min_rtt.map(|min_rtt| min_rtt.value);
        assert!(
            min_rtt
                .is_some_and(|min_rtt| min_rtt >= path.round_trip_time
                    && min_rtt < Duration::from_millis(85)),
            "{min_rtt:?}"
        );
        assert_eq!(bbr.max_bandwidth.get_estimate(), estimate);
    }

    /// Section 4.3.5: the four packets in flight say nothing about the bandwidth, even if the stage
    /// takes more round trips than the estimate looks back.
    #[test]
    fn probe_rtt_keeps_the_estimate() {
        let mut path = Path::new();
        path.round_trip_time = Duration::from_millis(5);
        let mut bbr = bbr();
        path.run(&mut bbr, Duration::from_secs(3));
        path.round_trip_time = Duration::from_millis(6);
        while !matches!(bbr.mode, Mode::ProbeRtt(_)) {
            path.run(&mut bbr, Duration::from_millis(1));
        }
        while matches!(bbr.mode, Mode::ProbeRtt(_)) {
            path.run(&mut bbr, Duration::from_millis(1));
        }
        let estimate = bbr.max_bandwidth.get_estimate();
        assert!(is_close(estimate, 12_000_000), "{estimate}");
    }

    /// Section 4.3.4.4: the acknowledgment after a pause measures an empty path, which needs no
    /// `ProbeRtt` stage.
    #[test]
    fn no_probe_rtt_after_a_pause() {
        let mut path = Path::new();
        let mut bbr = bbr();
        path.run(&mut bbr, Duration::from_secs(3));
        while !path.in_flight.is_empty() {
            path.acknowledge(&mut bbr);
        }
        bbr.on_app_limited(0);
        path.now += Duration::from_secs(20);
        // As in the phase that probes for more bandwidth
        bbr.pacing_rate = bbr.max_bandwidth.get_estimate() / 4 * 5;
        path.send(&mut bbr);
        assert_eq!(
            bbr.pacing_rate(),
            Some(bbr.max_bandwidth.get_estimate()),
            "neither probes nor drains"
        );
        path.acknowledge(&mut bbr);
        assert_eq!(bbr.mode, Mode::ProbeBw);
    }

    /// Section 4.3.4.1: the queue of the probe for more bandwidth is gone in the next phase, and in
    /// the others the path is just full.
    #[test]
    fn probe_bandwidth_keeps_the_queue_short() {
        let mut path = Path::new();
        let mut bbr = bbr();
        path.run(&mut bbr, Duration::from_secs(3));
        path.run(&mut bbr, Duration::from_secs(5));
        assert_eq!(bbr.mode, Mode::ProbeBw);
        let (lowest, highest) = path.occupancy.clone().into_inner();
        // 500 packets fill the path
        assert!((450..=510).contains(&lowest), "{lowest}");
        assert!((600..=650).contains(&highest), "{highest}");
    }

    /// Section 4.3.4.3: a phase with a gain above 1 ends when this much was in flight before an
    /// acknowledgment, even if that confirms most of it.
    #[test]
    fn the_probe_ends_with_acknowledgments_of_whole_flights() {
        let mut path = Path::new();
        let mut bbr = bbr();
        path.run(&mut bbr, Duration::from_secs(3));
        while bbr.current_cycle_offset != 0 {
            path.run(&mut bbr, Duration::from_millis(1));
        }
        let target = bbr.get_target_cwnd(bbr.pacing_gain);
        path.now += path.round_trip_time * 2;
        bbr.update_gain_cycle_phase(path.now, 0, target - 1);
        assert!(bbr.pacing_gain > 1.0);
        bbr.update_gain_cycle_phase(path.now, 0, target);
        assert!(bbr.pacing_gain < 1.0);
    }

    /// A peer that acknowledges very fast and then does nothing for a day, on a path that seems to
    /// be long, gets a large window but does not make the calculations overflow.
    #[test]
    fn extreme_bandwidth() {
        const PACKET: u64 = 65_535;
        let mut bbr = bbr();
        let mut now = Instant::now();
        let hour = Duration::from_hours(1);
        let rtt = RttEstimator::new(hour);
        for number in 1..100 {
            let sent = now;
            let send_state = bbr.on_sent(sent, number, 0);
            now += Duration::from_nanos(1);
            bbr.on_ack(now, sent, PACKET, false, &rtt, send_state);
            bbr.on_end_acks(now, 0, Some(number));
        }
        assert_eq!(
            bbr.max_bandwidth.get_estimate(),
            PACKET * 1_000_000_000,
            "one packet in a nanosecond"
        );
        let send_state = bbr.on_sent(now, 100, 0);
        bbr.on_ack(now + 24 * hour, now, PACKET, false, &rtt, send_state);
        bbr.on_end_acks(now + 24 * hour, PACKET, Some(100));
        assert!(bbr.window() >= bbr.min_cwnd);
        assert_eq!(
            bbr.get_target_cwnd(1.0),
            18_446_744_073_709,
            "a saturated product"
        );
    }

    /// RFC 9002 section 7.6.2: persistent congestion takes the window to its minimum.
    #[test]
    fn persistent_congestion() {
        let mut path = Path::new();
        let mut bbr = bbr();
        let before = bbr.window();
        bbr.on_congestion_event(path.now, path.now, false, 1200);
        assert_eq!(bbr.window(), before);
        bbr.on_congestion_event(path.now, path.now, true, 1200);
        assert_eq!(bbr.window(), bbr.min_cwnd);
        // It grows again by what is acknowledged
        path.send(&mut bbr);
        path.acknowledge(&mut bbr);
        assert_eq!(bbr.window(), bbr.min_cwnd + PACKET);
        path.run(&mut bbr, Duration::from_secs(3));
        assert!(bbr.window() > PATH_CAPACITY, "{}", bbr.window());
    }
}
