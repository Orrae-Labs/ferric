use super::min_max::MinMax;
use crate::cast::from_u128;
use crate::congestion::SendState;
use crate::{Duration, Instant};

/// The bandwidth of the path, from how fast it delivers what is sent
///
/// The samples follow
/// <https://datatracker.ietf.org/doc/html/draft-cheng-iccrg-delivery-rate-estimation-00>.
#[derive(Clone, Debug, Default)]
pub(super) struct BandwidthEstimation {
    /// The bytes that were acknowledged so far
    delivered: u64,
    /// When `delivered` changed, or when the first packet after an idle time was sent
    delivered_at: Option<Instant>,
    /// When the packet was sent that was acknowledged last, or the first one after an idle time
    first_sent_at: Option<Instant>,
    /// The packets sent until `delivered` exceeds this may be there late because the sender had
    /// nothing to send
    app_limited_until: Option<u64>,
    /// What the acknowledgment that is being processed has confirmed so far
    current: Option<Acknowledged>,
    max_filter: MinMax,
}

#[derive(Clone, Copy, Debug)]
struct Acknowledged {
    bytes: u64,
    /// When the newest of the packets was sent
    newest_sent_at: Instant,
    newest: SendState,
}

/// What one acknowledgment says about the path
#[derive(Clone, Copy, Debug)]
pub(super) struct RateSample {
    /// The bytes that this acknowledgment confirms
    pub(super) bytes: u64,
    /// The round-trip time of the newest of its packets
    pub(super) rtt: Duration,
    /// The bytes per second that the path delivered while that packet was under way, or `None` if
    /// no time went by
    pub(super) bandwidth: Option<u64>,
    /// Whether `bandwidth` may be low because the sender had nothing to send
    pub(super) is_app_limited: bool,
}

impl BandwidthEstimation {
    pub(super) fn on_sent(&mut self, now: Instant, in_flight: u64) -> SendState {
        if in_flight == 0 {
            self.delivered_at = Some(now);
            self.first_sent_at = Some(now);
        }
        let elapsed_since = |start: Option<Instant>| {
            let elapsed = now.saturating_duration_since(start.unwrap_or(now));
            u32::try_from(elapsed.as_nanos().div_ceil(NANOS_PER_MICRO)).unwrap_or(u32::MAX)
        };
        SendState {
            delivered: self.delivered,
            micros_since_delivery: elapsed_since(self.delivered_at),
            micros_since_first_sent: elapsed_since(self.first_sent_at),
            is_app_limited: self.app_limited_until.is_some(),
        }
    }

    /// The sender has nothing to send, so the packets of the next round trip say little about the
    /// path
    pub(super) const fn on_app_limited(&mut self, in_flight: u64) {
        self.app_limited_until = Some(self.delivered + in_flight);
    }

    pub(super) fn on_ack(
        &mut self,
        now: Instant,
        sent_at: Instant,
        bytes: u64,
        send_state: SendState,
    ) {
        self.delivered += bytes;
        self.delivered_at = Some(now);
        let previous = self.current;
        let newest = previous
            .filter(|previous| previous.newest_sent_at > sent_at)
            .map_or((sent_at, send_state), |previous| {
                (previous.newest_sent_at, previous.newest)
            });
        self.first_sent_at = Some(newest.0);
        self.current = Some(Acknowledged {
            bytes: previous.map_or(0, |previous| previous.bytes) + bytes,
            newest_sent_at: newest.0,
            newest: newest.1,
        });
    }

    /// Returns what the packets since the last call say together, or `None` if there were none
    pub(super) fn end_acks(&mut self, now: Instant) -> Option<RateSample> {
        let acknowledged = self.current.take()?;
        if self
            .app_limited_until
            .is_some_and(|until| self.delivered > until)
        {
            self.app_limited_until = None;
        }
        let newest = acknowledged.newest;
        let rtt = now.saturating_duration_since(acknowledged.newest_sent_at);
        let ack_elapsed = rtt + Duration::from_micros(newest.micros_since_delivery.into());
        let send_elapsed = Duration::from_micros(newest.micros_since_first_sent.into());
        // A packet of an earlier path can have seen more than this one has delivered
        let delivered = self.delivered.checked_sub(newest.delivered);
        Some(RateSample {
            bytes: acknowledged.bytes,
            rtt,
            bandwidth: delivered.and_then(|delivered| {
                Self::bw_from_delta(delivered, ack_elapsed.max(send_elapsed))
            }),
            is_app_limited: newest.is_app_limited,
        })
    }

    /// Takes a sample over into the estimate. One that the sender limited only counts if it raises
    /// the estimate.
    pub(super) fn update(&mut self, sample: &RateSample, round: u64) {
        if let Some(bandwidth) = sample.bandwidth
            && (!sample.is_app_limited || bandwidth >= self.get_estimate())
        {
            self.max_filter.update_max(round, bandwidth);
        }
    }

    pub(super) const fn delivered(&self) -> u64 {
        self.delivered
    }

    pub(super) const fn is_app_limited(&self) -> bool {
        self.app_limited_until.is_some()
    }

    pub(super) const fn get_estimate(&self) -> u64 {
        self.max_filter.get()
    }

    /// The bytes per second for `bytes` in the time `delta`, or `None` if no time went by
    pub(super) fn bw_from_delta(bytes: u64, delta: Duration) -> Option<u64> {
        let rate = (u128::from(bytes) * 1_000_000_000).checked_div(delta.as_nanos())?;
        Some(from_u128(rate))
    }
}

const NANOS_PER_MICRO: u128 = 1000;

#[cfg(test)]
mod tests {
    use super::*;

    /// Section 3.3 of the draft: the newest packet of an acknowledgment makes the sample, in
    /// whatever order the packets are reported.
    #[test]
    fn the_newest_packet_makes_the_sample() {
        let start = Instant::now();
        let after = |millis| start + Duration::from_millis(millis);
        for order in [[0, 1], [1, 0]] {
            let mut estimation = BandwidthEstimation::default();
            let first = estimation.on_sent(start, 0);
            let packets = [
                (after(10), estimation.on_sent(after(10), 1000)),
                (after(40), estimation.on_sent(after(40), 2000)),
            ];
            estimation.on_ack(after(50), start, 1000, first);
            estimation.end_acks(after(50));
            for (sent_at, send_state) in order.map(|index| packets[index]) {
                estimation.on_ack(after(100), sent_at, 1000, send_state);
            }
            let sample = estimation.end_acks(after(100)).unwrap();
            assert_eq!(sample.bytes, 2000);
            assert_eq!(sample.rtt, Duration::from_millis(60));
            // 3000 bytes since nothing was delivered, which was at the start
            assert_eq!(sample.bandwidth, Some(30_000));
        }
    }
}
