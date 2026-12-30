use std::{
    io,
    time::{Duration, Instant},
};

use parking_lot::Mutex;

use crate::Transmit;

/// Logs why datagrams were not sent, for one of them per [`Self::INTERVAL`].
///
/// A route that is gone fails every datagram, which would flood the log.
#[derive(Debug, Default)]
pub(crate) struct SendErrorLog {
    last_logged: Mutex<Option<Instant>>,
}

impl SendErrorLog {
    const INTERVAL: Duration = Duration::from_mins(1);

    pub(crate) fn report(&self, error: &io::Error, transmit: &Transmit<'_>) {
        if self.claim_turn(Instant::now()) {
            tracing::warn!(
                "sendmsg error: {:?}, Transmit: {{ destination: {:?}, src_ip: {:?}, ecn: {:?}, len: {:?}, segment_size: {:?} }}",
                error,
                transmit.destination,
                transmit.src_ip,
                transmit.ecn,
                transmit.contents.len(),
                transmit.segment_size
            );
        }
    }

    /// Whether an error at `now` is to be logged, which starts the next interval.
    fn claim_turn(&self, now: Instant) -> bool {
        let mut last_logged = self.last_logged.lock();
        let is_due =
            last_logged.is_none_or(|last| now.saturating_duration_since(last) > Self::INTERVAL);
        if is_due {
            *last_logged = Some(now);
        }
        is_due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: the first error is logged, and then at most one per minute.
    #[test]
    fn one_error_per_minute_is_logged() {
        let log = SendErrorLog::default();
        let start = Instant::now();
        for (seconds, is_logged) in [(0, true), (1, false), (60, false), (61, true), (62, false)] {
            let now = start + Duration::from_secs(seconds);
            assert_eq!(log.claim_turn(now), is_logged, "after {seconds} s");
        }
    }
}
