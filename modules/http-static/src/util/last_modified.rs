//! The modification time of a file as an HTTP date.

use std::time::{Duration, SystemTime};

const SECOND: Duration = Duration::from_secs(1);

/// A modification time in whole seconds, the precision of an HTTP date, so
/// that it equals the date that a client sends back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct LastModified {
    date: SystemTime,
    is_strong: bool,
}

impl LastModified {
    /// `now` is the time of the request.
    pub(crate) fn new(modified: SystemTime, now: SystemTime) -> Self {
        let since_epoch = modified
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        let date = SystemTime::UNIX_EPOCH + Duration::from_secs(since_epoch.as_secs());
        Self {
            date,
            is_strong: now
                .duration_since(date)
                .is_ok_and(|elapsed| elapsed >= SECOND),
        }
    }

    pub(crate) const fn date(self) -> SystemTime {
        self.date
    }

    /// Whether the date names one version of the file. While its second
    /// lasts, the file can change again and keep the date (RFC 9110 section
    /// 8.8.2.2).
    pub(crate) const fn is_strong(self) -> bool {
        self.is_strong
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(millis: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_millis(millis)
    }

    // Requirement: the date has whole seconds (RFC 9110 section 5.6.7), and
    // is strong once the second it names is over (section 8.8.2.2).
    #[test]
    fn a_date_is_whole_seconds_and_strong_after_its_second() {
        for (now, is_strong) in [(5_500, false), (5_999, false), (6_000, true)] {
            let modified = LastModified::new(at(5_500), at(now));
            assert_eq!(modified.date(), at(5_000), "{now}");
            assert_eq!(modified.is_strong(), is_strong, "{now}");
        }
        // A clock that was set back.
        assert!(!LastModified::new(at(5_500), at(1_000)).is_strong());
    }
}
