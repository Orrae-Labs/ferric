use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum HealthCheckMethod {
    Get,
    Head,
}

impl HealthCheckMethod {
    #[inline]
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ExpectedStatusCodes {
    /// 2xx.
    Successful,
    /// 2xx and 3xx.
    SuccessfulOrRedirect,
    Specific(u16),
    Any(Vec<u16>),
    Range(StatusRange),
}

impl ExpectedStatusCodes {
    #[inline]
    #[must_use]
    pub(crate) fn matches(&self, status: u16) -> bool {
        match self {
            Self::Successful => (200..300).contains(&status),
            Self::SuccessfulOrRedirect => (200..400).contains(&status),
            Self::Specific(code) => status == *code,
            Self::Any(codes) => codes.contains(&status),
            Self::Range(range) => range.contains(status),
        }
    }
}

/// Codes from `first` to `last`, both included. They are in order, and within
/// 100 to 599.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct StatusRange {
    first: u16,
    last: u16,
}

impl StatusRange {
    #[inline]
    #[must_use]
    pub(crate) const fn new(first: u16, last: u16) -> Option<Self> {
        if first >= 100 && first <= last && last < 600 {
            Some(Self { first, last })
        } else {
            None
        }
    }

    #[inline]
    #[must_use]
    const fn contains(self, status: u16) -> bool {
        self.first <= status && status <= self.last
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UpstreamHealthCheckConfig {
    pub enabled: bool,
    pub method: HealthCheckMethod,
    /// The path to probe, such as `/health`.
    pub uri: String,
    pub interval: Duration,
    pub timeout: Duration,
    pub expect_status: ExpectedStatusCodes,
    /// A probe that takes longer fails, whatever it answers.
    pub response_time_threshold: Option<Duration>,
    /// Text that the body has to contain. HEAD ignores it.
    pub body_match: Option<String>,
    /// Mark unhealthy after N consecutive failures.
    pub consecutive_fails: u64,
    /// Mark healthy after N consecutive successes when recovering.
    pub consecutive_passes: u64,
    /// Skip TLS certificate verification for HTTPS probes.
    pub no_verification: bool,
}

impl UpstreamHealthCheckConfig {
    /// The text that a response body has to contain, or `None` if nothing
    /// checks the body. A HEAD response has none, so `body_match` is unused.
    #[inline]
    #[must_use]
    pub(crate) fn checked_body_text(&self) -> Option<&str> {
        match self.method {
            HealthCheckMethod::Get => self.body_match.as_deref(),
            HealthCheckMethod::Head => None,
        }
    }
}

impl Default for UpstreamHealthCheckConfig {
    #[inline]
    fn default() -> Self {
        Self {
            enabled: false,
            method: HealthCheckMethod::Get,
            uri: "/health".to_string(),
            interval: Duration::from_secs(10),
            timeout: Duration::from_secs(5),
            expect_status: ExpectedStatusCodes::SuccessfulOrRedirect,
            response_time_threshold: None,
            body_match: None,
            consecutive_fails: 2,
            consecutive_passes: 2,
            no_verification: false,
        }
    }
}

/// Whether a probe met every expectation of its configuration.
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ProbeVerdict {
    Passed,
    Failed,
}

/// A change between healthy and unhealthy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum HealthTransition {
    Recovered,
    MarkedUnhealthy { consecutive_fails: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum HealthPhase {
    Healthy {
        consecutive_fails: u64,
    },
    Unhealthy {
        // FIXME: a pass does not restart this count, so the span attribute
        // `ferric.proxy.upstream.consecutive_failures` also counts failures
        // from before a pass while the upstream is unhealthy.
        fails: u64,
        consecutive_passes: u64,
    },
}

impl Default for HealthPhase {
    #[inline]
    fn default() -> Self {
        Self::Healthy {
            consecutive_fails: 0,
        }
    }
}

impl HealthPhase {
    #[inline]
    #[must_use]
    pub(crate) const fn is_healthy(self) -> bool {
        match self {
            Self::Healthy { .. } => true,
            Self::Unhealthy { .. } => false,
        }
    }

    #[inline]
    #[must_use]
    pub(crate) const fn fail_count(self) -> u64 {
        match self {
            Self::Healthy { consecutive_fails } => consecutive_fails,
            Self::Unhealthy { fails, .. } => fails,
        }
    }

    /// Takes in the verdict of one probe, and returns the transition that it
    /// caused, if any.
    pub(crate) const fn advance(
        &mut self,
        verdict: ProbeVerdict,
        config: &UpstreamHealthCheckConfig,
    ) -> Option<HealthTransition> {
        let (next, transition) = match (*self, verdict) {
            (Self::Healthy { .. }, ProbeVerdict::Passed) => (
                Self::Healthy {
                    consecutive_fails: 0,
                },
                None,
            ),
            (Self::Healthy { consecutive_fails }, ProbeVerdict::Failed) => {
                let consecutive_fails = consecutive_fails + 1;
                if consecutive_fails >= config.consecutive_fails {
                    (
                        Self::Unhealthy {
                            fails: consecutive_fails,
                            consecutive_passes: 0,
                        },
                        Some(HealthTransition::MarkedUnhealthy { consecutive_fails }),
                    )
                } else {
                    (Self::Healthy { consecutive_fails }, None)
                }
            }
            (
                Self::Unhealthy {
                    fails,
                    consecutive_passes,
                },
                ProbeVerdict::Passed,
            ) => {
                let consecutive_passes = consecutive_passes + 1;
                if consecutive_passes >= config.consecutive_passes {
                    (
                        Self::Healthy {
                            consecutive_fails: 0,
                        },
                        Some(HealthTransition::Recovered),
                    )
                } else {
                    (
                        Self::Unhealthy {
                            fails,
                            consecutive_passes,
                        },
                        None,
                    )
                }
            }
            (Self::Unhealthy { fails, .. }, ProbeVerdict::Failed) => (
                Self::Unhealthy {
                    fails: fails + 1,
                    consecutive_passes: 0,
                },
                None,
            ),
        };
        *self = next;
        transition
    }
}

#[derive(Clone, Debug, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct HealthCheckState {
    pub phase: HealthPhase,
    /// When the last probe started, by the task of any host.
    pub last_probe_start: Option<tokio::time::Instant>,
}

/// A backend with a hostname in its URL resolves to one backend per address,
/// and the load balancer treats each address as a separate backend, so health
/// state is tracked per address. Keying by the configured URL instead would let
/// one unreachable address mark every address behind the hostname unhealthy.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type HealthCheckStates = dashmap::DashMap<
    std::sync::Arc<super::upstream::ResolvedUpstream>,
    HealthCheckState,
    rustc_hash::FxBuildHasher,
>;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type HealthCheckStateMap = std::sync::Arc<HealthCheckStates>;

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: a range includes both of its ends, and is made only of
    // ordered status codes from 100 to 599.
    #[test]
    fn a_status_range_is_ordered_and_includes_its_ends() {
        let range = ExpectedStatusCodes::Range(StatusRange::new(200, 204).unwrap());
        for status in [200, 202, 204] {
            assert!(range.matches(status), "{status}");
        }
        for status in [199, 205] {
            assert!(!range.matches(status), "{status}");
        }

        assert!(StatusRange::new(100, 599).is_some());
        assert!(StatusRange::new(200, 200).is_some());
        for (first, last) in [(204, 200), (99, 200), (200, 600)] {
            assert_eq!(StatusRange::new(first, last), None);
        }
    }
}
