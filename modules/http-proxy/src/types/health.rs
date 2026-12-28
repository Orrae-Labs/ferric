//! Health check types and state tracking.

use std::time::Duration;

/// HTTP method for active health checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum HealthCheckMethod {
    /// HTTP GET request.
    Get,
    /// HTTP HEAD request.
    Head,
}

impl HealthCheckMethod {
    /// Return the string representation for the HTTP method.
    #[inline]
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
        }
    }
}

/// Expected HTTP status codes for health check success.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ExpectedStatusCodes {
    /// Match 2xx responses.
    Successful,
    /// Match 2xx and 3xx responses.
    SuccessfulOrRedirect,
    /// Match specific status code.
    Specific(u16),
    /// Match any status code in the list.
    Any(Vec<u16>),
    /// Match status codes in the range [start, end] inclusive.
    Range(u16, u16),
}

impl ExpectedStatusCodes {
    /// Check if a given status code matches the expected set.
    #[inline]
    #[must_use]
    pub(crate) fn matches(&self, status: u16) -> bool {
        match self {
            Self::Successful => (200..300).contains(&status),
            Self::SuccessfulOrRedirect => (200..400).contains(&status),
            Self::Specific(code) => status == *code,
            Self::Any(codes) => codes.contains(&status),
            Self::Range(start, end) => (*start..=*end).contains(&status),
        }
    }
}

/// Active health check configuration for an upstream.
///
/// This struct defines how the proxy actively probes upstream backends
/// to determine their health status. When enabled, the proxy sends
/// periodic HTTP requests to a configured endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UpstreamHealthCheckConfig {
    /// Enable active health checks for this upstream.
    pub enabled: bool,
    /// HTTP method for probe requests (GET or HEAD).
    pub method: HealthCheckMethod,
    /// Endpoint to probe (e.g., `/health`).
    pub uri: String,
    /// Interval between probes.
    pub interval: Duration,
    /// Max wait time for probe response.
    pub timeout: Duration,
    /// Expected HTTP status codes for success.
    pub expect_status: ExpectedStatusCodes,
    /// Max response time threshold. If set, mark unhealthy if response takes longer.
    pub response_time_threshold: Option<Duration>,
    /// Optional substring to match in response body (only for GET).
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
        // `ferron.proxy.upstream.consecutive_failures` also counts failures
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

/// Health check state for tracking probe results per upstream.
///
/// This struct is updated by the health check task and consumed by
/// the backend selection logic to determine upstream availability.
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

/// Health check state map keyed by resolved upstream backend.
///
/// A backend with a hostname in its URL resolves to one backend per address,
/// and the load balancer treats each address as a separate backend, so health
/// state is tracked per address. Keying by the configured URL instead would let
/// one unreachable address mark every address behind the hostname unhealthy.
///
/// This mirrors how the circuit breaker keys its own state.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type HealthCheckStateMap = std::sync::Arc<
    dashmap::DashMap<
        std::sync::Arc<super::upstream::ResolvedUpstream>,
        HealthCheckState,
        rustc_hash::FxBuildHasher,
    >,
>;
