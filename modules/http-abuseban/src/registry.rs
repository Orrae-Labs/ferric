//! Central abuse registry: tracks bans, records events, and enforces thresholds.

use cidr::IpCidr;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use ferron_http::HttpContext;
use ferron_http::util::expiry_queue::ExpiryQueue;
use parking_lot::Mutex;
use rustc_hash::FxBuildHasher;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use typemap_rev::TypeMapKey;

use ferron_http::abuse::{AbuseEvent, AbuseEventType, AbuseRecorder, EventResult};

use crate::config::AbuseProtection;

/// Configuration for a per-event-type threshold.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct EventThreshold {
    pub event_type: AbuseEventType,
    /// Number of events required to trigger a ban within the window.
    pub events_count: usize,
    /// Time window in seconds.
    pub window_secs: u64,
}

impl EventThreshold {
    pub(crate) const fn new(
        event_type: AbuseEventType,
        events_count: usize,
        window_secs: u64,
    ) -> Self {
        Self {
            event_type,
            events_count,
            window_secs,
        }
    }
}

/// Configuration for an error rate threshold.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ErrorRateThresholdConfig {
    /// The underlying event threshold (events count + window).
    pub event_threshold: EventThreshold,
    /// HTTP status codes that count as errors (e.g., 404, 403).
    pub status_codes: Vec<u16>,
}

impl ErrorRateThresholdConfig {
    pub(crate) const fn new(events_count: usize, window_secs: u64, status_codes: Vec<u16>) -> Self {
        Self {
            event_threshold: EventThreshold::new(
                AbuseEventType::ErrorRate,
                events_count,
                window_secs,
            ),
            status_codes,
        }
    }
}

/// Configuration for the abuse registry.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AbuseRegistryConfig {
    pub ban_duration_secs: u64,
    /// Per-event-type thresholds.
    pub thresholds: Vec<EventThreshold>,
    /// Error rate thresholds (track response status codes).
    pub error_rate_thresholds: Vec<ErrorRateThresholdConfig>,
    /// IPs or CIDR ranges that are exempt from bans.
    pub allowlist: Vec<IpCidr>,
}

impl AbuseRegistryConfig {
    /// Longest accepted `ban_duration` and `window`: 100 years. The end of a
    /// much longer ban would overflow [`Instant`].
    pub(crate) const MAX_DURATION_SECS: u64 = 100 * 365 * 24 * 60 * 60;
    pub(crate) const DEFAULT_BAN_DURATION: Duration = Duration::from_mins(15);

    pub(crate) fn default_thresholds() -> Vec<EventThreshold> {
        vec![
            EventThreshold::new(AbuseEventType::RateLimitExceeded, 5, 300),
            EventThreshold::new(AbuseEventType::BruteForceFailure, 3, 120),
        ]
    }
}

/// Metadata for a single ban entry.
#[derive(Debug, Clone)]
struct BanEntry {
    /// Reason for the ban.
    reason: String,
    /// When the ban expires.
    expires_at: Instant,
}

impl BanEntry {
    fn is_active(&self) -> bool {
        Instant::now() < self.expires_at
    }

    fn time_remaining(&self) -> Duration {
        self.expires_at
            .checked_duration_since(Instant::now())
            .unwrap_or_default()
    }
}

/// Per-event tracker: stores timestamps of recent events for a given IP + event type.
#[derive(Debug)]
struct EventTracker {
    /// Timestamps of events within `keep_for`.
    events: Vec<Instant>,
    /// The longest window that counts these events. Hosts share the registry
    /// and can have different windows for one kind of event.
    keep_for: Duration,
}

impl EventTracker {
    const fn new() -> Self {
        Self {
            events: Vec::new(),
            keep_for: Duration::ZERO,
        }
    }

    /// Keeps the events that a threshold with `window` counts at `now`.
    fn keep(&mut self, now: Instant, window: Duration) {
        self.keep_for = self.keep_for.max(window);
        let keep_for = self.keep_for;
        self.events.retain(|&t| is_within(now, t, keep_for));
    }

    fn count(&self, now: Instant, window: Duration) -> usize {
        self.events
            .iter()
            .filter(|&&t| is_within(now, t, window))
            .count()
    }

    fn is_stale(&self, now: Instant) -> bool {
        self.count(now, self.keep_for) == 0
    }

    /// The time after which no threshold counts any of the events recorded so far.
    fn stale_after(&self, now: Instant) -> Instant {
        let last_event = self.events.iter().max().copied().unwrap_or(now);
        // `AbuseRegistryConfig::MAX_DURATION_SECS` keeps windows short enough to fit.
        last_event.checked_add(self.keep_for).unwrap_or(now)
    }
}

/// Compares ages, because `now - window` may lie before the earliest
/// [`Instant`] that the platform can represent.
fn is_within(now: Instant, event: Instant, window: Duration) -> bool {
    now.saturating_duration_since(event) <= window
}

/// The client and threshold an [`EventTracker`] counts events for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TrackerKey {
    ip: IpAddr,
    threshold: TrackedThreshold,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum TrackedThreshold {
    Event(AbuseEventType),
    ErrorRate { status_codes: Box<[u16]> },
}

/// What one request already did to the counters. The pipeline runs again for `handle_error`,
/// and each threshold counts a request at most once.
#[derive(Debug, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RequestCounts {
    /// The thresholds that counted the request. [`AbuseRecorder`] has only a shared context.
    counted: Mutex<Vec<TrackedThreshold>>,
    has_caused_ban: AtomicBool,
}

impl RequestCounts {
    /// Whether the request itself caused a ban. It passed the check, so its second run does too.
    pub(crate) fn has_caused_ban(&self) -> bool {
        self.has_caused_ban.load(Ordering::Relaxed)
    }

    /// Whether `threshold` counts the request for the first time.
    fn is_first(&self, threshold: &TrackedThreshold) -> bool {
        let mut counted = self.counted.lock();
        let is_first = !counted.contains(threshold);
        if is_first {
            counted.push(threshold.clone());
        }
        is_first
    }
}

impl TypeMapKey for RequestCounts {
    type Value = Self;
}

/// Central abuse registry: tracks bans and event thresholds.
///
/// Manages per-IP ban records with automatic TTL-based expiration,
/// and per-IP-per-event-type event tracking for threshold aggregation.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AbuseRegistry {
    /// Active bans by IP address.
    bans: DashMap<IpAddr, BanEntry, FxBuildHasher>,
    event_trackers: DashMap<TrackerKey, EventTracker, FxBuildHasher>,
    /// Every key of `event_trackers` once, with the time at which its tracker
    /// could be stale. While a thread has this lock, it takes no guard of
    /// `event_trackers`.
    tracker_expiry: Mutex<ExpiryQueue<TrackerKey, Instant>>,
    /// Current number of active (unexpired) bans. Maintained on every
    /// insert and every lazy eviction so transition logs and gauges stay
    /// exact without scanning the map.
    active_bans: AtomicU64,
    /// Size of `bans` at which the next ban first removes the expired ones.
    sweep_bans_at: AtomicUsize,
}

/// Fewest bans for which a sweep of expired bans is worth its cost.
const MIN_BANS_TO_SWEEP: usize = 1024;

/// Most trackers that one event looks at to remove stale ones. With more than
/// one, stale trackers go faster than new ones come.
const MAX_EVICTIONS_PER_EVENT: usize = 32;

/// Outcome of checking an IP against the ban list.
#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum BanCheck {
    /// The IP is currently banned.
    Banned {
        /// Reason recorded when the ban was triggered.
        reason: String,
        /// Remaining ban duration.
        remaining: Duration,
    },
    /// The IP had a ban that has just expired. The entry was evicted by
    /// this call; only the first observer sees this variant.
    Expired {
        /// Reason recorded when the ban was triggered.
        reason: String,
    },
    /// The IP is not (and was not) banned.
    Clean,
}

impl Default for AbuseRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl AbuseRegistry {
    pub(crate) fn new() -> Self {
        Self {
            bans: DashMap::with_hasher(FxBuildHasher),
            event_trackers: DashMap::with_hasher(FxBuildHasher),
            tracker_expiry: Mutex::default(),
            active_bans: AtomicU64::new(0),
            sweep_bans_at: AtomicUsize::new(MIN_BANS_TO_SWEEP),
        }
    }

    fn is_allowlisted(ip: IpAddr, config: &AbuseRegistryConfig) -> bool {
        config.allowlist.iter().any(|cidr| cidr.contains(&ip))
    }

    /// Check an IP against the ban list, evicting expired bans.
    ///
    /// Uses the entry API so observing an expiry and evicting it is atomic:
    /// concurrent observers either see the active ban or a clean map, and
    /// only the first observer of an expiry sees [`BanCheck::Expired`].
    pub(crate) fn check_ban(&self, ip: IpAddr, config: &AbuseRegistryConfig) -> BanCheck {
        let ip = ip.to_canonical();

        if Self::is_allowlisted(ip, config) {
            return BanCheck::Clean;
        }

        match self.bans.get(&ip) {
            Some(entry) => {
                if entry.is_active() {
                    return BanCheck::Banned {
                        reason: entry.reason.clone(),
                        remaining: entry.time_remaining(),
                    };
                }
            }
            _ => {
                return BanCheck::Clean;
            }
        }

        match self.bans.entry(ip) {
            Entry::Occupied(slot) => {
                if slot.get().is_active() {
                    BanCheck::Banned {
                        reason: slot.get().reason.clone(),
                        remaining: slot.get().time_remaining(),
                    }
                } else {
                    let entry = slot.remove();
                    self.active_bans.fetch_sub(1, Ordering::Relaxed);
                    BanCheck::Expired {
                        reason: entry.reason,
                    }
                }
            }
            Entry::Vacant(_) => BanCheck::Clean,
        }
    }

    pub(crate) fn active_ban_count(&self) -> u64 {
        self.active_bans.load(Ordering::Relaxed)
    }

    /// Removes expired bans of clients that never came back, once the map has
    /// doubled since the last sweep. That keeps the cost per ban constant.
    fn sweep_expired_bans(&self) {
        if self.bans.len() < self.sweep_bans_at.load(Ordering::Relaxed) {
            return;
        }
        self.bans.retain(|_, ban| {
            let is_active = ban.is_active();
            if !is_active {
                self.active_bans.fetch_sub(1, Ordering::Relaxed);
            }
            is_active
        });
        let next = self.bans.len().saturating_mul(2).max(MIN_BANS_TO_SWEEP);
        self.sweep_bans_at.store(next, Ordering::Relaxed);
    }

    /// Insert or refresh a ban, maintaining the active-ban count.
    ///
    /// Refreshing an already-active ban keeps the counter exact by only
    /// counting transitions from inactive to active.
    fn insert_ban(&self, ip: IpAddr, entry: BanEntry) {
        self.sweep_expired_bans();
        match self.bans.entry(ip) {
            Entry::Occupied(mut slot) => {
                let was_active = slot.get().is_active();
                slot.insert(entry);
                if !was_active {
                    self.active_bans.fetch_add(1, Ordering::Relaxed);
                }
            }
            Entry::Vacant(slot) => {
                slot.insert(entry);
                self.active_bans.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Records the only event of a request.
    #[cfg(test)]
    pub(crate) fn record_event_with_config(
        &self,
        event: &AbuseEvent,
        config: &AbuseRegistryConfig,
    ) -> EventResult {
        self.record_event_of_request(event, config, &RequestCounts::default())
    }

    /// Record an abuse event and check thresholds. A threshold that `counts` has already is
    /// checked, but does not count the event.
    ///
    /// Returns `EventResult::BanTriggered` if the event caused a threshold to be met,
    /// otherwise returns `EventResult::Recorded`.
    fn record_event_of_request(
        &self,
        event: &AbuseEvent,
        config: &AbuseRegistryConfig,
        counts: &RequestCounts,
    ) -> EventResult {
        // Allowlisted IPs are never tracked or banned
        if Self::is_allowlisted(event.ip.to_canonical(), config) {
            return EventResult::Recorded;
        }

        match self.check_ban(event.ip.to_canonical(), config) {
            BanCheck::Banned { .. } => return EventResult::Recorded,
            // FIXME: this call evicts the expired ban, so the expiry log,
            // counter and gauge that `check_ban` reserves for its first
            // observer are never emitted when an event arrives first.
            BanCheck::Expired { .. } | BanCheck::Clean => {}
        }

        // Handle error rate events separately since they need status code matching
        if event.event_type == AbuseEventType::ErrorRate {
            return self.record_error_rate_event(event, config, counts);
        }

        self.evict_stale_trackers(Instant::now());

        let key = TrackerKey {
            ip: event.ip.to_canonical(),
            threshold: TrackedThreshold::Event(event.event_type),
        };

        let thresholds: Vec<_> = config
            .thresholds
            .iter()
            .filter(|t| t.event_type == event.event_type)
            .collect();
        if thresholds.is_empty() {
            return EventResult::Recorded;
        }

        self.record_tracked_event(key, &thresholds, event, config, counts)
    }

    /// Records one event in the tracker under `key` and bans the client once
    /// any of `thresholds` is met. All of them count the events of this key.
    ///
    /// The tracker's shard lock is held from the count until the events are
    /// cleared, so a concurrent event for the same key cannot be lost.
    fn record_tracked_event(
        &self,
        key: TrackerKey,
        thresholds: &[&EventThreshold],
        event: &AbuseEvent,
        config: &AbuseRegistryConfig,
        counts: &RequestCounts,
    ) -> EventResult {
        let is_first = counts.is_first(&key.threshold);
        let (mut tracker, is_new) = match self.event_trackers.entry(key) {
            Entry::Occupied(tracker) => (tracker, false),
            Entry::Vacant(slot) => (slot.insert_entry(EventTracker::new()), true),
        };

        let now = Instant::now();
        let window = |threshold: &EventThreshold| Duration::from_secs(threshold.window_secs);
        let longest_window = thresholds
            .iter()
            .map(|t| window(t))
            .max()
            .unwrap_or_default();
        tracker.get_mut().keep(now, longest_window);
        if is_first {
            tracker.get_mut().events.push(now);
        }
        if is_new {
            let stale_after = tracker.get().stale_after(now);
            self.tracker_expiry
                .lock()
                .push(stale_after, tracker.key().clone());
        }

        let is_met = |threshold: &&EventThreshold| {
            tracker.get().count(now, window(threshold)) >= threshold.events_count
        };
        if !thresholds.iter().any(is_met) {
            return EventResult::Recorded;
        }

        let ban_duration = Duration::from_secs(
            config
                .ban_duration_secs
                .min(AbuseRegistryConfig::MAX_DURATION_SECS),
        );
        let ban_entry = BanEntry {
            reason: event.reason.clone(),
            expires_at: Instant::now() + ban_duration,
        };
        self.insert_ban(event.ip.to_canonical(), ban_entry);
        // The empty tracker stays until its key in the queue is due. Without it, the
        // next event would queue the key a second time.
        tracker.get_mut().events = Vec::new();
        counts.has_caused_ban.store(true, Ordering::Relaxed);

        EventResult::BanTriggered
    }

    /// Record an error rate event, checking against configured error rate thresholds.
    fn record_error_rate_event(
        &self,
        event: &AbuseEvent,
        config: &AbuseRegistryConfig,
        counts: &RequestCounts,
    ) -> EventResult {
        let Some(status_code) = event.status_code else {
            return EventResult::Recorded;
        };

        self.evict_stale_trackers(Instant::now());

        // Thresholds with the same status codes share one tracker, so they are
        // checked together and one response counts once.
        let mut groups: Vec<(&[u16], Vec<&EventThreshold>)> = Vec::new();
        for threshold in &config.error_rate_thresholds {
            if !threshold.status_codes.contains(&status_code) {
                continue;
            }
            match groups
                .iter_mut()
                .find(|(status_codes, _)| *status_codes == threshold.status_codes)
            {
                Some((_, group)) => group.push(&threshold.event_threshold),
                None => groups.push((&threshold.status_codes, vec![&threshold.event_threshold])),
            }
        }

        for (status_codes, thresholds) in groups {
            let key = TrackerKey {
                ip: event.ip.to_canonical(),
                threshold: TrackedThreshold::ErrorRate {
                    status_codes: status_codes.into(),
                },
            };
            match self.record_tracked_event(key, &thresholds, event, config, counts) {
                EventResult::BanTriggered => return EventResult::BanTriggered,
                EventResult::Recorded => {}
            }
        }

        EventResult::Recorded
    }

    /// Removes trackers whose events no threshold counts any more, so that many
    /// distinct clients do not grow the map without bound. Each tracker knows
    /// its own window, so a short window elsewhere cannot remove it early.
    ///
    /// Looks only at trackers that could be stale, and at no more than
    /// `MAX_EVICTIONS_PER_EVENT` of them.
    fn evict_stale_trackers(&self, now: Instant) {
        let due: Vec<_> = {
            let mut expiry = self.tracker_expiry.lock();
            std::iter::from_fn(|| expiry.pop_due(&now))
                .take(MAX_EVICTIONS_PER_EVENT)
                .collect()
        };
        for key in due {
            let mut stale_after = None;
            self.event_trackers.remove_if(&key, |_, tracker| {
                let is_stale = tracker.is_stale(now);
                if !is_stale {
                    stale_after = Some(tracker.stale_after(now));
                }
                is_stale
            });
            if let Some(stale_after) = stale_after {
                self.tracker_expiry.lock().push(stale_after, key);
            }
        }
    }
}

impl AbuseRecorder for AbuseRegistry {
    fn record_event(&self, event: &AbuseEvent, ctx: &HttpContext) -> EventResult {
        let result = match ctx.extensions.get::<AbuseProtection>() {
            Some(AbuseProtection::Enabled {
                registry_config, ..
            }) => {
                // The stage adds the counts together with the protection.
                let without_stage = RequestCounts::default();
                let counts = ctx.get::<RequestCounts>().unwrap_or(&without_stage);
                self.record_event_of_request(event, registry_config, counts)
            }
            Some(AbuseProtection::Disabled) | None => EventResult::Recorded,
        };

        if result == EventResult::BanTriggered {
            ctx.events.emit(ferron_observability::Event::Log(
                ferron_observability::LogEvent {
                    level: ferron_observability::LogLevel::Warn,
                    message: format!("Ban triggered: IP {} - {}", event.ip, event.reason),
                    summary: "Ban triggered".into(),
                    target: "ferron-http-abuseban",
                    attributes: vec![
                        (
                            "client.address",
                            ferron_observability::LogAttributeValue::String(
                                event.ip.to_canonical().to_string(),
                            ),
                        ),
                        (
                            "ferron.abuseban.reason",
                            ferron_observability::LogAttributeValue::String(event.reason.clone()),
                        ),
                    ],
                    trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
                },
            ));

            ctx.events.emit(ferron_observability::Event::Metric(
                ferron_observability::MetricEvent {
                    name: "ferron.abuseban.triggered",
                    attributes: vec![(
                        "ferron.abuseban.reason",
                        ferron_observability::MetricAttributeValue::String(event.reason.clone()),
                    )],
                    measurement: ferron_observability::Measurement::Counter(
                        ferron_observability::UnsignedOrFloat::U64(1),
                    ),
                    unit: Some("{request}"),
                    description: Some("Requests that triggered an IP ban."),
                    trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
                },
            ));

            emit_active_bans_gauge(ctx, self.active_ban_count());
        }

        result
    }

    fn is_banned(&self, ip: IpAddr, ctx: &HttpContext) -> bool {
        let registry_config = match ctx.extensions.get::<AbuseProtection>() {
            Some(AbuseProtection::Enabled {
                registry_config, ..
            }) => registry_config,
            Some(AbuseProtection::Disabled) | None => return false,
        };
        match self.check_ban(ip, registry_config) {
            BanCheck::Banned { .. } => true,
            // Only the first observer of an expiry sees this variant, so the
            // transition is logged exactly once per ban lifecycle.
            BanCheck::Expired { reason } => {
                emit_ban_expired(ctx, ip.to_canonical(), &reason, self.active_ban_count());
                false
            }
            BanCheck::Clean => false,
        }
    }
}

/// Emit the ban-expired transition log, expiry counter, and active-ban gauge.
///
/// Callers must only invoke this for bans they evicted themselves (see
/// [`AbuseRegistry::check_ban`]) so each expiry is reported exactly once.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn emit_ban_expired(ctx: &HttpContext, ip: IpAddr, reason: &str, active_bans: u64) {
    ctx.events.emit(ferron_observability::Event::Log(
        ferron_observability::LogEvent {
            level: ferron_observability::LogLevel::Info,
            message: format!("Ban expired: IP {ip} - {reason}"),
            summary: "Ban expired".into(),
            target: "ferron-http-abuseban",
            attributes: vec![
                (
                    "client.address",
                    ferron_observability::LogAttributeValue::String(ip.to_string()),
                ),
                (
                    "ferron.abuseban.reason",
                    ferron_observability::LogAttributeValue::String(reason.to_string()),
                ),
            ],
            trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
        },
    ));

    ctx.events.emit(ferron_observability::Event::Metric(
        ferron_observability::MetricEvent {
            name: "ferron.abuseban.expired",
            attributes: vec![(
                "ferron.abuseban.reason",
                ferron_observability::MetricAttributeValue::String(reason.to_string()),
            )],
            measurement: ferron_observability::Measurement::Counter(
                ferron_observability::UnsignedOrFloat::U64(1),
            ),
            unit: Some("{ban}"),
            description: Some("IP bans that expired."),
            trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
        },
    ));

    emit_active_bans_gauge(ctx, active_bans);
}

fn emit_active_bans_gauge(ctx: &HttpContext, active_bans: u64) {
    ctx.events.emit(ferron_observability::Event::Metric(
        ferron_observability::MetricEvent {
            name: "ferron.abuseban.active_bans",
            attributes: vec![],
            measurement: ferron_observability::Measurement::Gauge(
                ferron_observability::MetricValue::U64(active_bans),
            ),
            unit: Some("{ban}"),
            description: Some("Current number of active IP bans."),
            trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
        },
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::sync::Arc;
    use std::thread;

    use ferron_http::abuse::{AbuseEvent, AbuseEventType, EventResult};

    fn make_test_config() -> AbuseRegistryConfig {
        AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![EventThreshold::new(
                AbuseEventType::RateLimitExceeded,
                3,
                10,
            )],
            error_rate_thresholds: Vec::new(),
            allowlist: Vec::new(),
        }
    }

    fn is_banned(registry: &AbuseRegistry, ip: IpAddr, config: &AbuseRegistryConfig) -> bool {
        match registry.check_ban(ip, config) {
            BanCheck::Banned { .. } => true,
            BanCheck::Expired { .. } | BanCheck::Clean => false,
        }
    }

    fn enabled_protection(registry_config: AbuseRegistryConfig) -> AbuseProtection {
        AbuseProtection::Enabled {
            registry_config,
            log_rejections: false,
        }
    }

    fn context(protection: AbuseProtection) -> HttpContext {
        let mut ctx = HttpContext::default();
        ctx.extensions.insert::<AbuseProtection>(protection);
        ctx
    }

    fn test_ip() -> IpAddr {
        "192.168.1.1".parse().unwrap()
    }

    #[test]
    fn empty_registry_has_no_bans() {
        let registry = AbuseRegistry::new();
        assert!(!is_banned(&registry, test_ip(), &make_test_config()));
        assert_eq!(
            registry.check_ban(test_ip(), &make_test_config()),
            BanCheck::Clean
        );
    }

    #[test]
    fn events_below_threshold_not_banned() {
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Too fast".into(),
            50,
        );

        assert_eq!(
            registry.record_event_with_config(&event, &make_test_config()),
            EventResult::Recorded
        );
        assert!(!is_banned(&registry, test_ip(), &make_test_config()));
        assert_eq!(
            registry.record_event_with_config(&event, &make_test_config()),
            EventResult::Recorded
        );
        assert!(!is_banned(&registry, test_ip(), &make_test_config()));
    }

    #[test]
    fn threshold_reached_triggers_ban() {
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Too fast".into(),
            50,
        );

        let results: Vec<EventResult> = (0..3)
            .map(|_| registry.record_event_with_config(&event, &make_test_config()))
            .collect();

        assert_eq!(
            results,
            [
                EventResult::Recorded,
                EventResult::Recorded,
                EventResult::BanTriggered
            ]
        );
        assert!(is_banned(&registry, test_ip(), &make_test_config()));
        match registry.check_ban(test_ip(), &make_test_config()) {
            BanCheck::Banned { reason, .. } => assert_eq!(reason, "Too fast"),
            other @ (BanCheck::Expired { .. } | BanCheck::Clean) => {
                panic!("expected Banned, got {other:?}")
            }
        }
    }

    #[test]
    fn disabled_registry_never_bans() {
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Too fast".into(),
            50,
        );

        // Requirement: `abuse_protection false` records nothing and bans no one.
        let disabled = context(AbuseProtection::Disabled);
        for _ in 0..10 {
            assert_eq!(
                AbuseRecorder::record_event(&registry, &event, &disabled),
                EventResult::Recorded
            );
        }
        assert!(!AbuseRecorder::is_banned(&registry, test_ip(), &disabled));
        assert_eq!(registry.event_trackers.len(), 0);

        // Control: the same events ban the client when protection is enabled.
        let enabled = context(enabled_protection(make_test_config()));
        let results: Vec<EventResult> = (0..3)
            .map(|_| AbuseRecorder::record_event(&registry, &event, &enabled))
            .collect();
        assert_eq!(results.last(), Some(&EventResult::BanTriggered));
        assert!(AbuseRecorder::is_banned(&registry, test_ip(), &enabled));
    }

    #[test]
    fn different_ips_tracked_separately() {
        let registry = AbuseRegistry::new();
        let event1 = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            "192.168.1.1".parse().unwrap(),
            "Too fast".into(),
            50,
        );
        let event2 = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            "192.168.1.2".parse().unwrap(),
            "Too fast".into(),
            50,
        );

        registry.record_event_with_config(&event1, &make_test_config());
        registry.record_event_with_config(&event1, &make_test_config());
        registry.record_event_with_config(&event1, &make_test_config());

        assert!(is_banned(&registry, event1.ip, &make_test_config()));
        assert!(!is_banned(&registry, event2.ip, &make_test_config()));
    }

    #[test]
    fn different_event_types_tracked_separately() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![
                EventThreshold::new(AbuseEventType::RateLimitExceeded, 2, 10),
                EventThreshold::new(AbuseEventType::BruteForceFailure, 3, 10),
            ],
            error_rate_thresholds: Vec::new(),
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let ip = test_ip();
        let rate_limit_event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            ip,
            "Rate limited".into(),
            50,
        );
        let brute_force_event = AbuseEvent::new(
            AbuseEventType::BruteForceFailure,
            ip,
            "Brute force".into(),
            50,
        );

        // 2 rate limit events (at threshold)
        registry.record_event_with_config(&rate_limit_event, &config);
        assert_eq!(
            registry.record_event_with_config(&rate_limit_event, &config),
            EventResult::BanTriggered
        );
        assert!(is_banned(&registry, ip, &config));

        // After ban, new events shouldn't trigger further tracking
        assert_eq!(
            registry.record_event_with_config(&brute_force_event, &config),
            EventResult::Recorded
        );
    }

    #[test]
    fn concurrent_event_recording() {
        let registry = Arc::new(AbuseRegistry::new());
        let mut handles = Vec::new();

        for i in 0..4 {
            let reg = registry.clone();
            handles.push(thread::spawn(move || {
                let ip: IpAddr = format!("192.168.1.{}", i + 1).parse().unwrap();
                let event = AbuseEvent::new(
                    AbuseEventType::RateLimitExceeded,
                    ip,
                    "Concurrent".into(),
                    50,
                );
                for _ in 0..3 {
                    reg.record_event_with_config(&event, &make_test_config());
                }
                is_banned(&reg, ip, &make_test_config())
            }));
        }

        let results: Vec<bool> = handles
            .into_iter()
            .map(|h: std::thread::JoinHandle<bool>| h.join().unwrap())
            .collect();
        assert_eq!(results.len(), 4);
        assert!(results.iter().all(|&b| b), "all IPs should be banned");
    }

    #[test]
    fn empty_thresholds_list_no_ban() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: Vec::new(),
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "No threshold".into(),
            50,
        );

        for _ in 0..10 {
            assert_eq!(
                registry.record_event_with_config(&event, &config),
                EventResult::Recorded
            );
        }
        assert!(!is_banned(&registry, test_ip(), &config));
    }

    #[test]
    fn no_matching_threshold_for_event_type() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![EventThreshold::new(
                AbuseEventType::RateLimitExceeded,
                2,
                10,
            )],
            error_rate_thresholds: Vec::new(),
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::BruteForceFailure,
            test_ip(),
            "No matching threshold".into(),
            50,
        );

        for _ in 0..10 {
            assert_eq!(
                registry.record_event_with_config(&event, &config),
                EventResult::Recorded
            );
        }
        assert!(!is_banned(&registry, test_ip(), &config));
    }

    // Requirement: an event pays for a bounded number of evictions, however many
    // clients there are, and later events continue with the rest.
    #[test]
    fn an_event_evicts_a_bounded_number_of_trackers() {
        const CLIENTS: u32 = 1000;

        let event = |ip: u32| {
            AbuseEvent::new(
                AbuseEventType::RateLimitExceeded,
                IpAddr::from(ip.to_be_bytes()),
                "test".into(),
                50,
            )
        };
        let registry = AbuseRegistry::new();
        let mut config = make_test_config();
        for threshold in &mut config.thresholds {
            threshold.window_secs = 0;
        }
        for ip in 0..CLIENTS {
            registry.record_event_with_config(&event(ip), &config);
        }
        let left = registry.event_trackers.len();
        assert!(left < 100, "{left} trackers left");

        let start = Instant::now();
        for threshold in &mut config.thresholds {
            threshold.window_secs = 60;
        }
        for ip in 0..CLIENTS {
            registry.record_event_with_config(&event(ip), &config);
        }
        let later = start + Duration::from_mins(5);
        registry.evict_stale_trackers(later);
        assert!(registry.event_trackers.len() > 900);
        for _ in 0..CLIENTS {
            registry.evict_stale_trackers(later);
        }
        assert_eq!(registry.event_trackers.len(), 0);
    }

    #[test]
    fn evict_stale_trackers_cleans_up() {
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Tracker test".into(),
            50,
        );

        registry.record_event_with_config(&event, &make_test_config());
        assert_eq!(registry.event_trackers.len(), 1);

        // Requirement: a tracker starts again once its threshold bans the client.
        registry.record_event_with_config(&event, &make_test_config());
        assert_eq!(
            registry.record_event_with_config(&event, &make_test_config()),
            EventResult::BanTriggered
        );
        assert!(
            registry
                .event_trackers
                .iter()
                .all(|tracker| tracker.events.is_empty())
        );

        // Requirement: eviction removes a tracker with no event inside the
        // window and keeps one with a recent event.
        let tracker_key = |ip: &str| TrackerKey {
            ip: ip.parse().unwrap(),
            threshold: TrackedThreshold::Event(AbuseEventType::RateLimitExceeded),
        };
        let recent_key = tracker_key("192.0.2.1");
        let stale_key = tracker_key("192.0.2.2");
        for (key, window) in [
            (&recent_key, Duration::from_hours(1)),
            (&stale_key, Duration::from_mins(1)),
        ] {
            let mut tracker = EventTracker::new();
            let now = Instant::now();
            tracker.keep(now, window);
            tracker.events.push(now);
            registry
                .tracker_expiry
                .lock()
                .push(tracker.stale_after(Instant::now()), key.clone());
            registry.event_trackers.insert(key.clone(), tracker);
        }

        registry.evict_stale_trackers(Instant::now() + Duration::from_mins(30));

        assert!(registry.event_trackers.contains_key(&recent_key));
        assert!(!registry.event_trackers.contains_key(&stale_key));
        assert_eq!(registry.event_trackers.len(), 1);
    }

    // Requirement: events count for the whole window of their own threshold,
    // whatever windows other thresholds and other hosts use.
    #[test]
    fn a_short_window_does_not_drop_events_of_a_longer_one() {
        let long_window = AbuseRegistryConfig {
            thresholds: vec![EventThreshold::new(
                AbuseEventType::RateLimitExceeded,
                3,
                300,
            )],
            error_rate_thresholds: vec![ErrorRateThresholdConfig::new(50, 60, vec![404])],
            ..make_test_config()
        };
        // Another host, with a 10 second window for the same event type.
        let short_window = make_test_config();
        let rate_limited = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Too fast".into(),
            50,
        );
        let not_found = AbuseEvent::with_status_code(
            AbuseEventType::ErrorRate,
            test_ip(),
            "Error rate: 404 responses".into(),
            40,
            404,
        );

        for (other_event, other_config) in
            [(&not_found, &long_window), (&rate_limited, &short_window)]
        {
            let registry = AbuseRegistry::new();
            let mut tracker = EventTracker::new();
            let earlier = Instant::now()
                .checked_sub(Duration::from_secs(100))
                .unwrap();
            for _ in 0..2 {
                tracker.keep(earlier, Duration::from_secs(300));
                tracker.events.push(earlier);
            }
            registry.event_trackers.insert(
                TrackerKey {
                    ip: test_ip(),
                    threshold: TrackedThreshold::Event(AbuseEventType::RateLimitExceeded),
                },
                tracker,
            );

            assert_eq!(
                registry.record_event_with_config(other_event, other_config),
                EventResult::Recorded
            );
            assert_eq!(
                registry.record_event_with_config(&rate_limited, &long_window),
                EventResult::BanTriggered
            );
        }
    }

    #[test]
    fn record_event_on_already_banned_ip_returns_recorded() {
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Already banned".into(),
            50,
        );

        registry.record_event_with_config(&event, &make_test_config());
        registry.record_event_with_config(&event, &make_test_config());
        assert_eq!(
            registry.record_event_with_config(&event, &make_test_config()),
            EventResult::BanTriggered
        );

        // IP is now banned
        let result = registry.record_event_with_config(&event, &make_test_config());
        assert_eq!(result, EventResult::Recorded);
    }

    #[test]
    fn concurrent_same_ip_race_prevents_double_ban() {
        // Multiple threads racing on the same IP should still result in a ban,
        // but the number of BanTriggered results should not be inflated by
        // more than a small margin.
        let registry = Arc::new(AbuseRegistry::new());
        let config = make_test_config();
        let mut handles = Vec::new();

        // Launch 20 threads all hitting the same IP simultaneously.
        // Threshold is 3 events. Each thread records 3 events.
        for _ in 0..20 {
            let reg = registry.clone();
            let cfg = config.clone();
            handles.push(thread::spawn(move || {
                let ip = test_ip();
                let event = AbuseEvent::new(
                    AbuseEventType::RateLimitExceeded,
                    ip,
                    "Concurrent race".into(),
                    50,
                );
                (0..3)
                    .filter(|_| {
                        reg.record_event_with_config(&event, &cfg) == EventResult::BanTriggered
                    })
                    .count()
            }));
        }

        let triggered: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();

        // The IP must be banned
        assert!(
            is_banned(&registry, test_ip(), &config),
            "IP should be banned after concurrent events"
        );
        // The ban count should be close to 1. Threads that passed the ban
        // check before the ban landed may trigger a few more, but far fewer
        // than 20.
        assert!(
            (1..=5).contains(&triggered),
            "BanTriggered count should be 1-5, got {triggered}"
        );
    }

    #[test]
    fn error_rate_threshold_triggers_ban_on_matching_status_code() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: vec![ErrorRateThresholdConfig::new(3, 60, vec![404, 403])],
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let ip = test_ip();

        let event = AbuseEvent::with_status_code(
            AbuseEventType::ErrorRate,
            ip,
            "Error rate: 404 responses".into(),
            40,
            404,
        );

        assert_eq!(
            registry.record_event_with_config(&event, &config),
            EventResult::Recorded
        );
        assert_eq!(
            registry.record_event_with_config(&event, &config),
            EventResult::Recorded
        );
        assert_eq!(
            registry.record_event_with_config(&event, &config),
            EventResult::BanTriggered
        );
        assert!(is_banned(&registry, ip, &config));
    }

    // Requirement: one response counts once, however many thresholds watch the
    // same status codes, and each of those thresholds can ban.
    #[test]
    fn thresholds_for_the_same_status_codes_count_a_response_once() {
        let event = AbuseEvent::with_status_code(
            AbuseEventType::ErrorRate,
            test_ip(),
            "Error rate: 404 responses".into(),
            40,
            404,
        );
        for (thresholds, bans_after) in [([(6, 60), (4, 600)], 4), ([(4, 60), (6, 600)], 4)] {
            let config = AbuseRegistryConfig {
                error_rate_thresholds: thresholds
                    .map(|(events, window)| {
                        ErrorRateThresholdConfig::new(events, window, vec![404])
                    })
                    .to_vec(),
                ..make_test_config()
            };
            let registry = AbuseRegistry::new();
            let needed = (1..=10).find(|_| {
                registry.record_event_with_config(&event, &config) == EventResult::BanTriggered
            });
            assert_eq!(needed, Some(bans_after));
        }
    }

    // Requirement: every threshold for an event type applies, not only the first.
    #[test]
    fn every_threshold_of_an_event_type_applies() {
        let config = AbuseRegistryConfig {
            thresholds: vec![
                EventThreshold::new(AbuseEventType::BruteForceFailure, 50, 600),
                EventThreshold::new(AbuseEventType::BruteForceFailure, 2, 60),
            ],
            ..make_test_config()
        };
        let event = AbuseEvent::new(
            AbuseEventType::BruteForceFailure,
            test_ip(),
            "Brute force".into(),
            50,
        );
        let registry = AbuseRegistry::new();
        assert_eq!(
            registry.record_event_with_config(&event, &config),
            EventResult::Recorded
        );
        assert_eq!(
            registry.record_event_with_config(&event, &config),
            EventResult::BanTriggered
        );
    }

    #[test]
    fn error_rate_threshold_ignores_non_matching_status_code() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: vec![ErrorRateThresholdConfig::new(3, 60, vec![404])],
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let ip = test_ip();

        // 500 doesn't match the configured 404
        let event = AbuseEvent::with_status_code(
            AbuseEventType::ErrorRate,
            ip,
            "Error rate: 500 responses".into(),
            40,
            500,
        );

        for _ in 0..10 {
            assert_eq!(
                registry.record_event_with_config(&event, &config),
                EventResult::Recorded
            );
        }
        assert!(!is_banned(&registry, ip, &config));
    }

    #[test]
    fn error_rate_threshold_no_status_code_returns_recorded() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: vec![ErrorRateThresholdConfig::new(3, 60, vec![404])],
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let ip = test_ip();

        // Event without status_code
        let event = AbuseEvent::new(
            AbuseEventType::ErrorRate,
            ip,
            "Error rate: no status".into(),
            40,
        );

        for _ in 0..10 {
            assert_eq!(
                registry.record_event_with_config(&event, &config),
                EventResult::Recorded
            );
        }
        assert!(!is_banned(&registry, ip, &config));
    }

    #[test]
    fn error_rate_threshold_multiple_status_codes_count_together() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: vec![ErrorRateThresholdConfig::new(3, 60, vec![404, 403])],
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let ip = test_ip();

        let event_404 = AbuseEvent::with_status_code(
            AbuseEventType::ErrorRate,
            ip,
            "Error rate: 404 responses".into(),
            40,
            404,
        );
        let event_403 = AbuseEvent::with_status_code(
            AbuseEventType::ErrorRate,
            ip,
            "Error rate: 403 responses".into(),
            40,
            403,
        );

        // Mix of 404 and 403 events
        assert_eq!(
            registry.record_event_with_config(&event_404, &config),
            EventResult::Recorded
        );
        assert_eq!(
            registry.record_event_with_config(&event_403, &config),
            EventResult::Recorded
        );
        assert_eq!(
            registry.record_event_with_config(&event_404, &config),
            EventResult::BanTriggered
        );
        assert!(is_banned(&registry, ip, &config));
    }

    #[test]
    fn error_rate_threshold_empty_config_no_ban() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: Vec::new(),
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let ip = test_ip();

        let event = AbuseEvent::with_status_code(
            AbuseEventType::ErrorRate,
            ip,
            "Error rate: 404 responses".into(),
            40,
            404,
        );

        for _ in 0..10 {
            assert_eq!(
                registry.record_event_with_config(&event, &config),
                EventResult::Recorded
            );
        }
        assert!(!is_banned(&registry, ip, &config));
    }

    #[test]
    fn error_rate_threshold_disabled_never_bans() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: vec![ErrorRateThresholdConfig::new(1, 60, vec![404])],
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let ip = test_ip();

        let event = AbuseEvent::with_status_code(
            AbuseEventType::ErrorRate,
            ip,
            "Error rate: 404 responses".into(),
            40,
            404,
        );

        let disabled = context(AbuseProtection::Disabled);
        for _ in 0..10 {
            assert_eq!(
                AbuseRecorder::record_event(&registry, &event, &disabled),
                EventResult::Recorded
            );
        }
        assert!(!AbuseRecorder::is_banned(&registry, ip, &disabled));

        // Control: one matching response bans when protection is enabled.
        let enabled = context(enabled_protection(config));
        assert_eq!(
            AbuseRecorder::record_event(&registry, &event, &enabled),
            EventResult::BanTriggered
        );
    }

    fn ban_test_ip(registry: &AbuseRegistry, config: &AbuseRegistryConfig) {
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Too fast".into(),
            50,
        );
        for _ in 0..3 {
            registry.record_event_with_config(&event, config);
        }
        assert!(is_banned(registry, test_ip(), config));
    }

    #[test]
    fn check_ban_reports_active_ban() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            ..make_test_config()
        };
        let registry = AbuseRegistry::new();
        ban_test_ip(&registry, &config);

        match registry.check_ban(test_ip(), &config) {
            BanCheck::Banned { reason, remaining } => {
                assert_eq!(reason, "Too fast");
                assert!(remaining.as_secs() <= 60);
            }
            other @ (BanCheck::Expired { .. } | BanCheck::Clean) => {
                panic!("expected Banned, got {other:?}")
            }
        }
        // Observing an active ban must not evict it.
        assert!(is_banned(&registry, test_ip(), &config));
        assert_eq!(registry.active_ban_count(), 1);
    }

    #[test]
    fn check_ban_reports_expiry_exactly_once() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 0,
            ..make_test_config()
        };
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Too fast".into(),
            50,
        );
        for _ in 0..3 {
            registry.record_event_with_config(&event, &config);
        }

        // Zero-duration bans are already expired on first observation.
        match registry.check_ban(test_ip(), &config) {
            BanCheck::Expired { reason } => assert_eq!(reason, "Too fast"),
            other @ (BanCheck::Banned { .. } | BanCheck::Clean) => {
                panic!("expected Expired, got {other:?}")
            }
        }
        // The entry was evicted: later observers see a clean map, so an
        // expiry transition can only ever be reported once.
        assert_eq!(registry.check_ban(test_ip(), &config), BanCheck::Clean);
        assert!(!is_banned(&registry, test_ip(), &config));
        assert_eq!(registry.active_ban_count(), 0);
    }

    #[test]
    fn a_huge_ban_duration_bans_without_a_panic() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: u64::MAX,
            ..make_test_config()
        };
        ban_test_ip(&AbuseRegistry::new(), &config);
    }

    // Requirement: expired bans of clients that never return do not pile up,
    // and active bans are never removed.
    #[test]
    fn expired_bans_are_removed_as_new_bans_arrive() {
        let registry = AbuseRegistry::new();
        let ban = |index: u32, duration| {
            registry.insert_ban(
                IpAddr::from(index.to_be_bytes()),
                BanEntry {
                    reason: "Too fast".into(),
                    expires_at: Instant::now() + duration,
                },
            );
        };
        for index in 0..10 {
            ban(index, Duration::from_hours(1));
        }
        for index in 10..20_000 {
            ban(index, Duration::ZERO);
            assert!(registry.bans.len() <= MIN_BANS_TO_SWEEP);
        }
        assert_eq!(
            registry.bans.iter().filter(|ban| ban.is_active()).count(),
            10
        );
        let stored = u64::try_from(registry.bans.len()).unwrap();
        assert!(registry.active_ban_count() <= stored);
    }

    #[test]
    fn active_ban_count_tracks_lifecycle() {
        let config = make_test_config();
        let registry = AbuseRegistry::new();
        assert_eq!(registry.active_ban_count(), 0);

        ban_test_ip(&registry, &config);
        assert_eq!(registry.active_ban_count(), 1);

        // Recording further events while banned is a no-op for the ban
        // set, so the counter must stay exact.
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Too fast".into(),
            50,
        );
        registry.record_event_with_config(&event, &config);
        assert_eq!(registry.active_ban_count(), 1);
    }

    #[test]
    fn check_ban_respects_disabled_and_allowlist() {
        let registry = AbuseRegistry::new();
        ban_test_ip(&registry, &make_test_config());

        let disabled = context(AbuseProtection::Disabled);
        assert!(!AbuseRecorder::is_banned(&registry, test_ip(), &disabled));

        let allowlisted = AbuseRegistryConfig {
            allowlist: vec!["192.168.1.0/24".parse().unwrap()],
            ..make_test_config()
        };
        assert_eq!(registry.check_ban(test_ip(), &allowlisted), BanCheck::Clean);
        // Neither path may evict or report the still-active ban.
        assert_eq!(registry.active_ban_count(), 1);
    }
}
