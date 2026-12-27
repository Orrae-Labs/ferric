//! Limits and bookkeeping for on-demand certificate requests.
//!
//! Any client can name any hostname in a TLS handshake, so everything here is
//! bounded, except for the hostnames that were accepted.

use ferron_core::config::validator::{ConfigurationValidationError, entry_span};
use ferron_core::config::{
    SecretError, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
};
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

/// How many requests can wait. Further ones are dropped, and the next
/// handshake for the hostname asks again.
pub const REQUEST_QUEUE_LEN: usize = 1024;

/// How many requests are handled at once, so that a slow endpoint does not
/// hold up the others.
pub const MAX_CONCURRENT_REQUESTS: usize = 16;

/// How long an approval endpoint can take to answer.
pub const ASK_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a refused or failed request is not tried again.
const REFUSAL_LIFETIME: Duration = Duration::from_mins(1);

/// How many refusals are remembered. Past this, a refused hostname can be
/// asked about again right away.
const MAX_REFUSALS: usize = 4096;

/// Remembers which on-demand requests need no new attempt.
pub struct RequestLog<K> {
    state: Mutex<State<K>>,
}

struct State<K> {
    /// Requests that are in progress or were accepted.
    accepted: HashSet<K>,
    /// Refused requests, with the time of the refusal.
    refused: HashMap<K, Instant>,
}

impl<K: Eq + Hash + Clone> RequestLog<K> {
    /// Creates a log in which the requests in `accepted` are already handled.
    pub fn new(accepted: impl IntoIterator<Item = K>) -> Self {
        Self {
            state: Mutex::new(State {
                accepted: accepted.into_iter().collect(),
                refused: HashMap::new(),
            }),
        }
    }

    /// Returns `true` when the caller should handle `request` now. It then
    /// counts as accepted until [`Self::refuse`] is called.
    pub fn begin(&self, request: &K) -> bool {
        self.begin_at(request, Instant::now())
    }

    fn begin_at(&self, request: &K, now: Instant) -> bool {
        let mut state = self.state.lock();
        if state
            .refused
            .get(request)
            .is_some_and(|&refused_at| is_recent(now, refused_at))
        {
            return false;
        }
        state.refused.remove(request);
        state.accepted.insert(request.clone())
    }

    /// Records that `request` was refused or failed. It can be tried again
    /// after a minute.
    pub fn refuse(&self, request: &K) {
        self.refuse_at(request, Instant::now());
    }

    fn refuse_at(&self, request: &K, now: Instant) {
        let mut state = self.state.lock();
        state.accepted.remove(request);
        if state.refused.len() >= MAX_REFUSALS {
            state
                .refused
                .retain(|_, refused_at| is_recent(now, *refused_at));
        }
        if state.refused.len() < MAX_REFUSALS {
            state.refused.insert(request.clone(), now);
        }
    }
}

fn is_recent(now: Instant, refused_at: Instant) -> bool {
    now.saturating_duration_since(refused_at) < REFUSAL_LIFETIME
}

/// The approval endpoint of a `tls` block, or `None` when the block has no
/// `on_demand_ask`. Without an endpoint every hostname is approved, so a
/// directive without a usable value must not count as absent.
///
/// # Errors
///
/// Returns an error when the value is missing, blank, not a string, or holds a
/// variable without a value.
pub fn ask_url(config: &ServerConfigurationBlock) -> Result<Option<String>, SecretError> {
    config
        .directives
        .get("on_demand_ask")
        .and_then(|entries| entries.first())
        .map(ServerConfigurationDirectiveEntry::get_secret)
        .transpose()
}

/// Checks `on_demand_ask` for a configuration validator.
///
/// # Errors
///
/// Returns an error that names the directive when [`ask_url`] does.
pub fn validate_ask_url(
    config: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    ask_url(config).map(drop).map_err(|error| {
        let span = config
            .directives
            .get("on_demand_ask")
            .and_then(|entries| entries.first())
            .and_then(entry_span);
        ConfigurationValidationError::from(format!("Invalid `on_demand_ask` - {error}"))
            .with_span(span)
    })
}

#[cfg(test)]
mod tests {
    use ferron_core::config::ServerConfigurationValue;

    use super::*;

    #[test]
    fn an_accepted_request_is_handled_once() {
        let log = RequestLog::new(["known"]);
        assert!(!log.begin(&"known"));
        assert!(log.begin(&"new"));
        assert!(!log.begin(&"new"));
    }

    #[test]
    fn a_refused_request_can_be_tried_again_later() {
        let log = RequestLog::new([]);
        let now = Instant::now();
        assert!(log.begin_at(&"name", now));
        log.refuse_at(&"name", now);
        assert!(!log.begin_at(&"name", now));
        assert!(log.begin_at(&"name", now + REFUSAL_LIFETIME));
    }

    // Requirement: hostnames that clients make up do not grow the log without
    // bound, and expired refusals make room for new ones.
    #[test]
    fn refusals_are_bounded() {
        let log = RequestLog::new([]);
        let now = Instant::now();
        for name in 0..MAX_REFUSALS * 2 {
            assert!(log.begin_at(&name, now));
            log.refuse_at(&name, now);
        }
        assert_eq!(log.state.lock().refused.len(), MAX_REFUSALS);
        assert_eq!(log.state.lock().accepted.len(), 0);

        log.refuse_at(&0, now + REFUSAL_LIFETIME);
        assert_eq!(log.state.lock().refused.len(), 1);
    }

    // Requirement: a directive whose value is missing is an error, as the
    // absence of an endpoint approves every hostname.
    #[test]
    fn an_ask_endpoint_without_a_value_is_an_error() {
        let config = |args: Vec<ServerConfigurationValue>| ServerConfigurationBlock {
            directives: std::sync::Arc::new(
                std::iter::once((
                    "on_demand_ask".to_string(),
                    vec![ServerConfigurationDirectiveEntry {
                        args,
                        ..ServerConfigurationDirectiveEntry::default()
                    }],
                ))
                .collect(),
            ),
            ..ServerConfigurationBlock::default()
        };
        let text = |value: &str| vec![ServerConfigurationValue::String(value.to_string(), None)];

        let absent = ServerConfigurationBlock::default();
        assert_eq!(ask_url(&absent), Ok(None));
        assert!(validate_ask_url(&absent).is_ok());
        let url = "https://ask.example.com";
        assert_eq!(ask_url(&config(text(url))), Ok(Some(url.to_string())));

        for args in [vec![], text(""), text("  ")] {
            let config = config(args);
            assert_eq!(ask_url(&config), Err(SecretError::Blank));
            let error = validate_ask_url(&config).unwrap_err().to_string();
            assert!(error.contains("`on_demand_ask`"), "{error}");
        }
    }
}
