//! Limits and bookkeeping for on-demand certificate requests.
//!
//! Any client can name any hostname in a TLS handshake, so everything here is
//! bounded, except for the hostnames that were accepted.

use ferric_core::config::validator::{ConfigurationValidationError, entry_span};
use ferric_core::config::{
    SecretError, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
};
use std::collections::{HashSet, VecDeque};
use std::hash::Hash;
use std::sync::Arc;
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
    state: Arc<Mutex<State<K>>>,
}

struct State<K> {
    claimed_or_accepted: HashSet<K>,
    refused: Refusals<K>,
}

/// The refused requests. Both collections hold the same ones, so that neither a
/// lookup nor the removal of expired refusals scans all of them.
struct Refusals<K> {
    requests: HashSet<K>,
    oldest_first: VecDeque<(Instant, K)>,
}

impl<K: Eq + Hash + Clone> Refusals<K> {
    fn new() -> Self {
        Self {
            requests: HashSet::new(),
            oldest_first: VecDeque::new(),
        }
    }

    fn forget_expired(&mut self, now: Instant) {
        while let Some((_, request)) = self
            .oldest_first
            .pop_front_if(|(refused_at, _)| !is_recent(now, *refused_at))
        {
            self.requests.remove(&request);
        }
    }

    /// Records the refusal unless [`MAX_REFUSALS`] are held.
    fn insert(&mut self, request: K, now: Instant) {
        if self.requests.len() < MAX_REFUSALS && self.requests.insert(request.clone()) {
            self.oldest_first.push_back((now, request));
        }
    }
}

impl<K: Eq + Hash + Clone> RequestLog<K> {
    /// Creates a log in which the requests in `accepted` are already handled.
    pub fn new(accepted: impl IntoIterator<Item = K>) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                claimed_or_accepted: accepted.into_iter().collect(),
                refused: Refusals::new(),
            })),
        }
    }

    /// Returns a claim when the caller should handle `request` now, and `None`
    /// when it is in progress, was accepted, or was refused a moment ago.
    pub fn begin(&self, request: &K) -> Option<Claim<K>> {
        self.begin_at(request, Instant::now())
    }

    fn begin_at(&self, request: &K, now: Instant) -> Option<Claim<K>> {
        let mut state = self.state.lock();
        state.refused.forget_expired(now);
        if state.refused.requests.contains(request) {
            return None;
        }
        state
            .claimed_or_accepted
            .insert(request.clone())
            .then(|| Claim {
                state: Arc::clone(&self.state),
                request: Some(request.clone()),
            })
    }
}

/// The right to handle one request. A claim that is dropped before
/// [`Self::accept`], also by a panic or a cancelled task, counts as a refusal:
/// the request can be tried again after a minute.
#[must_use = "dropping the claim refuses the request"]
pub struct Claim<K: Eq + Hash + Clone> {
    state: Arc<Mutex<State<K>>>,
    /// `None` once the request is accepted.
    request: Option<K>,
}

impl<K: Eq + Hash + Clone> Claim<K> {
    /// Records that the request needs no new attempt.
    pub fn accept(mut self) {
        self.request = None;
    }
}

impl<K: Eq + Hash + Clone> Drop for Claim<K> {
    fn drop(&mut self) {
        if let Some(request) = self.request.take() {
            self.state.lock().refuse_at(request, Instant::now());
        }
    }
}

impl<K: Eq + Hash + Clone> State<K> {
    fn refuse_at(&mut self, request: K, now: Instant) {
        self.claimed_or_accepted.remove(&request);
        self.refused.forget_expired(now);
        self.refused.insert(request, now);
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
        .and_then(|entries| entries.last())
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
            .and_then(|entries| entries.last())
            .and_then(entry_span);
        ConfigurationValidationError::from(format!("Invalid `on_demand_ask` - {error}"))
            .with_span(span)
    })
}

#[cfg(test)]
mod tests {
    use ferric_core::config::ServerConfigurationValue;

    use super::*;

    #[test]
    fn an_accepted_request_is_handled_once() {
        let log = RequestLog::new(["known"]);
        assert!(log.begin(&"known").is_none());
        let claim = log.begin(&"new").unwrap();
        assert!(log.begin(&"new").is_none());
        claim.accept();
        let later = Instant::now() + REFUSAL_LIFETIME;
        assert!(log.begin_at(&"new", later).is_none());
    }

    #[test]
    fn a_refused_request_can_be_tried_again_later() {
        let log = RequestLog::new([]);
        drop(log.begin(&"name").unwrap());
        assert!(log.begin(&"name").is_none());
        let later = Instant::now() + REFUSAL_LIFETIME;
        assert!(log.begin_at(&"name", later).is_some());
    }

    // Requirement: a handler that panics or is cancelled does not keep its
    // hostname without a certificate forever.
    #[tokio::test]
    async fn a_handler_that_does_not_finish_gives_its_request_back() {
        let log = RequestLog::new([]);
        let claim = log.begin(&"panics").unwrap();
        let handler = tokio::spawn(async move {
            let _claim = claim;
            std::panic::resume_unwind(Box::new("handler failed"));
        });
        assert!(handler.await.unwrap_err().is_panic());

        let claim = log.begin(&"cancelled").unwrap();
        let handler = tokio::spawn(async move {
            let _claim = claim;
            std::future::pending::<()>().await;
        });
        handler.abort();
        assert!(handler.await.unwrap_err().is_cancelled());

        let later = Instant::now() + REFUSAL_LIFETIME;
        for name in ["panics", "cancelled"] {
            assert!(log.begin_at(&name, later).is_some(), "{name}");
        }
    }

    // Requirement: hostnames that clients make up do not grow the log without
    // bound, and expired refusals make room for new ones.
    #[test]
    fn refusals_are_bounded() {
        let log = RequestLog::new([]);
        for name in 0..MAX_REFUSALS * 2 {
            drop(log.begin(&name).unwrap());
        }
        let mut state = log.state.lock();
        assert_eq!(state.refused.requests.len(), MAX_REFUSALS);
        assert_eq!(state.refused.oldest_first.len(), MAX_REFUSALS);
        assert_eq!(state.claimed_or_accepted.len(), 0);

        state.refuse_at(0, Instant::now() + REFUSAL_LIFETIME);
        assert_eq!(state.refused.requests.len(), 1);
        assert_eq!(state.refused.oldest_first.len(), 1);
    }

    // Requirement: a refusal ends after its own lifetime, not with the others.
    #[test]
    fn refusals_expire_one_by_one() {
        let log = RequestLog::new([]);
        let first = Instant::now();
        let second = first + REFUSAL_LIFETIME / 2;
        {
            let mut state = log.state.lock();
            state.refuse_at("first", first);
            state.refuse_at("second", second);
        }
        let first_expired = first + REFUSAL_LIFETIME;
        assert!(log.begin_at(&"second", first_expired).is_none());
        log.begin_at(&"first", first_expired).unwrap().accept();
        let second_expired = second + REFUSAL_LIFETIME;
        assert!(log.begin_at(&"second", second_expired).is_some());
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
