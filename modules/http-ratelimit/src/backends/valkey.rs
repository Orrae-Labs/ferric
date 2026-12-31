//! Distributed token-bucket backend on a Valkey server.
//!
//! Implements the same token-bucket semantics as the in-memory backend via
//! an atomic Lua script, so multiple Ferric instances share the same limits.
//! All I/O runs on the secondary Tokio runtime, where all threads share one
//! connection; callers on primary `zincio` threads are bridged via the
//! captured handle in `super::runtime`.

use std::sync::Arc;
use std::time::Duration;

use super::RateLimitDecision;
use super::runtime::try_get_secondary_handle;
use crate::config::ValkeyConfig;
use crate::valkey::{InvalidUrl, Reply, ScriptClient, Server, TlsFilesError, ValkeyError};

/// Failure of a Valkey backend operation.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ValkeyBackendError {
    /// The `rate_limit_backend` block selects Valkey without a `url`.
    MissingUrl,
    /// The configured URL can't be used.
    InvalidUrl(InvalidUrl),
    /// The settings for TLS can't be used.
    Tls(TlsFilesError),
    /// The token-bucket script did not run.
    Script(ValkeyError),
    /// The operation did not finish within the configured timeout.
    Timeout,
    /// The task running the operation on the secondary runtime failed.
    Join(tokio::task::JoinError),
    /// No Tokio runtime is available to run the I/O on.
    NotStarted,
}

impl ValkeyBackendError {
    /// Whether the server gave no answer in time. An attempt to connect has a time limit
    /// of its own, which can end before the configured timeout.
    pub(crate) const fn is_timeout(&self) -> bool {
        matches!(
            self,
            Self::Timeout | Self::Script(ValkeyError::ConnectTimeout)
        )
    }
}

impl std::fmt::Display for ValkeyBackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingUrl => {
                f.write_str("invalid rate limit backend config: missing `url` for valkey backend")
            }
            Self::InvalidUrl(error) => write!(f, "invalid rate limit backend config: {error}"),
            Self::Tls(error) => write!(f, "invalid rate limit backend config: {error}"),
            Self::Script(error) => write!(f, "rate limit backend unavailable: {error}"),
            Self::Timeout => f.write_str("rate limit backend unavailable: valkey timeout"),
            Self::Join(error) => {
                write!(
                    f,
                    "rate limit backend unavailable: valkey task join failed: {error}"
                )
            }
            Self::NotStarted => {
                f.write_str("rate limit backend unavailable: module not yet initialized")
            }
        }
    }
}

impl std::error::Error for ValkeyBackendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            // `Display` already prints these errors.
            Self::InvalidUrl(error) => error.source(),
            Self::Tls(error) => error.source(),
            Self::Script(error) => error.source(),
            Self::Join(error) => error.source(),
            Self::MissingUrl | Self::Timeout | Self::NotStarted => None,
        }
    }
}

/// Lua token-bucket emulation. Takes a token from each bucket, or from none.
///
/// `KEYS` = bucket hash keys, `ARGV` = `capacity, refill_per_sec, ttl_ms`.
/// Stored hash fields: `tokens` (float), `ts` (ms).
/// Returns `{allowed, retry_after_ms, key}`, with the position of the key that has to
/// wait longest.
///
/// The time comes from the server, because the clocks of the instances that share a
/// bucket differ.
const TOKEN_BUCKET_LUA: &str = r"
local capacity = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])
local ttl_ms = tonumber(ARGV[3])

local time = server.call('TIME')
local now_ms = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)

local buckets = {}
local retry_after_ms = 0
local exhausted = 0
for i, key in ipairs(KEYS) do
  local data = server.call('HMGET', key, 'tokens', 'ts')
  local tokens = tonumber(data[1])
  local ts = tonumber(data[2])
  if tokens == nil or ts == nil then
    tokens = capacity
  else
    local elapsed = math.max(0, now_ms - ts) / 1000.0
    tokens = math.min(capacity, tokens + elapsed * refill_rate)
  end
  -- A sum of refills can be just below the exact value. Without a tolerance, a
  -- client that waited for the reported time would be refused again.
  if tokens < 1 - 1e-6 then
    local wait_ms = ttl_ms
    if refill_rate > 0 then
      wait_ms = math.ceil((1 - tokens) / refill_rate * 1000)
    end
    if exhausted == 0 or wait_ms > retry_after_ms then
      retry_after_ms = wait_ms
      exhausted = i
    end
  end
  buckets[i] = tokens
end

local allowed = 0
local used = 0
if exhausted == 0 then
  allowed = 1
  used = 1
end
for i, key in ipairs(KEYS) do
  server.call('HSET', key, 'tokens', math.max(0, buckets[i] - used), 'ts', now_ms)
  server.call('PEXPIRE', key, ttl_ms)
end
return {allowed, retry_after_ms, exhausted}
";

/// Least time for the check at startup, which includes the connection setup.
const MIN_CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// Runs the script once. With `fail_open`, a server that refuses it would
/// otherwise only show up as missing limits.
///
/// # Errors
///
/// Returns a message for the log if the script can't run.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn check(backend: &ValkeyBackend) -> Result<(), String> {
    let timeout = backend.timeout.max(MIN_CHECK_TIMEOUT);
    let result = backend
        .execute(timeout, &["check".to_string()], 1, 1.0, 1)
        .await;
    let consequence = if backend.fail_open {
        "requests pass without a limit"
    } else {
        "requests are refused"
    };
    let address = backend.client.address();
    result.map(drop).map_err(|error| {
        format!(
            "Rate limits don't work, and {consequence}: the script for them can't run on the Valkey server at {address}: {error}. Check that the server is up, and which commands and keys its user may use"
        )
    })
}

/// Distributed backend on a Valkey server. The clones share a connection, so that
/// concurrent calls don't wait for each other and requests don't connect again each time.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ValkeyBackend {
    client: Arc<ScriptClient>,
    key_prefix: String,
    timeout: Duration,
    fail_open: bool,
}

impl ValkeyBackend {
    /// Reads the files for TLS, but opens no connection until the first request.
    ///
    /// # Errors
    ///
    /// Returns an error if the URL or one of the files can't be used.
    pub(crate) fn new(config: &ValkeyConfig) -> Result<Self, ValkeyBackendError> {
        if config.url.is_empty() {
            return Err(ValkeyBackendError::MissingUrl);
        }
        let server = Server::from_url(&config.url).map_err(ValkeyBackendError::InvalidUrl)?;
        let client = ScriptClient::new(server, &config.tls, TOKEN_BUCKET_LUA)
            .map_err(ValkeyBackendError::Tls)?;
        Ok(Self {
            client: Arc::new(client),
            key_prefix: config.key_prefix.clone(),
            timeout: config.timeout,
            fail_open: config.fail_open,
        })
    }

    /// Whether the connections of both use the same certificates.
    pub(crate) fn has_same_tls(&self, other: &Self) -> bool {
        self.client.tls() == other.client.tls()
    }

    async fn execute(
        &self,
        timeout: Duration,
        namespaced_keys: &[String],
        capacity: u64,
        refill_rate: f64,
        ttl_secs: u64,
    ) -> Result<RateLimitDecision, ValkeyBackendError> {
        let keys: Vec<_> = namespaced_keys
            .iter()
            .map(|key| format!("{}{key}", self.key_prefix))
            .collect();
        let ttl_ms = i64::try_from(ttl_secs.saturating_mul(1000).max(1000)).unwrap_or(i64::MAX);
        let args = [
            capacity.to_string(),
            refill_rate.to_string(),
            ttl_ms.to_string(),
        ];
        let reply = tokio::time::timeout(timeout, self.client.run(&keys, &args))
            .await
            .map_err(|_elapsed| ValkeyBackendError::Timeout)?
            .map_err(ValkeyBackendError::Script)?;
        decision(&reply).ok_or(ValkeyBackendError::Script(ValkeyError::UnexpectedReply))
    }

    /// Takes a token for each key, or none at all.
    pub(crate) async fn try_consume(
        &self,
        keys: Vec<String>,
        capacity: u64,
        refill_rate: f64,
        ttl_secs: u64,
    ) -> Result<RateLimitDecision, ValkeyBackendError> {
        let backend = self.clone();
        let fut = async move {
            let decision = backend
                .execute(backend.timeout, &keys, capacity, refill_rate, ttl_secs)
                .await;
            if decision.as_ref().is_err_and(ValkeyBackendError::is_timeout) {
                backend.client.check_connection();
            }
            decision
        };

        match try_get_secondary_handle() {
            Some(handle) => handle.spawn(fut).await.map_err(ValkeyBackendError::Join)?,
            None if tokio::runtime::Handle::try_current().is_ok() => fut.await,
            None => Err(ValkeyBackendError::NotStarted),
        }
    }
}

/// The answer of the script, or `None` if it is another one.
fn decision(reply: &Reply) -> Option<RateLimitDecision> {
    let Reply::Array(items) = reply else {
        return None;
    };
    let [
        Reply::Integer(allowed),
        Reply::Integer(retry_after_ms),
        Reply::Integer(exhausted),
    ] = items.as_slice()
    else {
        return None;
    };
    Some(if *allowed == 1 {
        RateLimitDecision::Allowed
    } else {
        RateLimitDecision::Denied {
            retry_after_secs: ferric_core::cast::i64_to_f64((*retry_after_ms).max(0)) / 1000.0,
            // Lua counts from one.
            key_index: usize::try_from(*exhausted).ok()?.saturating_sub(1),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_valkey::{
        ALLOWED, SCRIPT_HASH, TEST_VALKEY_URL, answer_setup, call, closed_port_url, config,
        read_command, unique_suffix,
    };

    #[test]
    fn valkey_error_message_is_printed_once() {
        let refused =
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "connection refused");
        let error = ValkeyBackendError::Script(ValkeyError::Connect(Arc::new(refused)));
        assert_eq!(
            error.to_string(),
            "rate limit backend unavailable: connection refused"
        );
        assert!(std::error::Error::source(&error).is_none());
    }

    #[tokio::test]
    async fn valkey_rejects_invalid_url_at_construction() {
        let err =
            ValkeyBackend::new(&config("not a url %%", "p:", Duration::from_millis(200))).err();
        std::assert_matches!(err, Some(ValkeyBackendError::InvalidUrl(_)));
    }

    #[tokio::test]
    #[ignore = "needs a Valkey server at TEST_VALKEY_URL"]
    async fn valkey_token_bucket_burst_then_denies() {
        let backend = ValkeyBackend::new(&config(
            TEST_VALKEY_URL,
            "test:rl:burst:",
            Duration::from_secs(2),
        ))
        .unwrap();
        let key = format!("k1:{}", unique_suffix());
        // capacity 3, refill 10/sec
        for _ in 0..3 {
            let d = backend
                .try_consume(vec![key.clone()], 3, 10.0, 60)
                .await
                .unwrap();
            assert_eq!(d, RateLimitDecision::Allowed);
        }
        let denied = backend
            .try_consume(vec![key.clone()], 3, 10.0, 60)
            .await
            .unwrap();
        std::assert_matches!(
            denied,
            RateLimitDecision::Denied { retry_after_secs, .. } if retry_after_secs > 0.0
        );
    }

    #[tokio::test]
    #[ignore = "needs a Valkey server at TEST_VALKEY_URL"]
    async fn valkey_refills_over_time() {
        let backend = ValkeyBackend::new(&config(
            TEST_VALKEY_URL,
            "test:rl:refill:",
            Duration::from_secs(2),
        ))
        .unwrap();
        let key = format!("k2:{}", unique_suffix());
        // capacity 2, refill 20/sec => ~1 token per 50ms
        assert_eq!(
            backend
                .try_consume(vec![key.clone()], 2, 20.0, 60)
                .await
                .unwrap(),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            backend
                .try_consume(vec![key.clone()], 2, 20.0, 60)
                .await
                .unwrap(),
            RateLimitDecision::Allowed
        );
        std::assert_matches!(
            backend
                .try_consume(vec![key.clone()], 2, 20.0, 60)
                .await
                .unwrap(),
            RateLimitDecision::Denied { .. }
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            backend
                .try_consume(vec![key.clone()], 2, 20.0, 60)
                .await
                .unwrap(),
            RateLimitDecision::Allowed
        );
    }

    #[tokio::test]
    async fn the_script_gets_the_keys_and_the_rule() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(reader);
            let mut commands = Vec::new();
            while let Some(args) = read_command(&mut reader).await {
                let is_script = args[0] == "EVALSHA";
                let answer = if is_script {
                    ALLOWED.to_string()
                } else {
                    answer_setup(&args)
                };
                commands.push(args);
                writer.write_all(answer.as_bytes()).await.unwrap();
                if is_script {
                    break;
                }
            }
            commands
        });

        let url = format!("valkey://user:secret@{address}/2");
        let backend = ValkeyBackend::new(&config(&url, "p:", Duration::from_secs(5))).unwrap();
        backend
            .try_consume(vec!["k".to_string(), "l".to_string()], 7, 2.5, 60)
            .await
            .unwrap();
        assert_eq!(
            server.await.unwrap(),
            [
                &["AUTH", "user", "secret"][..],
                &["SELECT", "2"],
                &["SCRIPT", "LOAD", TOKEN_BUCKET_LUA],
                &[
                    "EVALSHA",
                    SCRIPT_HASH,
                    "2",
                    "p:k",
                    "p:l",
                    "7",
                    "2.5",
                    "60000"
                ],
            ]
        );
    }

    // Requirement: one slow check does not hold up the others. The server here
    // answers no check before it has got all of them.
    #[tokio::test]
    async fn checks_do_not_wait_for_each_other() {
        use tokio::io::AsyncWriteExt;

        const CHECKS: usize = 4;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("valkey://{}/0", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(reader);
            let mut checks = 0;
            while let Some(args) = read_command(&mut reader).await {
                if args.first().is_some_and(|name| name == "EVALSHA") {
                    checks += 1;
                    if checks == CHECKS {
                        writer
                            .write_all(ALLOWED.repeat(CHECKS).as_bytes())
                            .await
                            .unwrap();
                    }
                } else {
                    let answer = answer_setup(&args);
                    writer.write_all(answer.as_bytes()).await.unwrap();
                }
            }
        });

        let backend = ValkeyBackend::new(&config(&url, "p:", Duration::from_secs(5))).unwrap();
        let checks: Vec<_> = (0..CHECKS)
            .map(|index| {
                let backend = backend.clone();
                tokio::spawn(async move {
                    backend
                        .try_consume(vec![format!("k{index}")], 1, 1.0, 60)
                        .await
                })
            })
            .collect();
        for check in checks {
            std::assert_matches!(check.await.unwrap(), Ok(RateLimitDecision::Allowed));
        }
        server.abort();
    }

    // Requirement: a bucket refills with the time that passed for the server.
    #[tokio::test]
    #[ignore = "needs a Valkey server at TEST_VALKEY_URL"]
    async fn valkey_refills_by_the_clock_of_the_server() {
        let backend =
            ValkeyBackend::new(&config(TEST_VALKEY_URL, "", Duration::from_secs(2))).unwrap();
        let key = format!("test:rl:clock:{}", unique_suffix());
        let Reply::Array(time) = call(&["TIME"]).await else {
            panic!("no time");
        };
        let [Reply::Bulk(secs), Reply::Bulk(_)] = time.as_slice() else {
            panic!("no time: {time:?}");
        };
        let server_ms = str::from_utf8(secs).unwrap().parse::<i64>().unwrap() * 1000;
        // One token per 1000 seconds.
        for (ts, allowed) in [(server_ms - 1_001_000, true), (server_ms, false)] {
            call(&["HSET", &key, "tokens", "0", "ts", &ts.to_string()]).await;
            let decision = backend
                .try_consume(vec![key.clone()], 1, 0.001, 60)
                .await
                .unwrap();
            assert_eq!(decision == RateLimitDecision::Allowed, allowed, "{ts}");
            let Reply::Bulk(stored) = call(&["HGET", &key, "ts"]).await else {
                panic!("no time stored");
            };
            let stored = str::from_utf8(&stored).unwrap().parse::<i64>().unwrap();
            assert!((server_ms..server_ms + 60_000).contains(&stored));
        }
    }

    // Requirement: the limits go on after the server forgot its scripts.
    #[tokio::test]
    #[ignore = "needs a Valkey server at TEST_VALKEY_URL"]
    async fn a_removed_script_is_loaded_again() {
        let backend =
            ValkeyBackend::new(&config(TEST_VALKEY_URL, "", Duration::from_secs(2))).unwrap();
        let key = format!("test:rl:flush:{}", unique_suffix());
        for allowed in [true, false] {
            let decision = backend.try_consume(vec![key.clone()], 1, 0.001, 60).await;
            assert_eq!(decision.unwrap() == RateLimitDecision::Allowed, allowed);
            call(&["SCRIPT", "FLUSH"]).await;
        }
    }

    // Requirement: a user who can't run the script is noticed at startup.
    #[tokio::test]
    #[ignore = "needs a Valkey server at TEST_VALKEY_URL"]
    async fn a_script_that_cannot_run_is_reported_at_startup() {
        for (denied, works) in [
            ("-ping", true),
            ("-time", false),
            ("-hset", false),
            ("-evalsha", false),
        ] {
            // A user who may run all commands but `denied`.
            let user = format!("ferric-test-{}", unique_suffix());
            call(&[
                "ACL", "SETUSER", &user, "on", ">secret", "~*", "+@all", denied,
            ])
            .await;
            let url = TEST_VALKEY_URL.replace("valkey://", &format!("valkey://{user}:secret@"));
            let config = config(&url, "test:rl:check:", Duration::from_millis(200));
            match check(&ValkeyBackend::new(&config).unwrap()).await {
                Ok(()) => assert!(works, "{denied}"),
                Err(message) => {
                    assert!(!works, "{denied}: {message}");
                    assert!(message.contains("Rate limits don't work"), "{message}");
                    assert!(message.contains("127.0.0.1:6379"), "{message}");
                    assert!(!message.contains("secret"), "{message}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_server_that_cannot_be_used_is_reported_at_startup() {
        let mut config = config(&closed_port_url(), "", Duration::from_millis(200));
        config.fail_open = false;
        let message = check(&ValkeyBackend::new(&config).unwrap())
            .await
            .unwrap_err();
        assert!(message.contains("requests are refused"), "{message}");
    }

    // Requirement: a request does not wait for a server that is down.
    #[tokio::test]
    async fn valkey_unavailable_returns_error() {
        let backend = ValkeyBackend::new(&config(
            &closed_port_url(),
            "test:rl:down:",
            Duration::from_secs(60),
        ))
        .unwrap();
        for _ in 0..2 {
            let err = backend
                .try_consume(vec!["any".to_string()], 10, 10.0, 60)
                .await
                .expect_err("expected unavailable");
            std::assert_matches!(err, ValkeyBackendError::Script(ValkeyError::Connect(_)));
        }
    }
}
