//! Redis/Valkey distributed token-bucket backend.
//!
//! Implements the same token-bucket semantics as the in-memory backend via
//! an atomic Lua script, so multiple Ferron instances share the same limits.
//! All Redis I/O runs on the secondary Tokio runtime (the `redis` crate
//! requires Tokio); callers on primary `zincio` threads are bridged via the
//! captured handle in `super::runtime`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use redis::aio::ConnectionManager;
use tokio::sync::OnceCell;

use super::RateLimitDecision;
use super::runtime::try_get_secondary_handle;
use crate::config::RedisConfig;

/// Failure of a Redis/Valkey backend operation.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RedisBackendError {
    /// The `rate_limit_backend` block selects Redis without a `url`.
    MissingUrl,
    /// The configured URL does not parse.
    InvalidUrl(redis::RedisError),
    /// Opening the connection failed.
    Connect(redis::RedisError),
    /// Running the token-bucket script failed.
    Script(redis::RedisError),
    /// The operation did not finish within the configured timeout.
    Timeout,
    /// The task running the operation on the secondary runtime failed.
    Join(tokio::task::JoinError),
    /// No Tokio runtime is available to run Redis I/O on.
    NotStarted,
}

impl RedisBackendError {
    /// Whether the server gave no answer in time. The client library has a time limit for
    /// connecting, which can end before the configured timeout.
    pub(crate) fn is_timeout(&self) -> bool {
        match self {
            Self::Timeout => true,
            Self::Connect(error) | Self::Script(error) => error.is_timeout(),
            Self::MissingUrl | Self::InvalidUrl(_) | Self::Join(_) | Self::NotStarted => false,
        }
    }
}

impl std::fmt::Display for RedisBackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingUrl => {
                f.write_str("invalid rate limit backend config: missing `url` for redis backend")
            }
            Self::InvalidUrl(error) => write!(f, "invalid rate limit backend config: {error}"),
            Self::Connect(error) | Self::Script(error) => {
                write!(f, "rate limit backend unavailable: {error}")
            }
            Self::Timeout => f.write_str("rate limit backend unavailable: redis timeout"),
            Self::Join(error) => {
                write!(
                    f,
                    "rate limit backend unavailable: redis task join failed: {error}"
                )
            }
            Self::NotStarted => {
                f.write_str("rate limit backend unavailable: module not yet initialized")
            }
        }
    }
}

impl std::error::Error for RedisBackendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            // RedisError's Display already prints the error its source()
            // returns, so skip that level to print each message once.
            Self::InvalidUrl(error) | Self::Connect(error) | Self::Script(error) => {
                error.source().and_then(std::error::Error::source)
            }
            Self::Join(error) => error.source(),
            Self::MissingUrl | Self::Timeout | Self::NotStarted => None,
        }
    }
}

/// Lua token-bucket emulation. Takes a token from each bucket, or from none.
///
/// `KEYS` = bucket hash keys, `ARGV` = `capacity, refill_per_sec, ttl_ms, instance_time_ms`.
/// Stored hash fields: `tokens` (float), `ts` (ms).
/// Returns `{allowed, retry_after_ms, key, is_instance_time}`, with the position of the key that
/// has to wait longest.
///
/// The time comes from the server, because the clocks of the instances that share a
/// bucket differ. Servers before Redis 5 only let a script write after `TIME` when it
/// calls `replicate_commands`; on newer ones, that call has no effect. Servers before 3.2
/// don't have it, and refuse the writes. There, and if the user may not run `TIME`, the
/// time of the instance is used. It never moves the time of a bucket back, because each
/// switch between two clocks would add tokens otherwise.
const TOKEN_BUCKET_LUA: &str = r"
local capacity = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])
local ttl_ms = tonumber(ARGV[3])

local now_ms = tonumber(ARGV[4])
local is_instance_time = 1
if redis.replicate_commands or redis.REDIS_VERSION_NUM then
  if redis.replicate_commands then redis.replicate_commands() end
  local time = redis.pcall('TIME')
  if not time.err then
    now_ms = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
    is_instance_time = 0
  end
end

local buckets = {}
local times = {}
local retry_after_ms = 0
local exhausted = 0
for i, key in ipairs(KEYS) do
  local data = redis.call('HMGET', key, 'tokens', 'ts')
  local tokens = tonumber(data[1])
  local ts = tonumber(data[2])
  times[i] = now_ms
  if tokens == nil or ts == nil then
    tokens = capacity
  else
    if is_instance_time == 1 then times[i] = math.max(ts, now_ms) end
    local elapsed = math.max(0, times[i] - ts) / 1000.0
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
  redis.call('HSET', key, 'tokens', math.max(0, buckets[i] - used), 'ts', times[i])
  redis.call('PEXPIRE', key, ttl_ms)
end
return {allowed, retry_after_ms, exhausted, is_instance_time}
";

/// The clock of this instance, for a server that doesn't tell the time.
fn unix_time_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or_default()
}

/// Whether the use of the instance clock was logged since the last configuration load.
static IS_CLOCK_LOGGED: AtomicBool = AtomicBool::new(false);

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
pub(crate) async fn check(config: &RedisConfig) -> Result<(), String> {
    IS_CLOCK_LOGGED.store(false, Ordering::Relaxed);
    let backend = RedisBackend::new(
        &config.url,
        config.key_prefix.clone(),
        config.timeout.max(MIN_CHECK_TIMEOUT),
    );
    let (address, result) = match backend {
        Ok(backend) => {
            let address = backend.address();
            let keys = vec!["check".to_string()];
            (
                address,
                RedisBackend::execute(backend, keys, 1, 1.0, 1).await,
            )
        }
        Err(error) => ("an invalid address".to_string(), Err(error)),
    };
    let consequence = if config.fail_open {
        "requests pass without a limit"
    } else {
        "requests are refused"
    };
    result.map(drop).map_err(|error| {
        format!(
            "Rate limits don't work, and {consequence}: the script for them can't run on the Redis server at {address}: {error}. Check that the server is up, and which commands and keys its user may use"
        )
    })
}

/// The token-bucket script with its SHA-1 computed once for the process.
static TOKEN_BUCKET_SCRIPT: std::sync::LazyLock<redis::Script> =
    std::sync::LazyLock::new(|| redis::Script::new(TOKEN_BUCKET_LUA));

/// Distributed backend backed by Redis or Valkey (RESP-compatible).
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RedisBackend {
    client: redis::Client,
    key_prefix: String,
    timeout: Duration,
    connection: Arc<SharedConnection>,
}

/// The connection that all clones of a backend share, so that concurrent calls
/// don't wait for each other and requests don't connect again each time.
///
/// It is opened on the secondary Tokio runtime (see `try_consume`), where
/// `ConnectionManager` can spawn its background task.
#[derive(Default)]
struct SharedConnection {
    /// The cell is replaced as a whole when the connection gives no answers any more.
    manager: Mutex<Arc<OnceCell<ConnectionManager>>>,
    /// Whether a task checks the connection now.
    is_checking: AtomicBool,
}

/// How long a connection may give no answer, after a check timed out, before it is
/// replaced. A server that is only slow answers within this time.
const MAX_SILENCE: Duration = Duration::from_secs(3);

/// Most time for opening a new connection in place of a silent one.
const MAX_RECONNECT_TIME: Duration = Duration::from_secs(5);

/// Waits until the server answers, also with an error.
async fn wait_for_answer(manager: &mut ConnectionManager) -> Result<(), redis::RedisError> {
    match redis::cmd("PING")
        .query_async::<redis::Value>(manager)
        .await
    {
        Err(error) if error.is_io_error() => Err(error),
        Ok(_) | Err(_) => Ok(()),
    }
}

impl RedisBackend {
    /// Create a backend from a Redis/Valkey URL.
    ///
    /// The URL is parsed with `redis::Client::open` and supports
    /// `redis://` and `valkey://` schemes. No connection is
    /// opened until the first request.
    ///
    /// # Errors
    ///
    /// Returns [`RedisBackendError::InvalidUrl`] when the URL cannot be parsed.
    pub(crate) fn new(
        url: &str,
        key_prefix: String,
        timeout: Duration,
    ) -> Result<Self, RedisBackendError> {
        let client = redis::Client::open(url).map_err(RedisBackendError::InvalidUrl)?;
        Ok(Self {
            client,
            key_prefix,
            timeout,
            connection: Arc::default(),
        })
    }

    /// The server without the credentials, for the log.
    fn address(&self) -> String {
        self.client.get_connection_info().addr().to_string()
    }

    async fn connect(&self) -> Result<ConnectionManager, RedisBackendError> {
        // The library would give up on an answer after 500 ms, also when the
        // configured timeout is longer.
        let config = redis::aio::ConnectionManagerConfig::new().set_response_timeout(None);
        self.client
            .get_connection_manager_with_config(config)
            .await
            .map_err(RedisBackendError::Connect)
    }

    /// Replaces the connection if the server gives no answer on it, but does on a new
    /// one. `ConnectionManager` only connects again after an error. When the server or a
    /// firewall goes away without closing the connection, the system reports one after
    /// up to 15 minutes, and every check would time out until then.
    ///
    /// Requests don't wait for this, and only one task does it at a time.
    async fn replace_silent_connection(self) {
        let cell = Arc::clone(&self.connection.manager.lock());
        let is_silent = match cell.get().cloned() {
            // After an error, the manager connects again on its own.
            Some(mut manager) => tokio::time::timeout(MAX_SILENCE, wait_for_answer(&mut manager))
                .await
                .is_err(),
            None => true,
        };
        if is_silent {
            let connect = async {
                let mut manager = self.connect().await?;
                wait_for_answer(&mut manager)
                    .await
                    .map_err(RedisBackendError::Connect)?;
                Ok::<_, RedisBackendError>(manager)
            };
            // If this fails, the next check that times out tries again.
            if let Ok(Ok(manager)) = tokio::time::timeout(MAX_RECONNECT_TIME, connect).await {
                *self.connection.manager.lock() = Arc::new(OnceCell::new_with(Some(manager)));
                ferron_core::log_warn!(
                    "The Redis server at {} gave rate limiting no answer on its connection, so a new one is used",
                    self.address()
                );
            }
        }
        self.connection.is_checking.store(false, Ordering::Release);
    }

    async fn execute(
        backend: Self,
        namespaced_keys: Vec<String>,
        capacity: u64,
        refill_rate: f64,
        ttl_secs: u64,
    ) -> Result<RateLimitDecision, RedisBackendError> {
        let redis_keys: Vec<_> = namespaced_keys
            .iter()
            .map(|key| format!("{}{key}", backend.key_prefix))
            .collect();
        let ttl_ms = i64::try_from(ttl_secs.saturating_mul(1000).max(1000)).unwrap_or(i64::MAX);

        let timeout = backend.timeout;
        let op = async move {
            let cell = Arc::clone(&backend.connection.manager.lock());
            let mut manager = cell.get_or_try_init(|| backend.connect()).await?.clone();
            let invoke_result: Result<(i32, i64, usize, i32), _> = TOKEN_BUCKET_SCRIPT
                .key(redis_keys)
                .arg(i64::try_from(capacity).unwrap_or(i64::MAX))
                .arg(refill_rate)
                .arg(ttl_ms)
                .arg(unix_time_ms())
                .invoke_async(&mut manager)
                .await;
            let (allowed, retry_after_ms, exhausted, is_instance_time) =
                invoke_result.map_err(RedisBackendError::Script)?;
            if is_instance_time == 1 && !IS_CLOCK_LOGGED.swap(true, Ordering::Relaxed) {
                ferron_core::log_warn!(
                    "The Redis server at {} doesn't tell rate limiting the time, so the clock of this instance is used. Allow the `TIME` command for the Redis user. Until then, keep the clocks of all instances in sync",
                    backend.address()
                );
            }
            Ok(if allowed == 1 {
                RateLimitDecision::Allowed
            } else {
                RateLimitDecision::Denied {
                    retry_after_secs: ferron_core::cast::i64_to_f64(retry_after_ms.max(0)) / 1000.0,
                    // Lua counts from one.
                    key_index: exhausted.saturating_sub(1),
                }
            })
        };

        tokio::time::timeout(timeout, op)
            .await
            .map_err(|_elapsed| RedisBackendError::Timeout)?
    }

    /// Takes a token for each key, or none at all.
    pub(crate) async fn try_consume(
        &self,
        keys: Vec<String>,
        capacity: u64,
        refill_rate: f64,
        ttl_secs: u64,
    ) -> Result<RateLimitDecision, RedisBackendError> {
        let backend = self.clone();
        let fut = async move {
            let decision =
                Self::execute(backend.clone(), keys, capacity, refill_rate, ttl_secs).await;
            if decision.as_ref().is_err_and(RedisBackendError::is_timeout)
                && !backend.connection.is_checking.swap(true, Ordering::Acquire)
            {
                tokio::spawn(backend.replace_silent_connection());
            }
            decision
        };

        match try_get_secondary_handle() {
            Some(handle) => handle.spawn(fut).await.map_err(RedisBackendError::Join)?,
            _ => {
                if tokio::runtime::Handle::try_current().is_ok() {
                    fut.await
                } else {
                    Err(RedisBackendError::NotStarted)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::test_redis::{
        TEST_REDIS_URL, closed_port_url, read_command, unique_suffix,
    };

    #[test]
    fn redis_error_message_is_printed_once() {
        let refused =
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "connection refused");
        let error = RedisBackendError::Connect(redis::RedisError::from(refused));
        assert_eq!(
            error.to_string(),
            "rate limit backend unavailable: connection refused"
        );
        assert!(std::error::Error::source(&error).is_none());
    }

    #[tokio::test]
    async fn redis_rejects_invalid_url_at_construction() {
        let err = RedisBackend::new("not a url %%", "p:".into(), Duration::from_millis(200)).err();
        std::assert_matches!(err, Some(RedisBackendError::InvalidUrl(_)));
    }

    #[tokio::test]
    #[ignore = "needs a Redis/Valkey server at TEST_REDIS_URL"]
    async fn redis_token_bucket_burst_then_denies() {
        let backend = RedisBackend::new(
            TEST_REDIS_URL,
            "test:rl:burst:".into(),
            Duration::from_secs(2),
        )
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
    #[ignore = "needs a Redis/Valkey server at TEST_REDIS_URL"]
    async fn redis_refills_over_time() {
        let backend = RedisBackend::new(
            TEST_REDIS_URL,
            "test:rl:refill:".into(),
            Duration::from_secs(2),
        )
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

    // Requirement: the script gets the time of the instance in the same unit as
    // it computes the time of the server.
    #[tokio::test]
    async fn an_instance_sends_its_time_in_milliseconds() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("redis://{}/0", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(reader);
            while let Some(args) = read_command(&mut reader).await {
                if args.first().is_some_and(|name| name == "EVALSHA") {
                    writer
                        .write_all(b"*4\r\n:1\r\n:0\r\n:0\r\n:0\r\n")
                        .await
                        .unwrap();
                    return args;
                }
                writer.write_all(b"+OK\r\n").await.unwrap();
            }
            Vec::new()
        });

        let backend = RedisBackend::new(&url, "p:".into(), Duration::from_secs(5)).unwrap();
        backend
            .try_consume(vec!["k".to_string()], 7, 2.5, 60)
            .await
            .unwrap();
        let args = server.await.unwrap();
        assert_eq!(args[2..7], ["1", "p:k", "7", "2.5", "60000"]);
        let sent: i64 = args[7].parse().unwrap();
        assert!((unix_time_ms() - 60_000..=unix_time_ms()).contains(&sent));
    }

    // Requirement: one slow check does not hold up the others. The server here
    // answers no check before it has got all of them.
    #[tokio::test]
    async fn checks_do_not_wait_for_each_other() {
        use tokio::io::AsyncWriteExt;

        const CHECKS: usize = 4;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("redis://{}/0", listener.local_addr().unwrap());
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
                            .write_all("*4\r\n:1\r\n:0\r\n:0\r\n:0\r\n".repeat(CHECKS).as_bytes())
                            .await
                            .unwrap();
                    }
                } else {
                    writer.write_all(b"+OK\r\n").await.unwrap();
                }
            }
        });

        let backend = RedisBackend::new(&url, "p:".into(), Duration::from_secs(5)).unwrap();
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
    #[ignore = "needs a Redis/Valkey server at TEST_REDIS_URL"]
    async fn redis_refills_by_the_clock_of_the_server() {
        let url = TEST_REDIS_URL;
        let backend = RedisBackend::new(url, String::new(), Duration::from_secs(2)).unwrap();
        let mut connection = redis::Client::open(url)
            .unwrap()
            .get_multiplexed_async_connection()
            .await
            .unwrap();
        let key = format!("test:rl:clock:{}", unique_suffix());
        let (secs, micros): (i64, i64) = redis::cmd("TIME")
            .query_async(&mut connection)
            .await
            .unwrap();
        // One token per 1000 seconds.
        let server_ms = secs * 1000 + micros / 1000;
        for (ts, allowed) in [(server_ms - 1_001_000, true), (server_ms, false)] {
            redis::cmd("HSET")
                .arg(&key)
                .arg(&["tokens", "0", "ts", &ts.to_string()])
                .query_async::<()>(&mut connection)
                .await
                .unwrap();
            let decision = backend
                .try_consume(vec![key.clone()], 1, 0.001, 60)
                .await
                .unwrap();
            assert_eq!(decision == RateLimitDecision::Allowed, allowed, "{ts}");
            let stored: i64 = redis::cmd("HGET")
                .arg(&key)
                .arg("ts")
                .query_async(&mut connection)
                .await
                .unwrap();
            assert!((server_ms..server_ms + 60_000).contains(&stored));
        }
    }

    /// A URL for a new user of the test server who may run all commands but `denied`.
    async fn url_without(
        connection: &mut redis::aio::MultiplexedConnection,
        denied: &str,
    ) -> String {
        let user = format!("ferron-test-{}", unique_suffix());
        redis::cmd("ACL")
            .arg(&["SETUSER", &user, "on", ">secret", "~*", "+@all", denied])
            .query_async::<()>(connection)
            .await
            .unwrap();
        TEST_REDIS_URL.replace("redis://", &format!("redis://{user}:secret@"))
    }

    // Requirement: the limits also hold for a user who may not ask for the time,
    // and the clock of an instance never moves the time of a bucket back.
    #[tokio::test]
    #[ignore = "needs a Redis/Valkey server at TEST_REDIS_URL"]
    async fn limits_hold_without_the_time_command() {
        let mut connection = redis::Client::open(TEST_REDIS_URL)
            .unwrap()
            .get_multiplexed_async_connection()
            .await
            .unwrap();
        let url = url_without(&mut connection, "-time").await;
        let backend = RedisBackend::new(&url, String::new(), Duration::from_secs(2)).unwrap();
        let key = format!("test:rl:notime:{}", unique_suffix());
        for expected in [true, false] {
            let decision = backend.try_consume(vec![key.clone()], 1, 0.001, 60).await;
            assert_eq!(decision.unwrap() == RateLimitDecision::Allowed, expected);
        }

        let ahead = unix_time_ms() + 3_600_000;
        redis::cmd("HSET")
            .arg(&key)
            .arg(&["tokens", "0", "ts", &ahead.to_string()])
            .query_async::<()>(&mut connection)
            .await
            .unwrap();
        backend
            .try_consume(vec![key.clone()], 1, 0.001, 60)
            .await
            .unwrap();
        let stored: i64 = redis::cmd("HGET")
            .arg(&key)
            .arg("ts")
            .query_async(&mut connection)
            .await
            .unwrap();
        assert_eq!(stored, ahead);
        assert!(IS_CLOCK_LOGGED.load(Ordering::Relaxed));
    }

    // Requirement: a user who can't run the script is noticed at startup.
    #[tokio::test]
    #[ignore = "needs a Redis/Valkey server at TEST_REDIS_URL"]
    async fn a_script_that_cannot_run_is_reported_at_startup() {
        let mut connection = redis::Client::open(TEST_REDIS_URL)
            .unwrap()
            .get_multiplexed_async_connection()
            .await
            .unwrap();
        for (denied, works) in [("-time", true), ("-hset", false), ("-evalsha", false)] {
            let config = RedisConfig {
                url: url_without(&mut connection, denied).await,
                key_prefix: "test:rl:check:".to_string(),
                timeout: Duration::from_millis(200),
                fail_open: true,
            };
            match check(&config).await {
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
        let config = RedisConfig {
            url: "redis://127.0.0.1:port".to_string(),
            key_prefix: String::new(),
            timeout: Duration::from_millis(200),
            fail_open: false,
        };
        let message = check(&config).await.unwrap_err();
        assert!(message.contains("requests are refused"), "{message}");
    }

    #[tokio::test]
    async fn redis_unavailable_returns_error() {
        // Nothing listens on the port; the connection manager retries until the timeout.
        let backend = RedisBackend::new(
            &closed_port_url(),
            "test:rl:down:".into(),
            Duration::from_millis(200),
        )
        .unwrap();
        let err = backend
            .try_consume(vec!["any".to_string()], 10, 10.0, 60)
            .await
            .expect_err("expected unavailable");
        std::assert_matches!(err, RedisBackendError::Timeout);
    }
}
