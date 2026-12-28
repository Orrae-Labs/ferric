//! Redis/Valkey distributed token-bucket backend.
//!
//! Implements the same token-bucket semantics as the in-memory backend via
//! an atomic Lua script, so multiple Ferron instances share the same limits.
//! All Redis I/O runs on the secondary Tokio runtime (the `redis` crate
//! requires Tokio); callers on primary `zincio` threads are bridged via the
//! captured handle in `super::runtime`.

use std::time::Duration;

use super::RateLimitDecision;
use super::runtime::try_get_secondary_handle;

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
/// `KEYS` = bucket hash keys, `ARGV` = `capacity, refill_per_sec, ttl_ms`.
/// Stored hash fields: `tokens` (float), `ts` (ms).
/// Returns `{allowed, retry_after_ms, key}`, with the position of the key that has to wait longest.
///
/// The time comes from the server, because the clocks of the instances that share a
/// bucket differ. Servers before Redis 5 only let a script write after `TIME` when it
/// calls `replicate_commands`; on newer ones, that call has no effect.
const TOKEN_BUCKET_LUA: &str = r"
local capacity = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])
local ttl_ms = tonumber(ARGV[3])

if redis.replicate_commands then redis.replicate_commands() end
local time = redis.call('TIME')
local now_ms = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)

local buckets = {}
local retry_after_ms = 0
local exhausted = 0
for i, key in ipairs(KEYS) do
  local data = redis.call('HMGET', key, 'tokens', 'ts')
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
  redis.call('HSET', key, 'tokens', math.max(0, buckets[i] - used), 'ts', now_ms)
  redis.call('PEXPIRE', key, ttl_ms)
end
return {allowed, retry_after_ms, exhausted}
";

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
    /// Lazily-initialized shared connection manager. Each call uses a clone of it,
    /// so that concurrent calls share the connection without waiting for each other.
    ///
    /// Clones share the same cell via `Arc`, so all backend instances built
    /// from one config reuse a single auto-reconnecting connection instead of
    /// handshaking per request. Initialization runs on the secondary Tokio
    /// runtime (see `try_consume`), where `ConnectionManager` can spawn its
    /// background task.
    manager: std::sync::Arc<tokio::sync::OnceCell<redis::aio::ConnectionManager>>,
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
            manager: std::sync::Arc::new(tokio::sync::OnceCell::new()),
        })
    }

    /// The same backend, on the same connection, with another timeout.
    pub(crate) fn with_timeout(&self, timeout: Duration) -> Self {
        Self {
            timeout,
            ..self.clone()
        }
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

        let op = async move {
            let mut manager = backend
                .manager
                .get_or_try_init(|| async {
                    backend
                        .client
                        .get_connection_manager()
                        .await
                        .map_err(RedisBackendError::Connect)
                })
                .await?
                .clone();
            let invoke_result: Result<(i32, i64, usize), _> = TOKEN_BUCKET_SCRIPT
                .key(redis_keys)
                .arg(i64::try_from(capacity).unwrap_or(i64::MAX))
                .arg(refill_rate)
                .arg(ttl_ms)
                .invoke_async(&mut manager)
                .await;
            let (allowed, retry_after_ms, exhausted) =
                invoke_result.map_err(RedisBackendError::Script)?;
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

        tokio::time::timeout(backend.timeout, op)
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
        let fut = Self::execute(self.clone(), keys, capacity, refill_rate, ttl_secs);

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
    use crate::backends::test_redis::{TEST_REDIS_URL, closed_port_url, unique_suffix};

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

    /// Reads one command (an array of bulk strings) and returns its arguments.
    async fn read_command(
        reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    ) -> Option<Vec<String>> {
        use tokio::io::AsyncBufReadExt;

        let mut lines = reader.lines();
        let count: usize = lines
            .next_line()
            .await
            .ok()??
            .strip_prefix('*')?
            .parse()
            .ok()?;
        let mut args = Vec::new();
        for _ in 0..count {
            lines.next_line().await.ok()??;
            args.push(lines.next_line().await.ok()??);
        }
        Some(args)
    }

    // Requirement: the clocks of the instances have no influence on a bucket.
    // Where they differ, each switch between instances would add tokens.
    #[tokio::test]
    async fn an_instance_does_not_send_its_time() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("redis://{}/0", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(reader);
            while let Some(args) = read_command(&mut reader).await {
                if args.first().is_some_and(|name| name == "EVALSHA") {
                    writer.write_all(b"*3\r\n:1\r\n:0\r\n:0\r\n").await.unwrap();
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
        assert_eq!(args[2..], ["1", "p:k", "7", "2.5", "60000"]);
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
                            .write_all("*3\r\n:1\r\n:0\r\n:0\r\n".repeat(CHECKS).as_bytes())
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
