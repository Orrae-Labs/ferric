use super::*;
use crate::loader::HttpRateLimitModuleLoader;
use crate::test_valkey::{TEST_VALKEY_URL, closed_port_url, slow_server, unique_suffix};
use bytes::Bytes;
use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use ferric_core::loader::ModuleLoader;
use ferric_http::HttpRequest;
use ferric_observability::CompositeEventSink;
use http::Request;
use http_body_util::{BodyExt, Empty};
use rustc_hash::FxHashMap;
use std::sync::atomic::Ordering;

fn make_test_context(remote_address: &str, config: Option<LayeredConfiguration>) -> HttpContext {
    let req: HttpRequest = Request::builder()
        .uri("/path")
        .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
        .unwrap();

    let mut ctx = HttpContext::default();
    ctx.req = Some(req);
    ctx.events = CompositeEventSink::new(Vec::new());
    ctx.configuration = config.unwrap_or_default();
    ctx.encrypted = false;
    ctx.local_address = Some("0.0.0.0:80".parse().unwrap());
    ctx.remote_address = Some(remote_address.parse().unwrap());
    ctx
}

fn make_rate_limit_config(rate: u64, burst: u64) -> LayeredConfiguration {
    make_config_with_backend(rate, burst, false, None)
}

fn make_backend_block(
    backend_type: &str,
    url: Option<&str>,
    fail_open: Option<bool>,
    key_prefix: Option<String>,
) -> ServerConfigurationBlock {
    let mut inner: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>> = FxHashMap::default();
    inner.insert(
        "type".to_string(),
        vec![ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::String(backend_type.into(), None)],
            children: None,
            span: None,
        }],
    );
    if let Some(url) = url {
        inner.insert(
            "url".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::String(url.into(), None)],
                children: None,
                span: None,
            }],
        );
    }
    if let Some(fail_open) = fail_open {
        inner.insert(
            "fail_open".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Boolean(fail_open, None)],
                children: None,
                span: None,
            }],
        );
    }
    if let Some(prefix) = key_prefix {
        inner.insert(
            "key_prefix".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::String(prefix, None)],
                children: None,
                span: None,
            }],
        );
    }
    ServerConfigurationBlock {
        directives: Arc::new(inner),
        matchers: FxHashMap::default(),
        span: None,
    }
}

fn make_config_with_backend(
    rate: u64,
    burst: u64,
    throttle: bool,
    backend: Option<ServerConfigurationBlock>,
) -> LayeredConfiguration {
    make_config_with_backend_and_log_rejections(rate, burst, throttle, backend, false)
}

fn make_config_with_backend_and_log_rejections(
    rate: u64,
    burst: u64,
    throttle: bool,
    backend: Option<ServerConfigurationBlock>,
    log_rejections: bool,
) -> LayeredConfiguration {
    let mut inner_directives: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>> =
        FxHashMap::default();
    inner_directives.insert(
        "rate".to_string(),
        vec![ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::Number(
                i64::try_from(rate).unwrap_or(i64::MAX),
                None,
            )],
            children: None,
            span: None,
        }],
    );
    inner_directives.insert(
        "burst".to_string(),
        vec![ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::Number(
                i64::try_from(burst).unwrap_or(i64::MAX),
                None,
            )],
            children: None,
            span: None,
        }],
    );
    if throttle {
        inner_directives.insert(
            "throttle".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![],
                children: None,
                span: None,
            }],
        );
    }
    if log_rejections {
        inner_directives.insert(
            "log_rejections".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![],
                children: None,
                span: None,
            }],
        );
    }

    let mut directives: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>> =
        FxHashMap::default();
    directives.insert(
        "rate_limit".to_string(),
        vec![ServerConfigurationDirectiveEntry {
            args: vec![],
            children: Some(ServerConfigurationBlock {
                directives: Arc::new(inner_directives),
                matchers: FxHashMap::default(),
                span: None,
            }),
            span: None,
        }],
    );
    if let Some(backend_block) = backend {
        directives.insert(
            "rate_limit_backend".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![],
                children: Some(backend_block),
                span: None,
            }],
        );
    }

    let mut config = LayeredConfiguration::new();
    config.add_layer(Arc::new(ServerConfigurationBlock {
        directives: Arc::new(directives),
        matchers: FxHashMap::default(),
        span: None,
    }));
    config
}

// Requirement (rate-limit.md): a host with its own `rate_limit` block opts out
// of the global zone, for requests to its locations as well.
#[test]
fn host_rate_limit_opts_out_of_the_global_zone_in_locations() {
    let limited = make_rate_limit_config(10, 5).layers[0].clone();
    let empty = Arc::new(ServerConfigurationBlock::default());
    for (host, location, zone) in [
        (
            &limited,
            &empty,
            RateLimitZoneId::Host("a.test".to_string()),
        ),
        (
            &empty,
            &limited,
            RateLimitZoneId::Host("a.test".to_string()),
        ),
        (&empty, &empty, RateLimitZoneId::Global),
    ] {
        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::clone(&limited));
        config.mark_end_of_global_layers();
        config.add_layer(Arc::clone(host));
        config.mark_current_skip_noinherit();
        config.add_layer(Arc::clone(location));
        assert_eq!(resolve_zone_id(&config, Some("a.test")), zone);
    }
}

fn unique_prefix(tag: &str) -> String {
    format!("test:rl:{tag}:{}:", unique_suffix())
}

/// The status and `Retry-After` header of a builtin error response, or `None` for any
/// other response or none at all.
fn deny_status_and_retry_after(res: Option<&HttpResponse>) -> Option<(u16, Option<&str>)> {
    match res {
        Some(HttpResponse::BuiltinError(status, headers)) => Some((
            *status,
            headers
                .as_ref()
                .and_then(|headers| headers.get(http::header::RETRY_AFTER))
                .and_then(|value| value.to_str().ok()),
        )),
        Some(HttpResponse::Custom(_) | HttpResponse::Abort) | None => None,
    }
}

#[tokio::test]
async fn allows_requests_within_limit() {
    let engine = Arc::new(RateLimitEngine::new());
    let stage = RateLimitStage::new(engine);
    let config = make_rate_limit_config(10, 5);

    for i in 0..15 {
        let mut ctx = make_test_context(&format!("192.0.2.1:{}", 20000 + i), Some(config.clone()));
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Continue, "request should be allowed");
        assert!(ctx.res.is_none());
    }
}

#[tokio::test]
async fn rejects_when_bucket_exhausted() {
    let engine = Arc::new(RateLimitEngine::new());
    let stage = RateLimitStage::new(engine);
    let config = make_rate_limit_config(5, 0);

    // First 5 requests should pass
    for i in 0..5 {
        let mut ctx = make_test_context(&format!("192.0.2.1:1234{i}"), Some(config.clone()));
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Continue);
        assert!(ctx.res.is_none());
    }

    // 6th should be rejected; the next token arrives within a second.
    let mut ctx = make_test_context("192.0.2.1:12345", Some(config));
    let result = stage.run(&mut ctx).await.unwrap();
    assert_eq!(
        result,
        StageOutcome::Stop,
        "should stop pipeline when rate limited"
    );
    assert_eq!(
        deny_status_and_retry_after(ctx.res.as_ref()),
        Some((429, Some("1")))
    );
}

#[tokio::test]
async fn different_ips_get_separate_buckets() {
    let engine = Arc::new(RateLimitEngine::new());
    let stage = RateLimitStage::new(engine);
    let config = make_rate_limit_config(1, 0);

    // IP1 uses its token
    let mut ctx1 = make_test_context("192.0.2.1:12345", Some(config.clone()));
    assert_eq!(stage.run(&mut ctx1).await.unwrap(), StageOutcome::Continue);

    // IP2 should still have its own token
    let mut ctx2 = make_test_context("192.0.2.2:12345", Some(config.clone()));
    assert_eq!(stage.run(&mut ctx2).await.unwrap(), StageOutcome::Continue);

    // IP1 should be exhausted
    let mut ctx1 = make_test_context("192.0.2.1:12345", Some(config));
    assert_eq!(stage.run(&mut ctx1).await.unwrap(), StageOutcome::Stop);
}

/// A `rate_limit` block with the rate and key.
fn make_config_with_key(rate: i64, key: &str) -> LayeredConfiguration {
    let block = |directives: Vec<(&str, Option<_>, Option<_>)>| ServerConfigurationBlock {
        directives: Arc::new(
            directives
                .into_iter()
                .map(|(name, arg, children)| {
                    let entry = ServerConfigurationDirectiveEntry {
                        args: Vec::from_iter(arg),
                        children,
                        span: None,
                    };
                    (name.to_string(), vec![entry])
                })
                .collect(),
        ),
        matchers: FxHashMap::default(),
        span: None,
    };
    let rule = block(vec![
        (
            "rate",
            Some(ServerConfigurationValue::Number(rate, None)),
            None,
        ),
        (
            "key",
            Some(ServerConfigurationValue::String(key.to_string(), None)),
            None,
        ),
    ]);
    let mut config = LayeredConfiguration::new();
    config.add_layer(Arc::new(block(vec![("rate_limit", None, Some(rule))])));
    config
}

// Requirement: every value of a repeated header counts, because the backend can
// use any of them. A client can't get past the limit of its key with a random
// value next to it, in whatever order, nor with a great many of them. Such a
// request counts once in the metrics.
#[tokio::test]
async fn a_repeated_header_uses_the_limit_of_every_value() {
    for (values_per_request, key_position) in [(2, 1), (2, 0), (3, 2), (4, 3), (50, 25)] {
        let stage = RateLimitStage::new(Arc::new(RateLimitEngine::new()));
        let config = make_config_with_key(2, "request.header.X-Api-Key");
        let recorder = Arc::new(RecordingSink::default());
        let mut passed = 0;
        for request in 0..6 {
            let mut ctx = make_test_context("192.0.2.1:12345", Some(config.clone()));
            ctx.events = CompositeEventSink::new(vec![recorder.clone()]);
            let headers = ctx.req.as_mut().unwrap().headers_mut();
            for position in 0..values_per_request {
                let value = if position == key_position {
                    "key".to_string()
                } else {
                    format!("random {request} {position}")
                };
                headers.append("x-api-key", value.parse().unwrap());
            }
            if stage.run(&mut ctx).await.unwrap() == StageOutcome::Continue {
                passed += 1;
            }
        }
        assert_eq!(
            passed, 2,
            "{values_per_request} values, key at {key_position}"
        );
        let allowed = recorder
            .events
            .lock()
            .iter()
            .filter(|event| {
                matches!(event, ferric_observability::Event::Metric(metric)
                    if metric.name == "ferric.ratelimit.allowed")
            })
            .count();
        assert_eq!(allowed, 2, "{values_per_request} values");
    }
}

// Requirement: a request takes one token of a bucket when the pipeline runs again for
// `handle_error`, and gets the same answer. A limit that only this block has counts, too.
#[tokio::test]
async fn a_second_run_takes_no_token_again() {
    let passed = |outcome| outcome == StageOutcome::Continue;
    let limit = |rate| make_rate_limit_config(rate, 0);
    for (first, second, expected) in [
        (
            limit(2),
            limit(2),
            [(true, true), (true, true), (false, false)],
        ),
        (
            LayeredConfiguration::new(),
            limit(2),
            [(true, true), (true, true), (true, false)],
        ),
        (
            limit(3),
            limit(1),
            [(true, true), (true, false), (true, false)],
        ),
    ] {
        let stage = RateLimitStage::new(Arc::new(RateLimitEngine::new()));
        for expected in expected {
            let mut ctx = make_test_context("192.0.2.1:12345", Some(first.clone()));
            let first_outcome = passed(stage.run(&mut ctx).await.unwrap());
            ctx.configuration = second.clone();
            ctx.res = None;
            let second_outcome = passed(stage.run(&mut ctx).await.unwrap());
            assert_eq!((first_outcome, second_outcome), expected);
            assert_eq!(ctx.res.is_some(), !second_outcome);
        }
    }
}

/// A layer with this `rate_limit_backend` block.
fn backend_layer(backend: ServerConfigurationBlock) -> Arc<ServerConfigurationBlock> {
    let entry = ServerConfigurationDirectiveEntry {
        args: Vec::new(),
        children: Some(backend),
        span: None,
    };
    let mut directives = FxHashMap::default();
    directives.insert("rate_limit_backend".to_string(), vec![entry]);
    Arc::new(ServerConfigurationBlock {
        directives: Arc::new(directives),
        ..Default::default()
    })
}

/// Whether requests with these values of the key header pass one after another.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn run_with_values(config: &LayeredConfiguration, requests: &[&[&str]]) -> Vec<bool> {
    let stage = RateLimitStage::new(Arc::new(RateLimitEngine::new()));
    let mut passed = Vec::new();
    for values in requests {
        let mut ctx = make_test_context("192.0.2.1:12345", Some(config.clone()));
        let headers = ctx.req.as_mut().unwrap().headers_mut();
        for value in *values {
            headers.append("x-api-key", value.parse().unwrap());
        }
        passed.push(stage.run(&mut ctx).await.unwrap() == StageOutcome::Continue);
    }
    passed
}

// Requirement: a refused request uses no tokens, whichever value is out of
// them, so that a client can't use up the limits of others with its own.
const REFUSALS: [(&[&str], bool); 6] = [
    (&["b"], true),
    (&["a", "b", "c"], false),
    (&["c", "b"], false),
    (&["a"], true),
    (&["c"], true),
    (&["a"], false),
];

#[tokio::test]
async fn a_refused_request_uses_no_tokens() {
    let config = make_config_with_key(1, "request.header.X-Api-Key");
    let (requests, expected): (Vec<_>, Vec<_>) = REFUSALS.into_iter().unzip();
    assert_eq!(run_with_values(&config, &requests).await, expected);
}

#[tokio::test]
#[ignore = "needs a Valkey server at TEST_VALKEY_URL"]
async fn a_refused_request_uses_no_tokens_in_valkey() {
    let mut config = make_config_with_key(1, "request.header.X-Api-Key");
    config.add_layer(backend_layer(make_backend_block(
        "valkey",
        Some(TEST_VALKEY_URL),
        Some(false),
        Some(unique_prefix("refused")),
    )));
    let (requests, expected): (Vec<_>, Vec<_>) = REFUSALS.into_iter().unzip();
    assert_eq!(run_with_values(&config, &requests).await, expected);
}

/// Rules in the order in which they are checked, on the Valkey server at `url`.
fn valkey_rules(rates: &[u64], url: &str, timeout: &str) -> LayeredConfiguration {
    let mut backend = make_backend_block("valkey", Some(url), Some(true), None);
    let timeout = timeout.parse().map_or_else(
        |_| ServerConfigurationValue::String(timeout.to_string(), None),
        |millis| ServerConfigurationValue::Number(millis, None),
    );
    let timeout = ServerConfigurationDirectiveEntry {
        args: vec![timeout],
        children: None,
        span: None,
    };
    Arc::make_mut(&mut backend.directives).insert("timeout".to_string(), vec![timeout]);
    let mut config = LayeredConfiguration::new();
    for rate in rates.iter().rev() {
        config.add_layer(Arc::clone(&make_rate_limit_config(*rate, 0).layers[0]));
    }
    config.add_layer(backend_layer(backend));
    config
}

// Requirement: a Valkey server that is slow but answers in time never causes a
// rule to be skipped, however long all checks take together.
#[tokio::test]
async fn a_slow_valkey_is_asked_for_every_rule() {
    for (rates, delay, timeout) in [
        (&[4, 3, 2, 1][..], 400, "1s"),
        // The client library has a limit of its own, which is shorter.
        (&[1][..], 700, "2s"),
    ] {
        let server = slow_server(Duration::from_millis(delay), 1).await;
        let config = valkey_rules(rates, &server.url, timeout);
        assert_eq!(run_with_values(&config, &[&[]]).await, [false], "{rates:?}");
    }
}

// Requirement: a Valkey server that hangs delays a request for one timeout,
// however many rules the request has.
#[tokio::test]
async fn a_hanging_valkey_costs_one_timeout() {
    let hanging = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    for url in [
        // It hangs before and after the connection is set up.
        format!("valkey://{}/0", hanging.local_addr().unwrap()),
        slow_server(Duration::from_hours(1), 1).await.url,
    ] {
        let config = valkey_rules(&[4, 3, 2, 1], &url, "1s");
        let started = Instant::now();
        assert_eq!(run_with_values(&config, &[&[]]).await, [true]);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_secs(1) && elapsed < Duration::from_millis(1900),
            "{elapsed:?}"
        );
    }
}

/// Whether a request passes.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn passes(stage: &RateLimitStage, config: &LayeredConfiguration) -> bool {
    let mut ctx = make_test_context("192.0.2.1:12345", Some(config.clone()));
    stage.run(&mut ctx).await.unwrap() == StageOutcome::Continue
}

// Requirement: when the server doesn't answer on a connection any more, for
// example after a failover behind one address, all rules work again within a few
// seconds, with one new connection and no longer waits for the requests.
#[tokio::test]
async fn a_dead_valkey_connection_is_replaced() {
    let server = slow_server(Duration::ZERO, 1).await;
    let config = valkey_rules(&[4, 3, 2, 1], &server.url, "200");
    let stage = RateLimitStage::new(Arc::new(RateLimitEngine::new()));
    assert!(!passes(&stage, &config).await);

    server.is_first_dead.store(true, Ordering::Relaxed);
    let died = Instant::now();
    loop {
        let started = Instant::now();
        let passed = tokio::join!(
            passes(&stage, &config),
            passes(&stage, &config),
            passes(&stage, &config),
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        if passed == (false, false, false) {
            break;
        }
        assert!(died.elapsed() < Duration::from_secs(8), "still dead");
    }
    assert!(!passes(&stage, &config).await);
    assert_eq!(server.connections.load(Ordering::Relaxed), 2);
}

// Requirement: a server that answers too late, but does answer, keeps its connection.
#[tokio::test]
async fn a_slow_valkey_keeps_its_connection() {
    let server = slow_server(Duration::from_millis(500), 1).await;
    let config = valkey_rules(&[1], &server.url, "200");
    let stage = RateLimitStage::new(Arc::new(RateLimitEngine::new()));
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(5) {
        assert!(passes(&stage, &config).await);
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    assert_eq!(server.connections.load(Ordering::Relaxed), 1);
}

// Requirement: the same value twice is one value, and uses one token.
#[tokio::test]
async fn a_repeated_value_uses_one_token() {
    let stage = RateLimitStage::new(Arc::new(RateLimitEngine::new()));
    let config = make_config_with_key(2, "request.header.X-Api-Key");
    for expected in [
        StageOutcome::Continue,
        StageOutcome::Continue,
        StageOutcome::Stop,
    ] {
        let mut ctx = make_test_context("192.0.2.1:12345", Some(config.clone()));
        let headers = ctx.req.as_mut().unwrap().headers_mut();
        for _ in 0..20 {
            headers.append("x-api-key", HeaderValue::from_static("key"));
        }
        assert_eq!(stage.run(&mut ctx).await.unwrap(), expected);
    }
}

#[tokio::test]
async fn sets_retry_after_header() {
    let engine = Arc::new(RateLimitEngine::new());
    let stage = RateLimitStage::new(engine);
    let config = make_rate_limit_config(1, 0);

    // Use the token
    let mut ctx1 = make_test_context("192.0.2.1:12345", Some(config.clone()));
    stage.run(&mut ctx1).await.unwrap();

    // Next request should be rejected with Retry-After
    let mut ctx2 = make_test_context("192.0.2.1:12345", Some(config));
    stage.run(&mut ctx2).await.unwrap();

    // At 1 token/s the next token arrives within a second.
    assert_eq!(
        deny_status_and_retry_after(ctx2.res.as_ref()),
        Some((429, Some("1")))
    );
}

#[tokio::test]
#[ignore = "needs a Valkey server at TEST_VALKEY_URL"]
async fn valkey_backend_shares_limit_across_engines() {
    // Two engines with the same Valkey URL simulate two Ferric nodes.
    // rate 1 + burst 1 = capacity 2, refill 1/sec (robust against
    // timing flakes; 1s between refills).
    let prefix = unique_prefix("shared");
    let backend = make_backend_block("valkey", Some(TEST_VALKEY_URL), None, Some(prefix));
    let config = make_config_with_backend(1, 1, false, Some(backend));

    let engine_a = Arc::new(RateLimitEngine::new());
    let engine_b = Arc::new(RateLimitEngine::new());
    let stage_a = RateLimitStage::new(engine_a);
    let stage_b = RateLimitStage::new(engine_b);

    let mut ctx = make_test_context("192.0.2.99:12345", Some(config.clone()));
    assert_eq!(stage_a.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
    let mut ctx = make_test_context("192.0.2.99:12345", Some(config.clone()));
    assert_eq!(stage_a.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
    // Third request on the *other* engine must still be denied (shared).
    let mut ctx = make_test_context("192.0.2.99:12345", Some(config));
    assert_eq!(stage_b.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
    assert_eq!(
        deny_status_and_retry_after(ctx.res.as_ref()),
        Some((429, Some("1")))
    );
}

#[tokio::test]
async fn valkey_fail_open_allows_when_unreachable() {
    let url = closed_port_url();
    let backend = make_backend_block(
        "valkey",
        Some(&url),
        Some(true),
        Some(unique_prefix("open")),
    );
    let config = make_config_with_backend(1, 0, false, Some(backend));
    let stage = RateLimitStage::new(Arc::new(RateLimitEngine::new()));

    for _ in 0..3 {
        let mut ctx = make_test_context("192.0.2.50:12345", Some(config.clone()));
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(
            result,
            StageOutcome::Continue,
            "fail-open should allow on backend error"
        );
        assert!(ctx.res.is_none());
    }
}

#[tokio::test]
async fn valkey_fail_closed_denies_when_unreachable() {
    let url = closed_port_url();
    let backend = make_backend_block(
        "valkey",
        Some(&url),
        Some(false),
        Some(unique_prefix("closed")),
    );
    let config = make_config_with_backend(100, 100, false, Some(backend));
    let stage = RateLimitStage::new(Arc::new(RateLimitEngine::new()));

    let mut ctx = make_test_context("192.0.2.51:12345", Some(config));
    let result = stage.run(&mut ctx).await.unwrap();
    assert_eq!(
        result,
        StageOutcome::Stop,
        "fail-closed should deny on backend error"
    );
    assert_eq!(
        deny_status_and_retry_after(ctx.res.as_ref()),
        Some((429, Some("1")))
    );
}

#[tokio::test]
#[ignore = "needs a Valkey server at TEST_VALKEY_URL"]
async fn valkey_throttle_sleeps_once_and_allows() {
    let backend = make_backend_block(
        "valkey",
        Some(TEST_VALKEY_URL),
        None,
        Some(unique_prefix("throttle")),
    );
    // rate 5/sec, no burst, throttle => 6th request waits ~200ms.
    let config = make_config_with_backend(5, 0, true, Some(backend));
    let stage = RateLimitStage::new(Arc::new(RateLimitEngine::new()));

    for _ in 0..5 {
        let mut ctx = make_test_context("192.0.2.60:12345", Some(config.clone()));
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
    }

    let start = std::time::Instant::now();
    let mut ctx = make_test_context("192.0.2.60:12345", Some(config));
    let result = stage.run(&mut ctx).await.unwrap();
    assert_eq!(
        result,
        StageOutcome::Continue,
        "throttle should allow after a single sleep"
    );
    assert!(ctx.res.is_none());
    assert!(
        start.elapsed() >= std::time::Duration::from_millis(50),
        "expected throttle sleep, elapsed {:?}",
        start.elapsed()
    );
}

#[test]
fn rejection_log_suppression_allows_first_then_silences() {
    let engine = RateLimitEngine::new();
    assert!(
        engine.should_log_rejection(&RateLimitZoneId::Global, "fp", "key"),
        "first rejection must be logged"
    );
    assert!(
        !engine.should_log_rejection(&RateLimitZoneId::Global, "fp", "key"),
        "immediate repeat must be suppressed"
    );
    assert!(
        engine.should_log_rejection(&RateLimitZoneId::Global, "fp", "other-key"),
        "different keys are tracked independently"
    );
}

/// Test sink that records every event for assertions.
#[derive(Default)]
struct RecordingSink {
    events: parking_lot::Mutex<Vec<ferric_observability::Event>>,
}

impl ferric_observability::EventSink for RecordingSink {
    fn emit(&self, event: ferric_observability::Event) {
        self.events.lock().push(event);
    }
}

fn log_summaries(recorder: &RecordingSink) -> Vec<String> {
    recorder
        .events
        .lock()
        .iter()
        .filter_map(|event| match event {
            ferric_observability::Event::Log(log) => Some(log.summary.to_string()),
            ferric_observability::Event::Access(_)
            | ferric_observability::Event::Metric(_)
            | ferric_observability::Event::Trace(_) => None,
        })
        .collect()
}

#[tokio::test]
async fn rejection_emits_no_per_request_log_by_default() {
    let engine = Arc::new(RateLimitEngine::new());
    let stage = RateLimitStage::new(engine);
    let config = make_rate_limit_config(1, 0);

    // Exhaust the bucket, then reject twice.
    let mut ctx = make_test_context("192.0.2.70:12345", Some(config.clone()));
    assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);

    let recorder = Arc::new(RecordingSink::default());
    for _ in 0..2 {
        let mut ctx = make_test_context("192.0.2.70:12345", Some(config.clone()));
        ctx.events = CompositeEventSink::new(vec![recorder.clone()]);
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
    }

    // Exactly one transition log for both rejections; no per-request spam.
    assert_eq!(
        log_summaries(&recorder)
            .iter()
            .filter(|summary| *summary == "Rate limit rejecting key")
            .count(),
        1
    );
    assert!(
        !log_summaries(&recorder).contains(&"Rate limit bucket exhausted".to_string()),
        "per-request rejection log must be gone by default"
    );
}

#[tokio::test]
async fn rejection_logs_every_request_when_opted_in() {
    let engine = Arc::new(RateLimitEngine::new());
    let stage = RateLimitStage::new(engine);
    let config = make_config_with_backend_and_log_rejections(1, 0, false, None, true);

    let mut ctx = make_test_context("192.0.2.71:12345", Some(config.clone()));
    assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);

    let recorder = Arc::new(RecordingSink::default());
    for _ in 0..2 {
        let mut ctx = make_test_context("192.0.2.71:12345", Some(config.clone()));
        ctx.events = CompositeEventSink::new(vec![recorder.clone()]);
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
    }

    assert_eq!(
        log_summaries(&recorder)
            .iter()
            .filter(|summary| *summary == "Rate limit bucket exhausted")
            .count(),
        2,
        "opted-in per-request rejections must all be logged"
    );
}

// Requirement: rejections of many distinct keys do not grow the log
// suppression table past its cap, and old keys make room for new ones.
#[test]
fn rejection_log_keys_are_bounded() {
    let engine = RateLimitEngine::new();
    for index in 0..MAX_REJECTION_LOG_KEYS + 500 {
        let logged =
            engine.should_log_rejection(&RateLimitZoneId::Global, "rule", &index.to_string());
        assert_eq!(logged, index < MAX_REJECTION_LOG_KEYS);
    }
    assert_eq!(engine.rejection_logs.len(), MAX_REJECTION_LOG_KEYS);

    let expired = Instant::now()
        .checked_sub(Duration::from_secs(REJECTION_LOG_SUPPRESSION_SECS + 1))
        .unwrap();
    engine
        .rejection_logs
        .iter_mut()
        .for_each(|mut logged_at| *logged_at = expired);
    *engine.last_rejection_log_sweep.lock() = None;
    assert!(engine.should_log_rejection(&RateLimitZoneId::Global, "rule", "new key"));
    assert_eq!(engine.rejection_logs.len(), 1);
}

// Requirement: rules with different kinds of keys never share buckets, also when
// a header is called like another kind.
#[test]
fn every_kind_of_key_has_its_own_buckets() {
    let fingerprints: std::collections::HashSet<_> = [
        "remote_address",
        "uri",
        "request.header.ip",
        "request.header.uri",
        "request.header.header",
    ]
    .into_iter()
    .map(|key| {
        let mut rule = parse_rate_limit_config(&make_rate_limit_config(10, 5)).remove(0);
        rule.key = KeyExtractor::parse(key).unwrap();
        RateLimitEngine::rule_fingerprint(&rule)
    })
    .collect();
    assert_eq!(fingerprints.len(), 5, "{fingerprints:?}");
}

// Requirement: different zones never share buckets, whatever the names of zones
// and hosts, which clients can choose for a wildcard host.
#[test]
fn every_zone_has_its_own_valkey_keys() {
    let named = |name: &str| RateLimitZoneId::Named(name.to_string());
    let host = |name: &str| RateLimitZoneId::Host(name.to_string());
    let mut config = LayeredConfiguration::new();
    config.add_layer(Arc::default());
    let without_host = resolve_zone_id(&config, None);
    assert_eq!(without_host.label(), "_default");
    let buckets = [
        (RateLimitZoneId::Global, "fp", "key"),
        (named("global"), "fp", "key"),
        (host("global"), "fp", "key"),
        (without_host, "fp", "key"),
        (host("_default"), "fp", "key"),
        (host("a.test"), "fp", "key"),
        (named("a.test"), "fp", "key"),
        (named("a.test:fp"), "fp", "key"),
        (named("a.test"), "fp", "fp:key"),
    ];
    let keys: std::collections::HashSet<_> = buckets
        .iter()
        .map(|(zone, fingerprint, key)| RateLimitEngine::namespaced_key(zone, fingerprint, key))
        .collect();
    assert_eq!(keys.len(), buckets.len(), "{keys:?}");
}

/// The value of a counter, and the result in the span and the access log.
fn recorded(ctx: &mut HttpContext, recorder: &RecordingSink, counter: &str) -> (usize, String) {
    let count = recorder
        .events
        .lock()
        .iter()
        .filter(|event| matches!(event, Event::Metric(metric) if metric.name == counter))
        .count();
    let in_span = match ctx.get_span_attributes().get("ferric.ratelimit.result") {
        Some(TraceAttributeValue::String(result)) => result.clone(),
        _ => String::new(),
    };
    let in_log = match custom_access_log_fields(ctx).get("ferric.ratelimit.result") {
        Some(CustomAccessLogField::String(result)) => result.clone(),
        _ => String::new(),
    };
    assert_eq!(in_span, in_log);
    (count, in_span)
}

// Requirement: metrics, traces and the access log have every denied request, whatever the reason.
#[tokio::test]
async fn every_denial_is_recorded() {
    // The bucket is empty.
    let limited = make_rate_limit_config(1, 0);
    // The server is not there, also after a wait for a token.
    let url = closed_port_url();
    let unreachable = |throttle| {
        let backend = make_backend_block("valkey", Some(&url), Some(false), None);
        make_config_with_backend(1, 0, throttle, Some(backend))
    };
    for config in [limited, unreachable(false), unreachable(true)] {
        let stage = RateLimitStage::new(Arc::new(RateLimitEngine::new()));
        let mut denied = 0;
        for _ in 0..2 {
            let recorder = Arc::new(RecordingSink::default());
            let mut ctx = make_test_context("192.0.2.80:12345", Some(config.clone()));
            ctx.events = CompositeEventSink::new(vec![recorder.clone()]);
            if stage.run(&mut ctx).await.unwrap() == StageOutcome::Stop {
                denied += 1;
                assert_eq!(
                    recorded(&mut ctx, &recorder, "ferric.ratelimit.rejected"),
                    (1, "rejected".to_string())
                );
            }
        }
        assert!(denied > 0);
    }
}

// Requirement: a request that has to wait is recorded as well when the buckets are full.
#[tokio::test]
async fn a_denial_at_capacity_is_recorded() {
    let recorder = Arc::new(RecordingSink::default());
    let mut ctx = make_test_context("192.0.2.81:12345", None);
    ctx.events = CompositeEventSink::new(vec![recorder.clone()]);
    let config = parse_rate_limit_config(&make_rate_limit_config(1, 0)).remove(0);
    let scope = RuleScope {
        zone_id: &RateLimitZoneId::Global,
        config: &config,
        backend_label: "memory",
    };
    RateLimitEngine::deny_at_capacity(&mut ctx, &scope);
    assert_eq!(
        recorded(&mut ctx, &recorder, "ferric.ratelimit.rejected"),
        (1, "rejected".to_string())
    );
    assert_eq!(
        log_summaries(&recorder),
        ["Rate limit registry at capacity"]
    );
}

// Requirement: a request takes one token of a bucket, also when a host outside of the global
// zone has the same rule as the global configuration.
#[tokio::test]
async fn an_equal_global_rule_takes_no_second_token() {
    let rule = make_rate_limit_config(2, 0).layers[0].clone();
    let mut config = LayeredConfiguration::new();
    config.add_layer(Arc::clone(&rule));
    config.mark_end_of_global_layers();
    config.add_layer(rule);
    let stage = RateLimitStage::new(Arc::new(RateLimitEngine::new()));
    for expected in [
        StageOutcome::Continue,
        StageOutcome::Continue,
        StageOutcome::Stop,
    ] {
        let mut ctx = make_test_context("192.0.2.82:12345", Some(config.clone()));
        assert_eq!(stage.run(&mut ctx).await.unwrap(), expected);
    }
}

// Requirement: a new configuration closes the Valkey connections and drops the buckets that it
// does not use, and keeps the others.
#[test]
fn a_new_configuration_drops_what_it_does_not_use() {
    let engine = RateLimitEngine::new();
    let valkey = |url: &str| ValkeyConfig {
        url: url.to_string(),
        key_prefix: String::new(),
        timeout: Duration::from_millis(200),
        fail_open: true,
    };
    let rule = |rate| parse_rate_limit_config(&make_rate_limit_config(rate, 0)).remove(0);
    let limits = |rate, url| ConfiguredLimits {
        rules: vec![rule(rate)],
        valkey: vec![valkey(url)],
    };
    let use_rule = |rate| {
        let rule = rule(rate);
        let fingerprint = RateLimitEngine::rule_fingerprint(&rule);
        let backend = engine.memory_backend(&rule, &RateLimitZoneId::Global, &fingerprint);
        backend.try_consume(&["key".to_string()]).unwrap() == RateLimitDecision::Allowed
    };

    let server = engine.valkey_backend(&valkey("valkey://a")).unwrap();
    assert!(use_rule(1));
    engine.retain(&limits(1, "valkey://a"));
    assert!(Arc::ptr_eq(
        &server,
        &engine.valkey_backend(&valkey("valkey://a")).unwrap()
    ));
    assert!(!use_rule(1), "the bucket is still empty");

    engine.retain(&limits(2, "valkey://b"));
    assert_eq!(Arc::strong_count(&server), 1);
    assert!(engine.memory_backends.lock().is_empty());

    // A request that began before the reload still gets the old server.
    let server = engine.valkey_backend(&valkey("valkey://a")).unwrap();
    assert_eq!(Arc::strong_count(&server), 1);
}

// Requirement: a configuration that Ferric refuses after it was read changes nothing.
#[test]
fn loading_a_configuration_does_not_drop_anything() {
    let mut loader = HttpRateLimitModuleLoader::default();
    let engine = Arc::clone(loader.engine());
    let rule = parse_rate_limit_config(&make_rate_limit_config(1, 0)).remove(0);
    let fingerprint = RateLimitEngine::rule_fingerprint(&rule);
    engine.memory_backend(&rule, &RateLimitZoneId::Global, &fingerprint);

    let registry = ferric_core::registry::RegistryBuilder::new().build();
    let mut modules = Vec::new();
    loader
        .register_modules(registry, &mut modules, Arc::default())
        .unwrap();
    assert_eq!(engine.memory_backends.lock().len(), 1);
}
