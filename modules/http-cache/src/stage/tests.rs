use super::helpers::{
    client_conditionals_indicate_not_modified, propagation_secret_verified, purge_allowed,
};
use super::outcome::{CacheOutcome, CacheResult, report};
use super::*;
use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use ferric_http::HttpResponse;
use ferric_http::configuration_id::ConfigurationId;
use ferric_http::mtls::MtlsCertificates;
use ferric_observability::CompositeEventSink;
use http::Request;
use http::header;
use http_body_util::BodyExt;
use std::net::SocketAddr;

use crate::lscache::{PurgeOperation, PurgeSelector};
use crate::policy::CacheScope;

use super::key::{KeyContext, RequestHost, build_base_key, build_private_cache_key};

mod equivalents;
mod revalidation;

/// The identity of the only host block of most tests.
const SITE: ConfigurationId = ConfigurationId::from_bytes([0x5e; 16]);

const HTTPS: KeyContext = KeyContext {
    encrypted: true,
    listener_port: Some(443),
    configuration: SITE,
    version: http::Version::HTTP_11,
    forward_proxy: false,
    client_certificate: None,
};

#[inline]
fn test_context(path: &str) -> HttpContext {
    let request = Request::builder()
        .uri(path)
        .header(http::header::HOST, "example.com")
        .body(
            http_body_util::Empty::<bytes::Bytes>::new()
                .map_err(|error: std::convert::Infallible| match error {})
                .boxed_unsync(),
        )
        .unwrap();

    let mut ctx = HttpContext::default();
    ctx.req = Some(request);
    ctx.events = CompositeEventSink::new(Vec::new());
    ctx.configuration = LayeredConfiguration::default();
    ctx.configuration_id = Some(SITE);
    ctx.hostname = Some("example.com".to_string());
    ctx.matched_host.clone_from(&ctx.hostname);
    ctx.encrypted = true;
    ctx.local_address = Some("127.0.0.1:443".parse::<SocketAddr>().unwrap());
    ctx.listener_port = Some(443);
    ctx.remote_address = Some("127.0.0.2:12345".parse::<SocketAddr>().unwrap());
    ctx.https_port = Some(443);
    ctx
}

#[test]
fn parses_private_key_from_cookies() {
    let mut cookies = ahash::AHashMap::default();
    cookies.insert("PHPSESSID".to_string(), "1234567890abcdef".to_string());
    let key = build_private_cache_key(&cookies, Some("user")).unwrap();
    assert!(key.contains("auth=user"));
    assert!(key.contains("cookie:PHPSESSID=1234567890abcdef"));
    assert!(!key.contains("ip="));
}

#[test]
fn client_conditionals_if_none_match() {
    use crate::store::LookupEntry;
    use http::{HeaderValue, Method};
    use std::time::Duration;

    fn entry() -> LookupEntry {
        LookupEntry {
            scope: CacheScope::Public,
            status: http::StatusCode::OK,
            headers: std::sync::Arc::new(HeaderMap::new()),
            body: None,
            lsc_cookies: std::sync::Arc::new(Vec::new()),
            created_at: std::time::Instant::now(),
            age: Duration::from_secs(0),
            etag: Some(HeaderValue::from_static("\"v1\"")),
            last_modified: None,
            stale_if_error: None,
            must_revalidate: false,
            ttl: Duration::from_secs(60),
        }
    }

    let mut headers = HeaderMap::new();
    headers.insert(header::IF_NONE_MATCH, HeaderValue::from_static("\"v1\""));
    assert!(client_conditionals_indicate_not_modified(
        &Method::GET,
        &headers,
        entry().etag.as_ref(),
        entry().last_modified.as_ref(),
    ));

    let mut headers = HeaderMap::new();
    headers.insert(
        header::IF_NONE_MATCH,
        HeaderValue::from_static("\"v2\", \"v1\""),
    );
    assert!(client_conditionals_indicate_not_modified(
        &Method::GET,
        &headers,
        entry().etag.as_ref(),
        entry().last_modified.as_ref(),
    ));

    let mut headers = HeaderMap::new();
    headers.insert(header::IF_NONE_MATCH, HeaderValue::from_static("*"));
    assert!(client_conditionals_indicate_not_modified(
        &Method::GET,
        &headers,
        entry().etag.as_ref(),
        entry().last_modified.as_ref(),
    ));

    let mut headers = HeaderMap::new();
    headers.insert(header::IF_NONE_MATCH, HeaderValue::from_static("W/\"v1\""));
    assert!(client_conditionals_indicate_not_modified(
        &Method::GET,
        &headers,
        entry().etag.as_ref(),
        entry().last_modified.as_ref(),
    ));

    let mut headers = HeaderMap::new();
    headers.insert(header::IF_NONE_MATCH, HeaderValue::from_static("\"v2\""));
    assert!(!client_conditionals_indicate_not_modified(
        &Method::GET,
        &headers,
        entry().etag.as_ref(),
        entry().last_modified.as_ref(),
    ));

    let mut headers = HeaderMap::new();
    headers.insert(header::IF_NONE_MATCH, HeaderValue::from_static("\"v9\""));
    headers.insert(
        header::IF_MODIFIED_SINCE,
        HeaderValue::from_static("Thu, 22 Oct 2015 07:28:00 GMT"),
    );
    // If-None-Match takes precedence: no match means no 304, even though
    // If-Modified-Since alone would have matched.
    let mut matching = entry();
    matching.last_modified = Some(HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"));
    assert!(!client_conditionals_indicate_not_modified(
        &Method::GET,
        &headers,
        matching.etag.as_ref(),
        matching.last_modified.as_ref(),
    ));
}

#[test]
fn client_conditionals_if_modified_since() {
    use http::{HeaderValue, Method};
    use std::time::Duration;

    use crate::store::LookupEntry;

    fn entry() -> LookupEntry {
        LookupEntry {
            scope: CacheScope::Public,
            status: http::StatusCode::OK,
            headers: std::sync::Arc::new(HeaderMap::new()),
            body: None,
            lsc_cookies: std::sync::Arc::new(Vec::new()),
            created_at: std::time::Instant::now(),
            age: Duration::from_secs(0),
            etag: None,
            last_modified: Some(HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT")),
            stale_if_error: None,
            must_revalidate: false,
            ttl: Duration::from_secs(60),
        }
    }

    let mut headers = HeaderMap::new();
    headers.insert(
        header::IF_MODIFIED_SINCE,
        HeaderValue::from_static("Thu, 22 Oct 2015 07:28:00 GMT"),
    );
    assert!(client_conditionals_indicate_not_modified(
        &Method::GET,
        &headers,
        entry().etag.as_ref(),
        entry().last_modified.as_ref(),
    ));

    let mut headers = HeaderMap::new();
    headers.insert(
        header::IF_MODIFIED_SINCE,
        HeaderValue::from_static("Tue, 20 Oct 2015 07:28:00 GMT"),
    );
    assert!(!client_conditionals_indicate_not_modified(
        &Method::GET,
        &headers,
        entry().etag.as_ref(),
        entry().last_modified.as_ref(),
    ));

    // If-Modified-Since applies only to GET and HEAD.
    let mut headers = HeaderMap::new();
    headers.insert(
        header::IF_MODIFIED_SINCE,
        HeaderValue::from_static("Thu, 22 Oct 2015 07:28:00 GMT"),
    );
    assert!(!client_conditionals_indicate_not_modified(
        &Method::POST,
        &headers,
        entry().etag.as_ref(),
        entry().last_modified.as_ref(),
    ));

    // No conditional headers: full representation.
    let headers = HeaderMap::new();
    assert!(!client_conditionals_indicate_not_modified(
        &Method::GET,
        &headers,
        entry().etag.as_ref(),
        entry().last_modified.as_ref(),
    ));
}

#[test]
fn report_emits_exactly_one_request_metric_per_outcome() {
    use parking_lot::Mutex;

    use ferric_observability::{Event, EventSink, MetricAttributeValue, MetricEvent};

    #[derive(Default)]
    struct CapturingSink(Mutex<Vec<Event>>);
    impl EventSink for CapturingSink {
        fn emit(&self, event: Event) {
            self.0.lock().push(event);
        }
    }

    let zone = CacheZoneId::Host("example.com".to_string());

    // The request metric counts a stale serve as a hit.
    for (result, metric_label) in [
        (CacheResult::Hit, "hit"),
        (CacheResult::Stale, "hit"),
        (CacheResult::Miss, "miss"),
        (CacheResult::Revalidated, "revalidated"),
    ] {
        let result_label = result.label();
        let sink = Arc::new(CapturingSink::default());
        let mut ctx = test_context("/metric");
        ctx.events.add_sink(sink.clone());

        report(
            &mut ctx,
            &CacheOutcome {
                items: Some(7),
                mark_uncoalesced: true,
                ..CacheOutcome::new(result, &zone, "https://example.com/metric")
            },
        );

        let events = std::mem::take(&mut *sink.0.lock());
        let request_metrics: Vec<&MetricEvent> = events
            .iter()
            .filter_map(|event| {
                if let Event::Metric(metric) = event {
                    (metric.name == "ferric.cache.requests").then_some(metric)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(
            request_metrics.len(),
            1,
            "report must emit exactly one request metric for result `{result_label}`"
        );
        let is_labeled = request_metrics[0].attributes.iter().any(|(key, value)| {
            *key == "ferric.cache.result"
                && matches!(value, MetricAttributeValue::StaticStr(label) if *label == metric_label)
        });
        assert!(
            is_labeled,
            "request metric for `{result_label}` must carry the label `{metric_label}`"
        );
    }
}

#[test]
fn stale_serve_is_logged_as_stale() {
    use ferric_http::access_log::{CustomAccessLogField, custom_access_log_fields};

    let zone = CacheZoneId::Host("example.com".to_string());
    let mut ctx = test_context("/stale");
    report(
        &mut ctx,
        &CacheOutcome {
            items: Some(1),
            ..CacheOutcome::new(CacheResult::Stale, &zone, "https://example.com/stale")
        },
    );

    let fields = custom_access_log_fields(&mut ctx);
    match fields.get("ferric.cache.result") {
        Some(CustomAccessLogField::String(value)) => assert_eq!(value, "stale"),
        Some(
            CustomAccessLogField::U64(_)
            | CustomAccessLogField::F64(_)
            | CustomAccessLogField::Bool(_),
        ) => panic!("expected ferric.cache.result to be a String field"),
        None => panic!("expected ferric.cache.result access-log field to be present"),
    }
}

#[test]
fn report_attaches_reason_to_request_metric_for_miss_and_bypass_only() {
    use parking_lot::Mutex;

    use ferric_observability::{Event, EventSink, MetricAttributeValue};

    #[derive(Default)]
    struct CapturingSink(Mutex<Vec<Event>>);
    impl EventSink for CapturingSink {
        fn emit(&self, event: Event) {
            self.0.lock().push(event);
        }
    }

    let zone = CacheZoneId::Host("example.com".to_string());

    // miss + detail: the reason must land on ferric.cache.requests.
    {
        let sink = Arc::new(CapturingSink::default());
        let mut ctx = test_context("/metric-reason-miss");
        ctx.events.add_sink(sink.clone());
        report(
            &mut ctx,
            &CacheOutcome {
                items: Some(1),
                detail: Some("not-cacheable"),
                mark_uncoalesced: true,
                ..CacheOutcome::new(
                    CacheResult::Miss,
                    &zone,
                    "https://example.com/metric-reason-miss",
                )
            },
        );
        let events = std::mem::take(&mut *sink.0.lock());
        let metric = events
            .iter()
            .find_map(|event| {
                if let Event::Metric(metric) = event {
                    (metric.name == "ferric.cache.requests").then_some(metric)
                } else {
                    None
                }
            })
            .expect("request metric must be emitted");
        let has_reason = metric.attributes.iter().any(|(key, value)| {
            *key == "ferric.cache.reason"
                && matches!(value, MetricAttributeValue::String(v) if v == "not-cacheable")
        });
        assert!(has_reason, "miss metric must carry ferric.cache.reason");
    }

    // hit: no reason attribute, even if detail happened to be set.
    {
        let sink = Arc::new(CapturingSink::default());
        let mut ctx = test_context("/metric-reason-hit");
        ctx.events.add_sink(sink.clone());
        report(
            &mut ctx,
            &CacheOutcome {
                items: Some(1),
                mark_uncoalesced: true,
                ..CacheOutcome::new(
                    CacheResult::Hit,
                    &zone,
                    "https://example.com/metric-reason-hit",
                )
            },
        );
        let events = std::mem::take(&mut *sink.0.lock());
        let metric = events
            .iter()
            .find_map(|event| {
                if let Event::Metric(metric) = event {
                    (metric.name == "ferric.cache.requests").then_some(metric)
                } else {
                    None
                }
            })
            .expect("request metric must be emitted");
        let has_reason = metric
            .attributes
            .iter()
            .any(|(key, _)| *key == "ferric.cache.reason");
        assert!(!has_reason, "hit metric must not carry ferric.cache.reason");
    }
}

#[test]
fn report_surfaces_detail_and_bypass_reason_in_access_log_fields() {
    use ferric_http::access_log::{CustomAccessLogField, custom_access_log_fields};

    let zone = CacheZoneId::Host("example.com".to_string());
    let mut ctx = test_context("/reason");

    report(
        &mut ctx,
        &CacheOutcome {
            items: Some(3),
            detail: Some("not-cacheable"),
            bypass_reason: Some("request-only-if-cached"),
            mark_uncoalesced: true,
            ..CacheOutcome::new(CacheResult::Miss, &zone, "https://example.com/reason")
        },
    );

    let fields = custom_access_log_fields(&mut ctx);
    match fields.get("ferric.cache.detail") {
        Some(CustomAccessLogField::String(value)) => assert_eq!(value, "not-cacheable"),
        Some(_) => panic!("expected ferric.cache.detail to be a String field"),
        None => panic!("expected ferric.cache.detail access-log field to be present"),
    }
    match fields.get("ferric.cache.bypass_reason") {
        Some(CustomAccessLogField::String(value)) => assert_eq!(value, "request-only-if-cached"),
        Some(_) => panic!("expected ferric.cache.bypass_reason to be a String field"),
        None => panic!("expected ferric.cache.bypass_reason access-log field to be present"),
    }
}

#[test]
fn report_omits_detail_and_bypass_reason_fields_when_absent() {
    use ferric_http::access_log::custom_access_log_fields;

    let zone = CacheZoneId::Host("example.com".to_string());
    let mut ctx = test_context("/no-reason");

    report(
        &mut ctx,
        &CacheOutcome {
            items: Some(3),
            mark_uncoalesced: true,
            ..CacheOutcome::new(CacheResult::Hit, &zone, "https://example.com/no-reason")
        },
    );

    let fields = custom_access_log_fields(&mut ctx);
    assert!(!fields.contains_key("ferric.cache.detail"));
    assert!(!fields.contains_key("ferric.cache.bypass_reason"));
}

#[test]
fn private_key_requires_a_user_or_a_session_cookie() {
    let cookies = |cookies: &[(&str, &str)]| {
        cookies
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect::<ahash::AHashMap<_, _>>()
    };
    assert_eq!(build_private_cache_key(&cookies(&[]), None), None);
    // Any number of users can share these.
    for name in ["visitor_id", "_lscache_vary", "_litespeed_vary"] {
        let shared = cookies(&[(name, "abcdef1234567890")]);
        assert_eq!(build_private_cache_key(&shared, None), None, "{name}");
    }
    let session = cookies(&[
        ("lsc_private", "abcdef1234567890"),
        ("_lscache_vary", "logged-in"),
    ]);
    assert_eq!(
        build_private_cache_key(&session, None).as_deref(),
        Some("cookie:lsc_private=abcdef1234567890")
    );
}

// A shortened key could be the key of another user, so there is none past the limits.
#[test]
fn private_key_is_never_built_from_a_part_of_the_cookies() {
    let key = |count: usize, value_length: usize, user: Option<&str>| {
        let cookies: ahash::AHashMap<_, _> = (0..count)
            .map(|index| {
                (
                    format!("wp_woocommerce_session_{index}"),
                    "x".repeat(value_length),
                )
            })
            .collect();
        build_private_cache_key(&cookies, user)
    };
    assert_eq!(key(8, 256, None).unwrap().matches("cookie:").count(), 8);
    for user in [None, Some("alice")] {
        assert_eq!(key(9, 16, user), None);
        assert_eq!(key(1, 257, user), None);
    }
}

#[test]
fn base_key_uses_scheme_host_and_path() {
    let ctx = test_context("/test?q=1");
    let request = ctx.req.as_ref().unwrap();
    let key = build_base_key(HTTPS, request.headers(), None, request.uri());
    assert_eq!(
        key,
        "https://example.com\x00443\x005e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e\0\0\0/test?q=1"
    );
}

#[test]
fn base_key_prefers_original_uri() {
    let mut ctx = test_context("/rewritten/path");
    ctx.original_uri = Some("/canonical/path".parse().unwrap());
    let request = ctx.req.as_ref().unwrap();
    let key = build_base_key(
        HTTPS,
        request.headers(),
        ctx.original_uri.as_ref(),
        request.uri(),
    );
    assert_eq!(
        key,
        "https://example.com\x00443\x005e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e\0\0\0/canonical/path"
    );
}

#[test]
fn cache_key_fingerprint_truncates_inside_a_multibyte_character() {
    use super::key::cache_key_fingerprint;

    // A request path may hold raw UTF-8, so every alignment around the
    // truncation point must be safe.
    for padding in 0..4 {
        let key = format!(
            "https://example.com/{}{}",
            "a".repeat(padding),
            "\u{20ac}".repeat(30)
        );
        let fingerprint = cache_key_fingerprint(&key);
        assert!(fingerprint.contains("... h="), "{fingerprint}");
    }
}

#[test]
fn cache_key_fingerprint_does_not_leak_query_string() {
    use super::key::cache_key_fingerprint;

    // A short key with a secret query value must drop the query text, but a
    // short opaque tag differentiates it from another key with a different
    // query.
    let key = "https://example.com/search?token=super-secret";
    let fingerprint = cache_key_fingerprint(key);
    assert!(fingerprint.starts_with("https://example.com/search q="));
    assert!(!fingerprint.contains("secret"));

    // A different query value on the same base must produce a different tag,
    // so two distinct misses do not collapse into an identical
    // fingerprint.
    let other_key = "https://example.com/search?token=another-secret";
    let other_fingerprint = cache_key_fingerprint(other_key);
    assert_ne!(
        fingerprint, other_fingerprint,
        "different query strings must produce different fingerprints"
    );

    // A long URL: the query is stripped before truncation, so no part of the
    // secret query survives even in the truncated prefix, but the query tag
    // still distinguishes it from another long URL differing only in query.
    let key = format!(
        "https://example.com/very/long/path/{}/search?token=super-secret&page={}",
        "x".repeat(80),
        123_456_789,
    );
    let fingerprint = cache_key_fingerprint(&key);
    assert!(
        !fingerprint.contains('?'),
        "fingerprint must not contain a query string, got: {fingerprint}"
    );
    assert!(
        !fingerprint.contains("secret"),
        "fingerprint must not leak the query value, got: {fingerprint}"
    );
    assert!(
        fingerprint.contains("q="),
        "truncated fingerprint must carry the query tag, got: {fingerprint}"
    );
    assert!(
        fingerprint.contains("h="),
        "truncated fingerprint must carry the head tag, got: {fingerprint}"
    );

    // Two long URLs sharing the same 48-char prefix but diverging after it
    // must not collapse into the same fingerprint text.
    let long_a = format!("https://example.com/{}/a", "x".repeat(80));
    let long_b = format!("https://example.com/{}/b", "x".repeat(80));
    assert_eq!(&long_a[..48], &long_b[..48]);
    assert_ne!(
        cache_key_fingerprint(&long_a),
        cache_key_fingerprint(&long_b),
        "keys sharing a truncated prefix must still get distinguishable fingerprints"
    );

    // The scope/vary tail after the base URL is preserved, so variants stay
    // distinguishable in logs.
    let key = "https://example.com/p\nscope=public";
    let fingerprint = cache_key_fingerprint(key);
    assert_eq!(fingerprint, "https://example.com/p\nscope=public");
    assert!(fingerprint.contains("scope=public"));
}

#[test]
fn propagation_paths_map_selectors_and_deduplicate() {
    use crate::lscache::{PurgeMode, PurgeOperation, PurgeSelector};

    let operations = vec![
        PurgeOperation {
            scope: CacheScope::Public,
            selectors: vec![
                PurgeSelector::All,
                PurgeSelector::UrlPath("/a".to_string()),
                PurgeSelector::Tag("v1".to_string()),
                PurgeSelector::Url("/b?x=1".to_string()),
                PurgeSelector::UrlPath("/a".to_string()),
            ],
            mode: PurgeMode::Delete,
        },
        // Only for one client, which the webhook can't name.
        PurgeOperation {
            scope: CacheScope::Private,
            selectors: vec![PurgeSelector::Tag("cart".to_string())],
            mode: PurgeMode::Delete,
        },
    ];
    assert_eq!(
        super::purge::collect_propagation_paths(&operations),
        vec!["*", "/a", "tag=v1", "/b?x=1"]
    );
}

// Requirement: the documentation says "A local purge [...] sends a webhook POST".
// Another node can have the page when this one does not.
#[test]
fn a_purge_that_matches_nothing_here_is_propagated() {
    use std::io::{Read, Write};

    use crate::config::PurgePropagationConfig;
    use crate::lscache::{PurgeMode, PurgeOperation, PurgeSelector};

    let control_plane = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = control_plane.local_addr().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    super::purge::purge(
        &test_context("/change"),
        &CacheZoneId::Host("example.com".to_string()),
        &crate::store::CacheStore::new(4),
        &[PurgeOperation {
            scope: CacheScope::Public,
            selectors: vec![PurgeSelector::Url("/page".to_string())],
            mode: PurgeMode::Delete,
        }],
        crate::store::PrivatePurge::AllClients,
        Some("example.com"),
        Some(super::purge::PurgePropagation {
            config: &PurgePropagationConfig {
                control_plane_url: Some(format!("http://{address}/purge")),
                shared_secret: None,
                node_id: None,
            },
            secondary_runtime: &OnceLock::from(runtime.handle().clone()),
            client: &OnceLock::new(),
        }),
    );

    control_plane.set_nonblocking(true).unwrap();
    let started = std::time::Instant::now();
    let (mut connection, _) = loop {
        match control_plane.accept() {
            Ok(accepted) => break accepted,
            Err(error) => {
                assert!(started.elapsed().as_secs() < 10, "no webhook: {error}");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
    };
    connection.set_nonblocking(false).unwrap();
    let mut received = String::new();
    let mut buffer = [0; 1024];
    while !received.contains('}') {
        let length = connection.read(&mut buffer).unwrap();
        assert_ne!(length, 0, "{received}");
        received.push_str(std::str::from_utf8(&buffer[..length]).unwrap());
    }
    assert!(received.contains(r#""path":"/page""#), "{received}");
    connection
        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
        .unwrap();
}

#[test]
fn purge_reports_purged_and_remaining_entry_counts() {
    use std::time::Duration;

    use bytes::Bytes;
    use http::StatusCode;

    use crate::lscache::{PurgeMode, PurgeOperation, PurgeSelector};
    use crate::store::{CacheStore, StoredEntry};

    let ctx = test_context("/purge/me");
    let store = CacheStore::new(100);

    let entry = StoredEntry {
        scope: CacheScope::Public,
        base_key: "https://example.com/keep".to_string(),
        vary: crate::store::VaryRule {
            header_names: Vec::new(),
            cookie_names: Vec::new(),
            value: None,
            no_vary: false,
        },
        status: StatusCode::OK,
        headers: std::sync::Arc::new(http::HeaderMap::new()),
        body: Some(Bytes::from_static(b"hello")),
        lsc_cookies: std::sync::Arc::new(Vec::new()),
        created_at: std::time::Instant::now(),
        ttl: Duration::from_secs(60),
        private_key: None,
        tags: Vec::new(),
        purge_url: "/keep".to_string(),
        purge_host: "example.com".to_string(),
        etag: None,
        last_modified: None,
        stale_while_revalidate: Some(Duration::from_secs(10)),
        stale_if_error: None,
        must_revalidate: false,
        answers_authorized: true,
    };
    store.insert_with_request(
        entry.clone(),
        None,
        &http::HeaderMap::new(),
        &AHashMap::default(),
        &rustc_hash::FxHashMap::default(),
    );

    let second = StoredEntry {
        base_key: "https://example.com/purge/me".to_string(),
        purge_url: "/purge/me".to_string(),
        ..entry
    };
    store.insert_with_request(
        second,
        None,
        &http::HeaderMap::new(),
        &AHashMap::default(),
        &rustc_hash::FxHashMap::default(),
    );

    let operations = vec![PurgeOperation {
        scope: CacheScope::Public,
        selectors: vec![PurgeSelector::UrlPath("/purge/me".to_string())],
        mode: PurgeMode::Delete,
    }];
    let purged = super::purge::purge(
        &ctx,
        &CacheZoneId::Host("example.com".to_string()),
        &store,
        &operations,
        crate::store::PrivatePurge::AllClients,
        Some("example.com"),
        None,
    );

    assert_eq!(purged.deleted.total(), 1);
    assert_eq!(store.len(), 1);
}

#[test]
fn purge_allowed_rejects_unauthenticated_without_allowlist() {
    let ip: std::net::IpAddr = "192.0.2.10".parse().unwrap();
    assert!(!purge_allowed(ip, &[], false, None));
    assert!(!purge_allowed(ip, &[], true, None));
}

#[test]
fn purge_allowed_rejects_foreign_authenticated_user() {
    // An authenticated user alone must not authorize a purge: the request's
    // basic_auth block must be in scope.
    let ip: std::net::IpAddr = "192.0.2.10".parse().unwrap();
    assert!(!purge_allowed(ip, &[], false, Some("alice")));
}

#[test]
fn purge_allowed_accepts_in_scope_authenticated_user() {
    let ip: std::net::IpAddr = "192.0.2.10".parse().unwrap();
    assert!(purge_allowed(ip, &[], true, Some("alice")));
}

#[test]
fn purge_allowed_accepts_allowlisted_ip_without_auth() {
    let ip: std::net::IpAddr = "192.0.2.10".parse().unwrap();
    let allowlist = vec!["192.0.2.0/24".parse::<cidr::IpCidr>().unwrap()];
    assert!(purge_allowed(ip, &allowlist, false, None));
}

#[test]
fn purge_allowed_rejects_ip_outside_allowlist() {
    let ip: std::net::IpAddr = "198.51.100.5".parse().unwrap();
    let allowlist = vec!["192.0.2.0/24".parse::<cidr::IpCidr>().unwrap()];
    assert!(!purge_allowed(ip, &allowlist, false, None));
}

#[test]
fn propagation_secret_must_match_configured_secret() {
    use http::HeaderMap;
    use http::header::HeaderValue;

    let mut headers = HeaderMap::new();

    // Missing secret is rejected even when one is configured.
    assert!(!propagation_secret_verified(&headers, Some("hunter2")));

    // Wrong secret is rejected.
    headers.insert(
        super::purge::PURGE_SECRET_HEADER,
        HeaderValue::from_static("wrong"),
    );
    assert!(!propagation_secret_verified(&headers, Some("hunter2")));

    // Matching secret is accepted.
    headers.insert(
        super::purge::PURGE_SECRET_HEADER,
        HeaderValue::from_static("hunter2"),
    );
    assert!(propagation_secret_verified(&headers, Some("hunter2")));

    // A propagation claim with no configured secret is never accepted.
    assert!(!propagation_secret_verified(&headers, None));

    // Nor is one that matches an empty secret.
    headers.insert(
        super::purge::PURGE_SECRET_HEADER,
        HeaderValue::from_static(""),
    );
    assert!(!propagation_secret_verified(&headers, Some("")));

    // The configuration allows a secret that is not ASCII, and the webhook sends it.
    headers.insert(
        super::purge::PURGE_SECRET_HEADER,
        HeaderValue::from_str("höchst geheim").unwrap(),
    );
    assert!(propagation_secret_verified(&headers, Some("höchst geheim")));
}

#[test]
fn get_or_build_retries_failed_builds() {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let attempts = AtomicUsize::new(0);
    let cell: OnceLock<i32> = OnceLock::new();
    let build = || {
        let attempt = attempts.fetch_add(1, Ordering::SeqCst);
        if attempt == 0 {
            Err("first build fails")
        } else {
            Ok(42)
        }
    };

    // A failed build is not cached; the next call retries and succeeds.
    assert!(super::purge::get_or_build(&cell, build).is_err());
    assert_eq!(super::purge::get_or_build(&cell, build), Ok(&42));

    // Once built, the value is cached and the builder does not run again.
    assert_eq!(super::purge::get_or_build(&cell, build), Ok(&42));
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}

fn config_with_coalesce_timeout(coalesce_timeout: Option<u64>) -> LayeredConfiguration {
    let coalesce_timeout = coalesce_timeout.map(|seconds| {
        (
            "coalesce_timeout",
            ServerConfigurationValue::Number(i64::try_from(seconds).unwrap(), None),
        )
    });
    cache_configuration(coalesce_timeout)
}

/// A layer with `max_entries`, definitions of zones and the zone that a host
/// joins, in one `cache` block each.
fn zone_layer(
    max_entries: Option<i64>,
    zone_max_entries: &[(&str, i64)],
    joined_zone: Option<&str>,
) -> Arc<ServerConfigurationBlock> {
    let block = |name: &str, entry| ServerConfigurationBlock {
        directives: Arc::new(FxHashMap::from_iter([(name.to_owned(), vec![entry])])),
        matchers: FxHashMap::default(),
        span: None,
    };
    let entry = |args, children| ServerConfigurationDirectiveEntry {
        args,
        children,
        span: None,
    };
    let max_entries_of = |count| {
        let count = ServerConfigurationValue::Number(count, None);
        block("max_entries", entry(vec![count], None))
    };
    let zones = zone_max_entries.iter().map(|(name, count)| {
        let name = ServerConfigurationValue::String((*name).to_owned(), None);
        block("zone", entry(vec![name], Some(max_entries_of(*count))))
    });
    let joined = joined_zone.map(|name| {
        let name = ServerConfigurationValue::String(name.to_owned(), None);
        block("zone", entry(vec![name], None))
    });
    // `cache` itself.
    let bare = ServerConfigurationBlock {
        directives: Arc::new(FxHashMap::default()),
        matchers: FxHashMap::default(),
        span: None,
    };
    let caches = max_entries
        .map(max_entries_of)
        .into_iter()
        .chain(zones)
        .chain(joined)
        .chain([bare])
        .map(|children| entry(Vec::new(), Some(children)))
        .collect();
    Arc::new(ServerConfigurationBlock {
        directives: Arc::new(FxHashMap::from_iter([("cache".to_owned(), caches)])),
        matchers: FxHashMap::default(),
        span: None,
    })
}

// Requirement: the order in "Zone resolution order" of the documentation of the
// cache: `zone name` of the host, its own `max_entries`, a global `max_entries`
// without `zone` blocks, and else the hostname.
#[test]
fn a_host_gets_the_documented_zone() {
    let host_zone = CacheZoneId::Host("example.com".to_owned());
    let shared = CacheZoneId::Named("shared".to_owned());
    let join = zone_layer(None, &[], Some("shared"));
    let plain = || zone_layer(None, &[], None);
    for (name, layers, expected, max_entries) in [
        (
            "a zone that is only defined",
            vec![zone_layer(None, &[("shared", 8)], None), plain()],
            host_zone.clone(),
            crate::config::DEFAULT_MAX_CACHE_ENTRIES,
        ),
        (
            "a zone that is joined",
            vec![zone_layer(None, &[("other", 9), ("shared", 8)], None), join],
            shared,
            8,
        ),
        (
            "the global zone",
            vec![zone_layer(Some(16), &[], None), plain()],
            CacheZoneId::Global,
            16,
        ),
        (
            "a wildcard host does not change the global zone",
            vec![
                zone_layer(Some(16), &[], None),
                zone_layer(Some(2), &[], None),
                plain(),
            ],
            CacheZoneId::Global,
            16,
        ),
        (
            "defined zones, next to a global `max_entries` in another block",
            vec![zone_layer(Some(16), &[("shared", 8)], None), plain()],
            host_zone.clone(),
            16,
        ),
        (
            "`max_entries` of the host",
            vec![
                zone_layer(Some(16), &[], None),
                zone_layer(Some(4), &[], None),
            ],
            host_zone.clone(),
            4,
        ),
        (
            "`max_entries` of a wildcard host is not global",
            vec![
                zone_layer(None, &[], None),
                zone_layer(Some(2), &[], None),
                plain(),
            ],
            host_zone,
            2,
        ),
    ] {
        let mut configuration = LayeredConfiguration::new();
        let host_index = layers.len() - 1;
        for (index, layer) in layers.into_iter().enumerate() {
            configuration.add_layer(layer);
            if index == 0 {
                configuration.mark_end_of_global_layers();
            }
            if index == host_index {
                configuration.mark_current_skip_noinherit();
            }
        }
        let config = super::parse_cache_config(&configuration);
        let zone = super::helpers::resolve_zone_id(Some("example.com"), &config, &configuration);
        assert_eq!(zone, expected, "{name}");
        assert_eq!(
            super::zone_max_entries(&zone, &configuration),
            max_entries,
            "{name}"
        );
    }
}

/// A host with a `cache` block that has one value for each of `settings`.
fn cache_configuration(
    settings: impl IntoIterator<Item = (&'static str, ServerConfigurationValue)>,
) -> LayeredConfiguration {
    let inner_directives = settings
        .into_iter()
        .map(|(name, value)| {
            let entry = ServerConfigurationDirectiveEntry {
                args: vec![value],
                children: None,
                span: None,
            };
            (name.to_string(), vec![entry])
        })
        .collect();
    let inner_block = ServerConfigurationBlock {
        directives: Arc::new(inner_directives),
        matchers: FxHashMap::default(),
        span: None,
    };

    let mut outer_directives = FxHashMap::default();
    outer_directives.insert(
        "cache".to_string(),
        vec![ServerConfigurationDirectiveEntry {
            args: vec![],
            children: Some(inner_block),
            span: None,
        }],
    );
    let block = ServerConfigurationBlock {
        directives: Arc::new(outer_directives),
        matchers: FxHashMap::default(),
        span: None,
    };

    let mut layered = LayeredConfiguration::new();
    // The global layer comes first and never enables caching.
    layered.add_layer(Arc::new(ServerConfigurationBlock {
        directives: Arc::new(FxHashMap::default()),
        matchers: FxHashMap::default(),
        span: None,
    }));
    layered.add_layer(Arc::new(block));
    layered
}

#[test]
fn coalesce_timeout_defaults_and_parses() {
    let config = super::parse_cache_config(&config_with_coalesce_timeout(None));
    assert_eq!(
        config.coalesce_timeout,
        std::time::Duration::from_secs(5),
        "coalesce_timeout must default to 5 seconds"
    );

    let config = super::parse_cache_config(&config_with_coalesce_timeout(Some(2)));
    assert_eq!(
        config.coalesce_timeout,
        std::time::Duration::from_secs(2),
        "coalesce_timeout must parse integer seconds"
    );
}

/// The in-flight key of a request that goes on to the upstream, if it leads the
/// fetch.
fn led_key(ctx: &HttpContext) -> Option<&str> {
    let state = ctx
        .extensions
        .get::<RequestStateKey>()
        .expect("the request goes on to the upstream");
    match &state.lookup_result {
        LookupResult::Revalidate { inflight_key, .. } => inflight_key.as_deref(),
        LookupResult::Hit | LookupResult::Miss { .. } | LookupResult::Bypass { .. } => {
            panic!("an expired entry is revalidated")
        }
    }
}

// Requirement: a follower whose leader never completes stops waiting after
// `coalesce_timeout` and fetches from the upstream itself.
#[test]
fn follower_fetches_upstream_when_the_leader_hangs() {
    use std::time::{Duration, Instant};

    use crate::store::{StoredEntry, VaryRule};

    fn request() -> HttpContext {
        let mut ctx = test_context("/hung-leader");
        ctx.configuration = config_with_coalesce_timeout(Some(0));
        ctx
    }

    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(async {
            let stage = HttpCacheStage::new(
                crate::store::persist::writer::PersistManager::new(),
                Arc::new(OnceLock::new()),
            );
            let mut leader = request();
            let store = stage
                .get_or_create_zone(
                    &CacheZoneId::Host("example.com".to_string()),
                    &leader.configuration,
                )
                .await;
            let leader_request = leader.req.as_ref().unwrap();
            store.insert_with_request(
                StoredEntry {
                    scope: CacheScope::Public,
                    base_key: build_base_key(
                        HTTPS,
                        leader_request.headers(),
                        None,
                        leader_request.uri(),
                    ),
                    vary: VaryRule::default(),
                    status: http::StatusCode::OK,
                    headers: Arc::new(HeaderMap::new()),
                    body: None,
                    lsc_cookies: Arc::new(Vec::new()),
                    created_at: Instant::now().checked_sub(Duration::from_secs(2)).unwrap(),
                    ttl: Duration::from_secs(1),
                    private_key: None,
                    tags: Vec::new(),
                    purge_url: "/hung-leader".to_string(),
                    purge_host: "example.com".to_string(),
                    etag: None,
                    last_modified: None,
                    stale_while_revalidate: None,
                    stale_if_error: None,
                    must_revalidate: false,
                    answers_authorized: true,
                },
                None,
                &HeaderMap::new(),
                &AHashMap::default(),
                &FxHashMap::default(),
            );

            // The leader's fetch stays in flight while its context lives.
            stage.run(&mut leader).await.unwrap();
            assert!(led_key(&leader).is_some());
            assert_eq!(store.active_locks(), 1);

            let mut follower = request();
            stage.run(&mut follower).await.unwrap();
            assert_eq!(led_key(&follower), None);
            assert_eq!(store.active_locks(), 1);
        });
}

#[test]
fn config_cache_is_keyed_per_configuration_and_cleared_on_reload() {
    use ferric_core::config::layer::LayeredConfiguration;
    use rustc_hash::FxHashMap;
    use std::sync::Arc;

    fn layered_config(max_response_size: u64) -> LayeredConfiguration {
        let entry = ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::Number(
                i64::try_from(max_response_size).unwrap(),
                None,
            )],
            children: None,
            span: None,
        };

        let mut inner_directives = FxHashMap::default();
        inner_directives.insert("max_response_size".to_string(), vec![entry]);
        let inner_block = ServerConfigurationBlock {
            directives: Arc::new(inner_directives),
            matchers: FxHashMap::default(),
            span: None,
        };

        let mut outer_directives = FxHashMap::default();
        outer_directives.insert(
            "cache".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![],
                children: Some(inner_block),
                span: None,
            }],
        );
        let block = ServerConfigurationBlock {
            directives: Arc::new(outer_directives),
            matchers: FxHashMap::default(),
            span: None,
        };

        let mut layered = LayeredConfiguration::new();
        // The global layer comes first and never enables caching.
        layered.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(FxHashMap::default()),
            matchers: FxHashMap::default(),
            span: None,
        }));
        layered.add_layer(Arc::new(block));
        layered
    }

    let stage = HttpCacheStage::new(
        crate::store::persist::writer::PersistManager::new(),
        Arc::new(std::sync::OnceLock::new()),
    );
    let mut ctx_a = test_context("/a");
    ctx_a.matched_host = Some("a.example.com".to_string());
    ctx_a.configuration = layered_config(1024);
    let mut ctx_b = test_context("/b");
    ctx_b.matched_host = Some("b.example.com".to_string());
    ctx_b.configuration = layered_config(2048);

    let config_a = stage.get_config(&ctx_a);
    assert_eq!(config_a.max_response_size, 1024);
    assert!(config_a.enabled);
    assert_eq!(stage.configs.len(), 1);

    let config_b = stage.get_config(&ctx_b);
    assert_eq!(config_b.max_response_size, 2048);
    assert_eq!(stage.configs.len(), 2);

    assert_eq!(stage.get_config(&ctx_a).max_response_size, 1024);
    assert_eq!(stage.configs.len(), 2);

    ferric_core::admin::ADMIN_METRICS
        .reload_metrics
        .write()
        .active_generation += 1;

    assert_eq!(stage.get_config(&ctx_b).max_response_size, 2048);
    assert_eq!(stage.configs.len(), 1);
}

#[test]
fn if_none_match_follows_rfc_9110() {
    use http::{HeaderValue, Method};

    fn not_modified(lines: &[&[u8]], stored: Option<&'static [u8]>) -> bool {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(
                header::IF_NONE_MATCH,
                HeaderValue::from_bytes(line).unwrap(),
            );
        }
        let stored = stored.map(|value| HeaderValue::from_bytes(value).unwrap());
        client_conditionals_indicate_not_modified(&Method::GET, &headers, stored.as_ref(), None)
    }

    // A comma inside an opaque tag (etagc allows it) is part of the tag.
    assert!(not_modified(&[b"\"a,b\""], Some(b"\"a,b\"")));
    assert!(!not_modified(&[b"\"a,b\""], Some(b"\"a\"")));
    assert!(!not_modified(&[b"\"x\", \"a,b\""], Some(b"\"b\"")));
    // Every line is read.
    assert!(not_modified(&[b"\"x\"", b"\"v1\""], Some(b"\"v1\"")));
    // obs-text in a tag.
    assert!(not_modified(&[b"\"caf\xe9\""], Some(b"\"caf\xe9\"")));
    // Weak comparison either way.
    assert!(not_modified(&[b"\"v1\""], Some(b"W/\"v1\"")));
    // `*` matches a stored representation even without an ETag.
    assert!(not_modified(&[b"*"], None));
    // Invalid fields never match.
    for invalid in [&b"v1"[..], b"\"v1\" \"v2\"", b"*, \"v1\"", b"w/\"v1\""] {
        assert!(!not_modified(&[invalid], Some(b"\"v1\"")), "{invalid:?}");
    }
    // `*` must stand alone: repeated, or across lines, it is invalid.
    assert!(!not_modified(&[b"*, *"], Some(b"\"v1\"")));
    assert!(!not_modified(&[b"*", b"*"], Some(b"\"v1\"")));
    assert!(!not_modified(&[b"*", b"\"v1\""], Some(b"\"v1\"")));
    // A stored ETag that is not an entity tag matches no tag.
    assert!(!not_modified(&[b"\"v1\""], Some(b"v1")));
}

#[test]
fn if_modified_since_needs_one_valid_date() {
    use http::{HeaderValue, Method};

    let last_modified = HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT");
    let check = |lines: &[&'static str], method: Method| {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(header::IF_MODIFIED_SINCE, HeaderValue::from_static(line));
        }
        client_conditionals_indicate_not_modified(&method, &headers, None, Some(&last_modified))
    };
    let later = "Thu, 22 Oct 2015 07:28:00 GMT";
    assert!(check(&[later], Method::GET));
    assert!(check(&[later], Method::HEAD));
    // RFC 9110 section 13.1.3: more than one member, or an invalid date,
    // means the field is ignored.
    assert!(!check(&[later, later], Method::GET));
    assert!(!check(&["yesterday"], Method::GET));
    assert!(!check(&[later], Method::POST));
    // An invalid If-None-Match still takes precedence.
    let mut headers = HeaderMap::new();
    headers.insert(header::IF_NONE_MATCH, HeaderValue::from_static("v1"));
    headers.insert(header::IF_MODIFIED_SINCE, HeaderValue::from_static(later));
    assert!(!client_conditionals_indicate_not_modified(
        &Method::GET,
        &headers,
        None,
        Some(&last_modified)
    ));
}

fn block_on(future: impl Future<Output = ()> + 'static) {
    zincio::RuntimeBuilder::new()
        .enable_timer(true)
        .build()
        .unwrap()
        .block_on(future);
}

fn test_stage() -> HttpCacheStage {
    HttpCacheStage::new(
        crate::store::persist::writer::PersistManager::new(),
        Arc::new(OnceLock::new()),
    )
}

fn cached_context(path: &str, headers: &[(&'static str, &str)]) -> HttpContext {
    let mut ctx = test_context(path);
    ctx.configuration = config_with_coalesce_timeout(Some(0));
    let request_headers = ctx.req.as_mut().unwrap().headers_mut();
    for (name, value) in headers {
        request_headers.append(*name, http::HeaderValue::from_str(value).unwrap());
    }
    ctx
}

fn upstream_response(
    status: http::StatusCode,
    headers: &[(&'static str, &str)],
    body: &str,
) -> HttpResponse {
    let mut response = http::Response::builder().status(status);
    for (name, value) in headers {
        response = response.header(*name, *value);
    }
    HttpResponse::Custom(
        response
            .body(
                http_body_util::Full::new(bytes::Bytes::copy_from_slice(body.as_bytes()))
                    .map_err(|error: std::convert::Infallible| match error {})
                    .boxed_unsync(),
            )
            .unwrap(),
    )
}

/// Runs a request through the stage, with `upstream` as the answer of the
/// later stages. Returns whether the upstream was asked, the status and the
/// body.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; the test runs on one thread"
)]
async fn exchange(
    stage: &HttpCacheStage,
    ctx: &mut HttpContext,
    upstream: HttpResponse,
) -> (bool, http::StatusCode, String) {
    let (asked_upstream, response) = exchange_response(stage, ctx, upstream).await;
    (asked_upstream, response.status(), response.into_body())
}

/// [`exchange`], with the whole response.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; the test runs on one thread"
)]
async fn exchange_response(
    stage: &HttpCacheStage,
    ctx: &mut HttpContext,
    upstream: HttpResponse,
) -> (bool, http::Response<String>) {
    let asked_upstream = match stage.run(ctx).await.unwrap() {
        StageOutcome::Continue => {
            ctx.res = Some(upstream);
            true
        }
        StageOutcome::Stop => false,
    };
    stage.run_inverse(ctx).await.unwrap();
    let response = match ctx.res.take() {
        Some(HttpResponse::Custom(response)) => {
            let (parts, body) = response.into_parts();
            let body = body.collect().await.unwrap().to_bytes();
            http::Response::from_parts(parts, String::from_utf8(body.to_vec()).unwrap())
        }
        Some(HttpResponse::BuiltinError(status, headers)) => {
            let mut response = http::Response::new(String::new());
            *response.status_mut() = http::StatusCode::from_u16(status).unwrap();
            *response.headers_mut() = headers.unwrap_or_default();
            response
        }
        Some(HttpResponse::Abort) | None => panic!("no response"),
    };
    (asked_upstream, response)
}

// `auth_to { copy X-Auth-User }` sets the identity header before the cache
// reads the request, so `Vary` on it separates users.
#[test]
fn vary_on_a_copied_identity_header_separates_users() {
    block_on(async {
        let stage = test_stage();
        let vary = [
            ("cache-control", "public, max-age=60"),
            ("vary", "X-Auth-User"),
        ];
        for user in ["alice", "bob"] {
            let mut ctx = cached_context("/account", &[("x-auth-user", user)]);
            let upstream = upstream_response(http::StatusCode::OK, &vary, user);
            let (asked_upstream, _, body) = exchange(&stage, &mut ctx, upstream).await;
            assert!(asked_upstream, "{user}");
            assert_eq!(body, user);
        }
        let mut ctx = cached_context("/account", &[("x-auth-user", "alice")]);
        let unused = upstream_response(http::StatusCode::OK, &[], "unused");
        let (asked_upstream, _, body) = exchange(&stage, &mut ctx, unused).await;
        assert!(!asked_upstream);
        assert_eq!(body, "alice");
    });
}

#[test]
fn location_cache_settings_apply_whichever_request_comes_first() {
    let mut host = test_context("/");
    let host_configuration = config_with_coalesce_timeout(None);
    let mut location_configuration = host_configuration.clone();
    location_configuration.add_layer(Arc::new(ServerConfigurationBlock {
        directives: Arc::new(FxHashMap::from_iter([(
            "cache".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Boolean(false, None)],
                children: None,
                span: None,
            }],
        )])),
        matchers: FxHashMap::default(),
        span: None,
    }));
    host.configuration = host_configuration;
    let mut location = test_context("/admin");
    location.configuration = location_configuration;

    let stage = test_stage();
    assert!(stage.get_config(&host).enabled);
    assert!(!stage.get_config(&location).enabled);

    let stage = test_stage();
    assert!(!stage.get_config(&location).enabled);
    assert!(stage.get_config(&host).enabled);
}

#[test]
fn absent_empty_and_non_ascii_vary_headers_get_different_variants() {
    block_on(async {
        let stage = test_stage();
        let vary = [("cache-control", "public, max-age=60"), ("vary", "X-V")];
        let requests: [&[&[u8]]; 5] = [
            &[],
            &[b""],
            &[b"\xe9\xe9"],
            &[b"\xe8\xe8"],
            &[b"\\xe9\\xe9"],
        ];
        for (index, values) in requests.iter().enumerate() {
            let mut ctx = cached_context("/vary", &[]);
            let headers = ctx.req.as_mut().unwrap().headers_mut();
            for value in *values {
                headers.append("x-v", http::HeaderValue::from_bytes(value).unwrap());
            }
            let body = format!("variant {index}");
            let upstream = upstream_response(http::StatusCode::OK, &vary, &body);
            let answer = exchange(&stage, &mut ctx, upstream).await;
            assert_eq!(answer, (true, http::StatusCode::OK, body), "{values:?}");
        }
    });
}

#[test]
fn a_non_ascii_cookie_does_not_hide_the_others() {
    use super::key::parse_cookies;

    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        http::HeaderValue::from_bytes(b"logged_in=alice; n=Jos\xe9; e=").unwrap(),
    );
    let cookies = parse_cookies(&headers);
    assert_eq!(cookies.get("logged_in").map(String::as_str), Some("alice"));
    assert_eq!(cookies.get("n").map(String::as_str), Some("Jos\\xe9"));
    assert_eq!(cookies.get("e").map(String::as_str), Some(""));
}

#[test]
fn a_non_ascii_host_is_part_of_the_base_key() {
    let base_key = |host: &[u8]| {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, http::HeaderValue::from_bytes(host).unwrap());
        build_base_key(HTTPS, &headers, None, &http::Uri::from_static("/"))
    };
    assert_ne!(base_key(b"\xe9.test"), base_key(b"\xe8.test"));
    assert_eq!(
        base_key(b"Example.COM"),
        "https://example.com\x00443\x005e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e\0\0\0/"
    );
}

#[test]
fn a_304_to_a_client_conditional_is_not_stored() {
    block_on(async {
        let stage = test_stage();
        let headers = [("cache-control", "public, max-age=600"), ("etag", "\"v1\"")];
        let mut ctx = cached_context("/page", &[("if-none-match", "\"v1\"")]);
        let not_modified = upstream_response(http::StatusCode::NOT_MODIFIED, &headers, "");
        let answer = exchange(&stage, &mut ctx, not_modified).await;
        assert_eq!(
            answer,
            (true, http::StatusCode::NOT_MODIFIED, String::new())
        );

        let mut ctx = cached_context("/page", &[]);
        let full = upstream_response(http::StatusCode::OK, &headers, "page");
        let answer = exchange(&stage, &mut ctx, full).await;
        assert_eq!(answer, (true, http::StatusCode::OK, "page".to_string()));
    });
}

#[test]
fn a_304_that_forbids_shared_reuse_drops_the_entry() {
    for (cache_control, stays) in [
        ("private, max-age=600", false),
        ("private", false),
        ("no-store, max-age=600", false),
        ("no-cache, max-age=600", false),
        ("public, max-age=600", true),
    ] {
        block_on(async move {
            let stage = test_stage();
            let stored = [("cache-control", "public, max-age=600"), ("etag", "\"v1\"")];
            let mut ctx = cached_context("/page", &[]);
            let upstream = upstream_response(http::StatusCode::OK, &stored, "stored");
            exchange(&stage, &mut ctx, upstream).await;

            let mut ctx = cached_context("/page", &[("cache-control", "no-cache")]);
            let update = [("cache-control", cache_control), ("etag", "\"v1\"")];
            let upstream = upstream_response(http::StatusCode::NOT_MODIFIED, &update, "");
            let answer = exchange(&stage, &mut ctx, upstream).await;
            assert_eq!(answer, (true, http::StatusCode::OK, "stored".to_string()));

            let mut ctx = cached_context("/page", &[]);
            let upstream = upstream_response(http::StatusCode::OK, &stored, "fresh");
            let (asked_upstream, _, body) = exchange(&stage, &mut ctx, upstream).await;
            assert_eq!(asked_upstream, !stays, "{cache_control}");
            assert_eq!(body, if stays { "stored" } else { "fresh" });
        });
    }
}

#[test]
fn a_304_with_a_litespeed_private_directive_drops_the_public_entry() {
    use crate::lscache::LiteSpeedCacheControl;
    use crate::policy::reuse_after_revalidation;

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        http::HeaderValue::from_static("public, max-age=600"),
    );
    let ls_control = LiteSpeedCacheControl {
        private: true,
        ..LiteSpeedCacheControl::default()
    };
    let reuse = |scope, is_override| {
        reuse_after_revalidation(
            scope,
            http::StatusCode::OK,
            &headers,
            Some(&ls_control),
            is_override,
        )
    };
    assert_eq!(reuse(CacheScope::Public, true), None);
    assert!(reuse(CacheScope::Private, true).is_some());
    assert!(reuse(CacheScope::Public, false).is_some());
}

// Requirement: `stored` says that the response was stored (RFC 9211 section 2.5).
#[test]
fn a_zone_for_no_entries_is_not_reported_as_storing() {
    block_on(async {
        let stage = test_stage();
        let mut ctx = cached_context("/page", &[]);
        let none = ServerConfigurationValue::Number(0, None);
        ctx.configuration = cache_configuration([("max_entries", none)]);
        let cacheable = [("cache-control", "public, max-age=600")];
        let upstream = upstream_response(http::StatusCode::OK, &cacheable, "page");
        let (_, response) = exchange_response(&stage, &mut ctx, upstream).await;
        assert_eq!(
            response.headers()["cache-status"],
            "FerricCache; fwd=uri-miss; stored=?0; detail=zone-without-capacity"
        );
        assert_eq!(response.body(), "page");
    });
}

// Requirement: a reload releases the zones that no request can use any more, and
// their responses are on disk for a later configuration.
#[test]
fn a_zone_that_is_no_longer_configured_is_released() {
    let dir = tempfile::tempdir().unwrap();
    let persist = ServerConfigurationValue::String(dir.path().display().to_string(), None);
    block_on(async move {
        let stage = test_stage();
        let removed = CacheZoneId::Host("example.com".to_string());
        let kept = CacheZoneId::Host("example.org".to_string());
        let mut ctx = cached_context("/page", &[]);
        ctx.configuration = cache_configuration([("persist", persist)]);
        let cacheable = [("cache-control", "public, max-age=600")];
        let upstream = upstream_response(http::StatusCode::OK, &cacheable, "page");
        exchange(&stage, &mut ctx, upstream).await;
        let store = stage.get_or_create_zone(&removed, &ctx.configuration).await;
        assert_eq!(store.len(), 1);
        let released = Arc::downgrade(&store);
        drop(store);
        let other = stage.get_or_create_zone(&kept, &ctx.configuration).await;

        stage
            .release_zones_except(&std::collections::HashSet::from([kept.clone()]))
            .await;
        assert!(released.upgrade().is_none());
        assert!(Arc::ptr_eq(
            &other,
            &stage.get_or_create_zone(&kept, &ctx.configuration).await
        ));
        let restored = stage.get_or_create_zone(&removed, &ctx.configuration).await;
        assert_eq!(restored.len(), 1);
    });
}

#[test]
fn an_only_if_cached_504_does_not_keep_the_fetch_lead() {
    // RFC 9111 section 5.2.1.7: the answer is a stored response, and the stale one can
    // be used in its window.
    for (cache_control, expected) in [
        ("public, max-age=0", http::StatusCode::GATEWAY_TIMEOUT),
        (
            "public, max-age=0, stale-while-revalidate=600",
            http::StatusCode::OK,
        ),
    ] {
        block_on(async move {
            let stage = test_stage();
            let mut ctx = cached_context("/page", &[]);
            let upstream = upstream_response(
                http::StatusCode::OK,
                &[("cache-control", cache_control)],
                "stored",
            );
            exchange(&stage, &mut ctx, upstream).await;

            let mut ctx = cached_context("/page", &[("cache-control", "only-if-cached")]);
            let unused = upstream_response(http::StatusCode::OK, &[], "unused");
            let (asked_upstream, status, _) = exchange(&stage, &mut ctx, unused).await;
            assert!(!asked_upstream);
            assert_eq!(status, expected);
            assert!(ctx.background.is_none());

            let zone = CacheZoneId::Host("example.com".to_string());
            let store = stage.get_or_create_zone(&zone, &ctx.configuration).await;
            assert_eq!(store.active_locks(), 0, "{cache_control}");
        });
    }
}

#[test]
fn revalidation_sends_only_the_validators_of_the_entry() {
    let client_conditionals = [
        ("cache-control", "no-cache"),
        ("if-none-match", "*"),
        ("if-modified-since", "Wed, 21 Oct 2015 07:28:00 GMT"),
        ("if-match", "\"client\""),
    ];
    for (validator, expected_etag) in [
        (("x-none", "1"), None),
        (("etag", "\"v1\""), Some("\"v1\"")),
    ] {
        block_on(async move {
            let stage = test_stage();
            let mut ctx = cached_context("/page", &[]);
            let stored = [("cache-control", "public, max-age=600"), validator];
            let upstream = upstream_response(http::StatusCode::OK, &stored, "stored");
            exchange(&stage, &mut ctx, upstream).await;

            let mut ctx = cached_context("/page", &client_conditionals);
            stage.run(&mut ctx).await.unwrap();
            let sent = ctx.req.as_ref().unwrap().headers();
            let field = |name: header::HeaderName| {
                sent.get(name)
                    .map(|value| value.to_str().unwrap().to_string())
            };
            assert_eq!(field(header::IF_NONE_MATCH).as_deref(), expected_etag);
            assert_eq!(field(header::IF_MODIFIED_SINCE), None);
            // Not about a cached copy: the origin must still check it.
            assert_eq!(field(header::IF_MATCH).as_deref(), Some("\"client\""));
        });
    }
}

#[test]
fn a_private_purge_without_an_identity_removes_nothing() {
    block_on(async {
        let stage = test_stage();
        let mut asked = Vec::new();
        for purge in ["private, *", "private, stale, *"] {
            let as_alice = || {
                let mut ctx = cached_context("/account", &[]);
                ctx.auth_user = Some("alice".to_string());
                ctx
            };
            let private = [("cache-control", "private, max-age=60")];
            let page = || upstream_response(http::StatusCode::OK, &private, "alice");
            exchange(&stage, &mut as_alice(), page()).await;

            // An anonymous visitor makes the application purge "its" entries.
            let mut anonymous = cached_context("/logout", &[]);
            let logout = upstream_response(
                http::StatusCode::OK,
                &[("x-litespeed-purge", purge), ("cache-control", "no-store")],
                "bye",
            );
            exchange(&stage, &mut anonymous, logout).await;

            asked.push(exchange(&stage, &mut as_alice(), page()).await.0);
        }
        assert_eq!(asked, [false, false]);
    });
}

// Requirement: a `private` response is only reused for the user it was made for. Users can
// share the value of a vary cookie, so it does not identify one.
#[test]
fn a_shared_vary_cookie_does_not_share_private_responses() {
    block_on(async {
        let stage = test_stage();
        for cookie in ["logged_in=1", "_lscache_vary=logged-in"] {
            for user in ["alice", "bob"] {
                let mut ctx = cached_context("/account", &[("cookie", cookie)]);
                ctx.configuration = cache_configuration([(
                    "vary_cookies",
                    ServerConfigurationValue::String("logged_in".to_string(), None),
                )]);
                let private = [("cache-control", "private, max-age=60")];
                let upstream = upstream_response(http::StatusCode::OK, &private, user);
                let answer = exchange(&stage, &mut ctx, upstream).await;
                let expected = (true, http::StatusCode::OK, user.to_string());
                assert_eq!(answer, expected, "{cookie}");
            }
        }
    });
}

#[test]
fn a_session_cookie_or_a_user_gets_its_own_private_response() {
    block_on(async {
        let stage = test_stage();
        let context = |session: Option<&str>, user: Option<&str>| {
            let cookie = session.map(|id| format!("logged_in=1; PHPSESSID={id}"));
            let headers: Vec<_> = cookie.iter().map(|it| ("cookie", it.as_str())).collect();
            let mut ctx = cached_context("/account", &headers);
            ctx.auth_user = user.map(str::to_string);
            ctx
        };
        let clients = [
            (Some("alice-0123456789"), None),
            (Some("bob-0123456789ab"), None),
            (None, Some("alice")),
            (None, Some("bob")),
        ];
        for first in [true, false] {
            for (index, (session, user)) in clients.iter().enumerate() {
                let private = [("cache-control", "private, max-age=60")];
                let body = format!("client {index}");
                let upstream = upstream_response(http::StatusCode::OK, &private, &body);
                let answer = exchange(&stage, &mut context(*session, *user), upstream).await;
                assert_eq!(answer, (first, http::StatusCode::OK, body));
            }
        }
    });
}

// Requirement: applications read the first or the last value of a repeated cookie, so requests
// that differ in any of them never share a response.
#[test]
fn every_value_of_a_repeated_cookie_is_part_of_the_key() {
    block_on(async {
        let stage = test_stage();
        let requests: [&[&str]; 9] = [
            &["lang=2"],
            &["lang=1; lang=2"],
            &["lang=2; lang=1"],
            &["lang=3", "lang=2"],
            &["lang=1; lang=2; lang=2"],
            &["lang=12"],
            &[],
            &["lang"],
            &["lang; lang"],
        ];
        for (index, lines) in requests.iter().enumerate() {
            let headers: Vec<_> = lines.iter().map(|line| ("cookie", *line)).collect();
            let mut ctx = cached_context("/page", &headers);
            ctx.configuration = cache_configuration([(
                "vary_cookies",
                ServerConfigurationValue::String("lang".to_string(), None),
            )]);
            let public = [("cache-control", "public, max-age=60")];
            let body = format!("variant {index}");
            let upstream = upstream_response(http::StatusCode::OK, &public, &body);
            let answer = exchange(&stage, &mut ctx, upstream).await;
            assert_eq!(answer, (true, http::StatusCode::OK, body), "{lines:?}");
        }
    });
}

#[test]
fn a_repeated_session_cookie_does_not_match_the_session_of_another_user() {
    use super::key::parse_cookies;

    let key = |cookie: &str| {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, cookie.parse().unwrap());
        build_private_cache_key(&parse_cookies(&headers), None)
    };
    let (alice, bob) = ("PHPSESSID=alice-0123456789", "PHPSESSID=bob-0123456789ab");
    let both = key(&format!("{alice}; {bob}"));
    assert!(both.is_some());
    assert_ne!(both, key(alice));
    assert_ne!(both, key(bob));
    // Two short values do not add up to a session.
    assert_eq!(key("PHPSESSID=guest-01; PHPSESSID=guest-02"), None);
}

// Requirement: a `Host` that holds a part of the path never shares a key with
// another host's path, whichever request comes first.
#[test]
fn the_host_and_the_path_do_not_run_together_in_the_key() {
    use super::key::cache_key_fingerprint;

    let key = |host: &'static str, path: &'static str| {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, http::HeaderValue::from_static(host));
        build_base_key(HTTPS, &headers, None, &http::Uri::from_static(path))
    };
    let page = key("a.test", "/admin/secret?q=1");
    for (host, path) in [
        ("a.test/admin", "/secret?q=1"),
        ("a.test/admin/secret?q=1", "/"),
    ] {
        assert_ne!(key(host, path), page, "{host}");
    }
    assert!(cache_key_fingerprint(&page).starts_with("https://a.test/admin/secret q="));
}

// Requirement: a `handle_error` block runs under other rules than the page it
// replaces, for example without its `auth_to`, so it neither reads nor changes
// the entry of the page.
#[test]
fn error_handling_does_not_use_the_cache() {
    block_on(async {
        let public = [("cache-control", "public, max-age=60")];
        let error_handling = |headers: &[(&'static str, &str)]| {
            let mut ctx = cached_context("/page", headers);
            ctx.previous_error = Some(401);
            ctx
        };
        let ok = http::StatusCode::OK;

        let stage = test_stage();
        let login = || upstream_response(ok, &public, "login");
        let page = || upstream_response(ok, &public, "page");
        let answer = exchange(&stage, &mut error_handling(&[]), login()).await;
        assert_eq!(answer, (true, ok, "login".to_string()));
        // The login page was not stored for the URL.
        let answer = exchange(&stage, &mut cached_context("/page", &[]), page()).await;
        assert_eq!(answer, (true, ok, "page".to_string()));
        // The stored page does not replace the login page.
        for headers in [&[][..], &[("cache-control", "only-if-cached")][..]] {
            let answer = exchange(&stage, &mut error_handling(headers), login()).await;
            assert_eq!(answer, (true, ok, "login".to_string()));
        }
        let mut purge = error_handling(&[]);
        purge.configuration = cache_configuration([
            (
                "purge_method",
                ServerConfigurationValue::Boolean(true, None),
            ),
            (
                "purge_allowed_ips",
                ServerConfigurationValue::String("127.0.0.2".to_string(), None),
            ),
        ]);
        *purge.req.as_mut().unwrap().method_mut() = http::Method::from_bytes(b"PURGE").unwrap();
        let answer = exchange(&stage, &mut purge, login()).await;
        assert_eq!(answer, (true, ok, "login".to_string()));
        let answer = exchange(&stage, &mut cached_context("/page", &[]), login()).await;
        assert_eq!(answer, (false, ok, "page".to_string()));
    });
}

#[test]
fn a_failed_error_handler_does_not_get_the_stale_page() {
    block_on(async {
        let stage = test_stage();
        let expired = [(
            "cache-control",
            "public, max-age=0, stale-while-revalidate=60, stale-if-error=60",
        )];
        let bad_gateway = || upstream_response(http::StatusCode::BAD_GATEWAY, &[], "failed");
        let page = upstream_response(http::StatusCode::OK, &expired, "page");
        exchange(&stage, &mut cached_context("/page", &[]), page).await;

        let mut ctx = cached_context("/page", &[]);
        ctx.previous_error = Some(401);
        let (_, status, body) = exchange(&stage, &mut ctx, bad_gateway()).await;
        assert_eq!((status.as_u16(), body.as_str()), (502, "failed"));

        let mut ctx = cached_context("/page", &[]);
        let (_, status, body) = exchange(&stage, &mut ctx, bad_gateway()).await;
        assert_eq!((status.as_u16(), body.as_str()), (200, "page"));
    });
}

#[test]
fn a_304_that_varies_on_more_drops_the_entry() {
    for (stored_vary, updated_vary, stays) in [
        (None, Some("X-User"), false),
        (Some("Accept"), Some("Accept, X-User"), false),
        (None, Some("*"), false),
        (Some("X-User, Accept"), Some("x-user"), true),
        (Some("X-User"), None, true),
    ] {
        block_on(async move {
            let headers = |vary: Option<&'static str>| {
                let mut headers = vec![("cache-control", "public, max-age=600")];
                headers.extend(vary.map(|names| ("vary", names)));
                headers
            };
            let stage = test_stage();
            let ok = http::StatusCode::OK;
            let user = |name| [("x-user", name)];
            let mut ctx = cached_context("/page", &user("alice"));
            let upstream = upstream_response(ok, &headers(stored_vary), "alice");
            exchange(&stage, &mut ctx, upstream).await;

            let revalidation = [("x-user", "alice"), ("cache-control", "no-cache")];
            let mut ctx = cached_context("/page", &revalidation);
            let not_modified = http::StatusCode::NOT_MODIFIED;
            let upstream = upstream_response(not_modified, &headers(updated_vary), "");
            let answer = exchange(&stage, &mut ctx, upstream).await;
            assert_eq!(answer, (true, ok, "alice".to_string()));

            let mut ctx = cached_context("/page", &user("bob"));
            let upstream = upstream_response(ok, &headers(updated_vary), "bob");
            let answer = exchange(&stage, &mut ctx, upstream).await;
            assert_eq!(answer, (true, ok, "bob".to_string()), "{updated_vary:?}");

            let mut ctx = cached_context("/page", &user("alice"));
            let upstream = upstream_response(ok, &headers(updated_vary), "fresh");
            let (asked_upstream, _, _) = exchange(&stage, &mut ctx, upstream).await;
            assert_eq!(asked_upstream, !stays, "{updated_vary:?}");
        });
    }
}

// Requirement: PHP reads `logged.in` as `logged_in`, so the response to such a
// request is not stored as the one for a client without the cookie.
#[test]
fn a_cookie_that_php_reads_as_a_vary_cookie_prevents_storing() {
    for (cookie, stored) in [
        ("logged.in=1", false),
        ("logged in=1", false),
        ("logged[in=1", false),
        ("logged_in[x]=1", false),
        ("_lscache_vary[x]=1", true),
        ("logged.in=1; logged_in=0", false),
        (".lscache_vary=1", false),
        ("logged_in=1", true),
        ("_lscache_vary=1", true),
        ("logged-in=1; other.name=1", true),
    ] {
        block_on(async move {
            let stage = test_stage();
            let public = [("cache-control", "public, max-age=60")];
            for asked_upstream in [true, !stored] {
                let mut ctx = cached_context("/page", &[("cookie", cookie)]);
                ctx.configuration = cache_configuration([
                    (
                        "vary_cookies",
                        ServerConfigurationValue::String("logged_in".to_string(), None),
                    ),
                    (
                        "litespeed_override_cache_control",
                        ServerConfigurationValue::Boolean(true, None),
                    ),
                ]);
                let upstream = upstream_response(http::StatusCode::OK, &public, "page");
                let answer = exchange(&stage, &mut ctx, upstream).await;
                let expected = (asked_upstream, http::StatusCode::OK, "page".to_string());
                assert_eq!(answer, expected, "{cookie}");
            }
        });
    }
}

/// A configuration that enables the cache and has the given flags.
fn listener_configuration(flags: &[&str]) -> LayeredConfiguration {
    let mut configuration = cache_configuration([
        (
            "purge_method",
            ServerConfigurationValue::Boolean(true, None),
        ),
        (
            "purge_allowed_ips",
            ServerConfigurationValue::String("127.0.0.2".to_string(), None),
        ),
    ]);
    let directives = flags
        .iter()
        .map(|name| {
            (
                (*name).to_string(),
                vec![ServerConfigurationDirectiveEntry::default()],
            )
        })
        .collect();
    configuration.add_layer(Arc::new(ServerConfigurationBlock {
        directives: Arc::new(directives),
        ..Default::default()
    }));
    configuration
}

/// A request that came to `local_address`, or to a Unix socket.
fn listener_request(
    method: &str,
    target: &str,
    host: Option<&str>,
    local_address: Option<&str>,
    configuration: &LayeredConfiguration,
) -> HttpContext {
    let mut ctx = test_context(target);
    ctx.hostname = None;
    ctx.encrypted = false;
    ctx.local_address = local_address.map(|address| address.parse().unwrap());
    ctx.listener_port = ctx.local_address.map(|address| address.port());
    ctx.configuration = configuration.clone();
    let request = ctx.req.as_mut().unwrap();
    *request.method_mut() = http::Method::from_bytes(method.as_bytes()).unwrap();
    let headers = request.headers_mut();
    headers.remove(header::HOST);
    if let Some(host) = host {
        headers.insert(header::HOST, http::HeaderValue::from_str(host).unwrap());
    }
    ctx
}

fn public_page(body: &str) -> HttpResponse {
    upstream_response(
        http::StatusCode::OK,
        &[("cache-control", "public, max-age=60")],
        body,
    )
}

/// Whether the second request is answered with what the first one stored.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; the test runs on one thread"
)]
async fn is_shared(first: HttpContext, second: HttpContext) -> bool {
    let stage = test_stage();
    let (mut first, mut second) = (first, second);
    exchange(&stage, &mut first, public_page("first")).await;
    let (asked_upstream, _, body) = exchange(&stage, &mut second, public_page("second")).await;
    assert_eq!(body == "first", !asked_upstream);
    !asked_upstream
}

// Requirement: a forward proxy fetches from the request target, so a `Host` that
// names another site neither stores nor reads the entry of that site (RFC 9112
// section 3.2.2).
#[test]
fn a_forward_proxy_response_is_not_stored_for_the_host_header() {
    block_on(async {
        let proxy = listener_configuration(&["forward_proxy"]);
        let get = |target: &str, host| {
            listener_request("GET", target, Some(host), Some("192.0.2.1:18301"), &proxy)
        };
        let good = "http://good.test/page";
        let evil = "http://evil.test/page";
        for (first, second) in [
            (get(evil, "good.test"), get(good, "good.test")),
            (get(evil, "good.test"), get(evil, "evil.test")),
            (get(good, "good.test"), get(good, "evil.test")),
            (get(good, "good.test"), get(good, "good.test:81")),
            // The block can serve a path itself.
            (get(good, "good.test"), get("/page", "good.test")),
            // HTTPS and HTTP origins of one name.
            (
                get("http://good.test:443/page", "good.test:443"),
                get("https://good.test:443/page", "good.test:443"),
            ),
        ] {
            assert!(!is_shared(first, second).await);
        }
        assert!(is_shared(get(good, "good.test"), get(good, "Good.Test")).await);
        assert!(
            is_shared(
                get("http://good.test:80/page", "good.test"),
                get("http://good.test:80/page", "good.test")
            )
            .await
        );
    });
}

// Requirement: an entry is only used on the listener that stored it, whatever
// port `Host` names, because the other one can have other access rules.
#[test]
fn listeners_do_not_share_entries() {
    block_on(async {
        let open = listener_configuration(&[]);
        let host = Some("a.test:18303");
        let get = |address| listener_request("GET", "/s", host, address, &open);
        assert!(!is_shared(get(Some("192.0.2.1:18303")), get(Some("192.0.2.1:18302"))).await);
        assert!(!is_shared(get(Some("192.0.2.1:18303")), get(None)).await);
        assert!(
            is_shared(
                get(Some("192.0.2.1:18303")),
                get(Some("[2001:db8::1]:18303"))
            )
            .await
        );
        assert!(is_shared(get(None), get(None)).await);
    });
}

// Requirement: HTTP/2 and HTTP/3 name the site in every target, and share the
// entries of HTTP/1.1 on the same port.
#[test]
fn http_versions_share_entries() {
    block_on(async {
        let site = listener_configuration(&[]);
        let proxy = listener_configuration(&["forward_proxy"]);
        let get = |target: &str, version, configuration| {
            let address = Some("192.0.2.1:443");
            let mut ctx = listener_request("GET", target, Some("a.test"), address, configuration);
            ctx.encrypted = true;
            *ctx.req.as_mut().unwrap().version_mut() = version;
            ctx
        };
        for version in [http::Version::HTTP_2, http::Version::HTTP_3] {
            let absolute = |configuration| get("https://a.test/", version, configuration);
            let path = |configuration| get("/", http::Version::HTTP_11, configuration);
            assert!(is_shared(path(&site), absolute(&site)).await);
            assert!(!is_shared(path(&proxy), absolute(&proxy)).await);
        }
    });
}

fn configuration_id(byte: u8) -> ConfigurationId {
    ConfigurationId::from_bytes([byte; 16])
}

// Requirement: clients that match different `if` branches or host blocks never
// share an entry, and clients that match the same ones do. A request without a
// known configuration shares with none.
#[test]
fn requests_share_entries_only_within_one_configuration() {
    block_on(async {
        let configuration = listener_configuration(&[]);
        let get = |id| {
            let address = Some("192.0.2.1:80");
            let mut ctx = listener_request("GET", "/s", Some("a.test"), address, &configuration);
            ctx.configuration_id = id;
            ctx
        };
        let ids = [
            Some(configuration_id(0)),
            Some(configuration_id(1)),
            Some(configuration_id(0xff)),
            None,
        ];
        for first in ids {
            for second in ids {
                assert_eq!(
                    is_shared(get(first), get(second)).await,
                    first == second && first.is_some(),
                    "{first:?} {second:?}"
                );
            }
        }

        // Each variant keeps its own response in one store, also while another
        // one is stored.
        let stage = test_stage();
        let answer = async |id, body| exchange(&stage, &mut get(id), public_page(body)).await;
        let [mobile, desktop, ..] = ids;
        assert_eq!(answer(mobile, "mobile").await.2, "mobile");
        assert_eq!(answer(desktop, "desktop").await.2, "desktop");
        for (id, body) in [(mobile, "mobile"), (desktop, "desktop")] {
            let (asked_upstream, _, actual) = answer(id, "new").await;
            assert_eq!((asked_upstream, actual.as_str()), (false, body));
        }
    });
}

/// A request for `/account` on a connection with `certificate`.
fn certificate_request(
    method: &str,
    certificate: Option<&[u8]>,
    headers: &[(&'static str, &str)],
) -> HttpContext {
    let mut ctx = cached_context("/account", headers);
    *ctx.req.as_mut().unwrap().method_mut() = http::Method::from_bytes(method.as_bytes()).unwrap();
    if let Some(certificate) = certificate {
        let chain = [certificate, b"intermediate"].map(|der| der.to_vec().into());
        ctx.insert::<MtlsCertificates>(MtlsCertificates(chain.into()));
    }
    ctx
}

const CERTIFICATES: [Option<&[u8]>; 3] = [Some(b"alice"), Some(b"bob"), None];

// Requirement: the response for one client certificate never answers another
// one or a client without any, whatever the response says. A load balancer with
// one certificate keeps its cache hits.
#[test]
fn clients_share_entries_only_with_the_same_certificate() {
    const SESSION: &[(&str, &str)] = &[("cookie", "phpsessid=0123456789abcdef")];
    for (request_headers, response_headers) in [
        (&[][..], &[("cache-control", "public, max-age=60")][..]),
        // The header that `proxy` adds is not part of the request here.
        (
            &[],
            &[("cache-control", "max-age=60"), ("vary", "X-Client-CN")],
        ),
        // One session can be used with several certificates.
        (SESSION, &[("cache-control", "private, max-age=60")]),
        (
            SESSION,
            &[("x-litespeed-cache-control", "private, max-age=60")],
        ),
    ] {
        block_on(async {
            let stage = test_stage();
            let answer = async |certificate, body| {
                let mut ctx = certificate_request("GET", certificate, request_headers);
                if response_headers[0].0.starts_with("x-litespeed") {
                    let setting = "litespeed_override_cache_control";
                    let enabled = ServerConfigurationValue::Boolean(true, None);
                    ctx.configuration = cache_configuration([(setting, enabled)]);
                }
                let upstream = upstream_response(http::StatusCode::OK, response_headers, body);
                let (asked_upstream, _, body) = exchange(&stage, &mut ctx, upstream).await;
                (asked_upstream, body)
            };
            for (certificate, body) in CERTIFICATES.into_iter().zip(["a", "b", "none"]) {
                assert_eq!(answer(certificate, body).await, (true, body.to_owned()));
            }
            for (certificate, body) in CERTIFICATES.into_iter().zip(["a", "b", "none"]) {
                assert_eq!(answer(certificate, "new").await, (false, body.to_owned()));
            }
        });
    }
}

// Requirement: a client does not wait for the response that is on its way for
// another certificate.
#[test]
fn fetches_for_different_certificates_are_not_coalesced() {
    block_on(async {
        let stage = test_stage();
        let get = |certificate| certificate_request("GET", certificate, &[]);
        for certificate in CERTIFICATES {
            let headers = [("cache-control", "public, max-age=1")];
            let page = upstream_response(http::StatusCode::OK, &headers, "expires");
            assert!(exchange(&stage, &mut get(certificate), page).await.0);
        }
        std::thread::sleep(std::time::Duration::from_millis(1100));

        // The contexts hold the in-flight keys.
        let mut leaders = CERTIFICATES.map(get);
        for leader in &mut leaders {
            stage.run(leader).await.unwrap();
            assert!(led_key(leader).is_some());
        }
        let mut follower = get(CERTIFICATES[0]);
        stage.run(&mut follower).await.unwrap();
        assert_eq!(led_key(&follower), None);
    });
}

// Requirement: a certificate is no identity for `private` responses. That of a
// load balancer stands for all visitors.
#[test]
fn a_certificate_does_not_make_private_responses_storable() {
    block_on(async {
        let stage = test_stage();
        for _ in 0..2 {
            let mut ctx = certificate_request("GET", Some(b"balancer"), &[]);
            let private = [("cache-control", "private, max-age=60")];
            let upstream = upstream_response(http::StatusCode::OK, &private, "visitor");
            assert!(exchange(&stage, &mut ctx, upstream).await.0);
        }
    });
}

// Requirement: a purge removes the entries of all certificates, whichever one
// the purging client has.
#[test]
fn a_purge_reaches_the_entries_of_all_certificates() {
    for purging in CERTIFICATES {
        block_on(async move {
            let stage = test_stage();
            for certificate in CERTIFICATES {
                let mut ctx = certificate_request("GET", certificate, &[]);
                assert!(exchange(&stage, &mut ctx, public_page("old")).await.0);
            }
            let mut purge = certificate_request("PURGE", purging, &[]);
            purge.configuration = listener_configuration(&[]);
            let (_, status, body) = exchange(&stage, &mut purge, public_page("unused")).await;
            assert_eq!((status, body.as_str()), (http::StatusCode::OK, "Purged"));
            for certificate in CERTIFICATES {
                let mut ctx = certificate_request("GET", certificate, &[]);
                assert!(exchange(&stage, &mut ctx, public_page("new")).await.0);
            }
        });
    }
}

// Requirement: a response is stored for the configuration that made it, even if
// a later stage changes what a condition tests.
#[test]
fn a_later_stage_does_not_change_the_configuration_of_an_entry() {
    block_on(async {
        let stage = test_stage();
        let mut first = cached_context("/s", &[]);
        stage.run(&mut first).await.unwrap();
        first.configuration_id = Some(configuration_id(1));
        first.variables.insert("tier".into(), "gold".into());
        first.res = Some(public_page("first"));
        stage.run_inverse(&mut first).await.unwrap();

        let mut other = cached_context("/s", &[]);
        other.configuration_id = Some(configuration_id(1));
        assert!(exchange(&stage, &mut other, public_page("other")).await.0);
        let mut same = cached_context("/s", &[]);
        let answer = exchange(&stage, &mut same, public_page("new")).await;
        assert_eq!((answer.0, answer.2.as_str()), (false, "first"));
    });
}

// Requirement: behind the PROXY protocol the peer states the local address. It
// does not give access to the entries of another listener, and it does not
// matter where it selects the same host blocks.
#[test]
fn a_stated_local_address_does_not_open_another_listener() {
    block_on(async {
        let configuration = listener_configuration(&[]);
        let get = |listener_port, stated| {
            let host = Some("a.test");
            let mut ctx = listener_request("GET", "/s", host, Some(stated), &configuration);
            ctx.listener_port = listener_port;
            ctx
        };
        let stated = "192.0.2.1:18303";
        for (other_port, other_stated, shared) in [
            (Some(18303), "192.0.2.9:443", true),
            (Some(18302), stated, false),
            (None, stated, false),
        ] {
            let first = get(Some(18303), stated);
            let second = get(other_port, other_stated);
            assert_eq!(is_shared(first, second).await, shared, "{other_port:?}");
        }
    });
}

// Requirement: without a host the TLS server name can select the host block, and
// the key does not hold it, so the cache is not used.
#[test]
fn a_request_without_a_host_does_not_use_the_cache() {
    block_on(async {
        let configuration = listener_configuration(&[]);
        let address = Some("192.0.2.1:80");
        for host in [None, Some(""), Some(":80"), Some(".")] {
            let get = || listener_request("GET", "/s", host, address, &configuration);
            assert!(!is_shared(get(), get()).await, "{host:?}");
        }
    });
}

// Requirement: a purge removes the entries of a site on every listener, and only
// those of that site.
#[test]
fn a_purge_reaches_the_entries_of_every_listener() {
    block_on(async {
        let configuration = listener_configuration(&["forward_proxy"]);
        let request = |method: &str, target: &str, host, address| {
            let mut ctx = listener_request(method, target, host, address, &configuration);
            ctx.encrypted = address.is_some_and(|address: &str| address.ends_with("443"));
            ctx
        };
        // Each entry also has a configuration of its own, such as an `if` branch.
        let entries = [
            ("/s?q=1", "a.test", Some("192.0.2.1:80")),
            ("/s", "a.test", Some("192.0.2.1:443")),
            ("/s", "a.test:8443", Some("192.0.2.1:8443")),
            ("http://a.test/s", "a.test", Some("192.0.2.1:80")),
            ("/s", "a.test", None),
            ("/s", "b.test", Some("192.0.2.1:80")),
            ("/other", "a.test", Some("192.0.2.1:80")),
        ];
        let a = Some("a.test");
        let http = Some("192.0.2.1:80");
        for (target, host, address, status, kept) in [
            ("/s", a, http, 200, 2),
            ("/s", a, Some("192.0.2.1:443"), 200, 2),
            ("/s", Some("A.test:9000"), Some("192.0.2.9:9000"), 200, 2),
            ("http://a.test/s", a, http, 200, 2),
            // It does not say which host to purge.
            ("http://b.test/s", a, http, 400, 7),
        ] {
            let stage = test_stage();
            for (id, (target, host, address)) in (0..).zip(entries) {
                let mut ctx = request("GET", target, Some(host), address);
                ctx.configuration_id = Some(configuration_id(id));
                assert!(exchange(&stage, &mut ctx, public_page("page")).await.0);
            }
            let mut purge = request("PURGE", target, host, address);
            let answer = exchange(&stage, &mut purge, public_page("unused")).await;
            assert_eq!((answer.0, answer.1.as_u16()), (false, status));
            let mut hits = 0;
            for (id, (target, host, address)) in (0..).zip(entries) {
                let mut ctx = request("GET", target, Some(host), address);
                ctx.configuration_id = Some(configuration_id(id));
                hits += usize::from(!exchange(&stage, &mut ctx, public_page("new")).await.0);
            }
            assert_eq!(hits, kept, "{target} {host:?}");
        }
    });
}

// Requirement: a purge names the URL that clients request. It reaches every
// response stored for it, also when `location` or `rewrite` gave the upstream
// another path.
#[test]
fn a_purge_reaches_responses_stored_under_another_path() {
    block_on(async {
        let configuration = listener_configuration(&[]);
        let request = |method: &str, requested: &str, upstream: &str| {
            let host = Some("a.test");
            let address = Some("192.0.2.1:80");
            let mut ctx = listener_request(method, upstream, host, address, &configuration);
            ctx.original_uri = Some(requested.parse().unwrap());
            ctx
        };
        let entries = [
            ("/blog/post", "/post"),
            ("/blog/post?page=1", "/mobile/post?page=1"),
            ("/post", "/post"),
            ("/blog/other", "/other"),
        ];
        let page_purge = |url: &str| {
            let value = format!("public, url={url}");
            upstream_response(http::StatusCode::OK, &[("x-litespeed-purge", &value)], "")
        };
        for (mut purge, answer, kept) in [
            (request("PURGE", "/blog/post", "/desktop/post"), "", 2),
            // The path that the upstream sees also counts, as before.
            (request("PURGE", "/blog/post", "/post"), "", 1),
            (request("POST", "/blog/save", "/save"), "/blog/post", 3),
            (request("POST", "/blog/save", "/save"), "/post", 2),
        ] {
            let stage = test_stage();
            for (requested, upstream) in entries {
                let mut ctx = request("GET", requested, upstream);
                assert!(exchange(&stage, &mut ctx, public_page("page")).await.0);
            }
            exchange(&stage, &mut purge, page_purge(answer)).await;
            let mut hits = 0;
            for (requested, upstream) in entries {
                let mut ctx = request("GET", requested, upstream);
                hits += usize::from(!exchange(&stage, &mut ctx, public_page("new")).await.0);
            }
            assert_eq!(hits, kept, "{answer}");
        }
    });
}

// Requirement: `X-LiteSpeed-Purge` removes the entries of the site that sent it
// on every listener, and a client can't point it at another site.
#[test]
fn a_litespeed_purge_stays_within_the_site() {
    block_on(async {
        let configuration = listener_configuration(&["forward_proxy"]);
        let page = |host| {
            let address = Some("192.0.2.1:443");
            listener_request("GET", "/s", Some(host), address, &configuration)
        };
        for (target, host, is_purged) in [
            ("/logout", "a.test:80", true),
            ("/logout", "b.test", false),
            ("http://b.test/logout", "a.test", false),
        ] {
            let stage = test_stage();
            exchange(&stage, &mut page("a.test"), public_page("page")).await;
            let address = Some("192.0.2.1:80");
            let mut ctx = listener_request("POST", target, Some(host), address, &configuration);
            ctx.configuration_id = Some(configuration_id(1));
            let purge = [("x-litespeed-purge", "*")];
            let answer = upstream_response(http::StatusCode::OK, &purge, "bye");
            exchange(&stage, &mut ctx, answer).await;
            let answer = exchange(&stage, &mut page("a.test"), public_page("new")).await;
            assert_eq!(answer.0, is_purged, "{target} {host}");
        }
    });
}

#[test]
fn request_host_compares_the_header_with_the_target() {
    let host = |host: &str, target: &str| {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, http::HeaderValue::from_str(host).unwrap());
        RequestHost::of(&headers, &target.parse().unwrap())
    };
    let named = |name: &str| RequestHost::Named(name.to_string());
    for (header, target, expected) in [
        ("A.test.:80", "/", named("a.test")),
        ("[::1]:80", "/", named("::1")),
        ("a.test", "http://A.TEST:80/", named("a.test")),
        ("a.test:443", "https://a.test/", named("a.test")),
        ("a.test:80", "https://a.test/", RequestHost::Conflicting),
        ("a.test", "http://user@a.test/", RequestHost::Conflicting),
        ("a.test", "http://b.test/", RequestHost::Conflicting),
        ("", "http://a.test/", RequestHost::Missing),
        ("[::1", "/", RequestHost::Missing),
    ] {
        assert_eq!(host(header, target), expected, "{header} {target}");
    }
}

// Requirement: the parts of the key that the URL does not show are in the logs,
// so that two misses for one URL can be told apart.
#[test]
fn cache_key_fingerprint_shows_listener_and_configuration() {
    use super::key::cache_key_fingerprint;

    let configuration = "0123456789abcdef0123456789abcdef";
    assert_eq!(
        cache_key_fingerprint(&format!("http://a.test\080\0{configuration}\0\0\0/s")),
        "http://a.test/s l=80 c=0123456789abcdef"
    );
    assert_eq!(
        cache_key_fingerprint(&format!(
            "http://a.test\0unix\0{configuration}\0{configuration}\0https://a.test\0/s"
        )),
        "http://a.test/s l=unix c=0123456789abcdef i=0123456789abcdef t=https://a.test"
    );
}

/// [`cached_context`] with another method than `GET`.
fn method_context(
    method: http::Method,
    path: &str,
    headers: &[(&'static str, &str)],
) -> HttpContext {
    let mut ctx = cached_context(path, headers);
    *ctx.req.as_mut().unwrap().method_mut() = method;
    ctx
}

// Requirement: RFC 9111 section 4: a stored response answers a request only if
// "the request method associated with the stored response allows it to be used
// for the presented request", and a cache must write unsafe requests through.
#[test]
fn stale_if_error_answers_only_get_and_head() {
    use http::Method;

    const UPGRADE: &[(&str, &str)] = &[("upgrade", "websocket"), ("connection", "upgrade")];
    for (method, headers, may_use_stored) in [
        (Method::GET, &[][..], true),
        (Method::HEAD, &[][..], true),
        (Method::GET, UPGRADE, false),
        (Method::POST, &[][..], false),
        (Method::PUT, &[][..], false),
        (Method::DELETE, &[][..], false),
        (Method::OPTIONS, &[][..], false),
        (Method::from_bytes(b"QUERY").unwrap(), &[][..], false),
        (Method::from_bytes(b"UNKNOWN").unwrap(), &[][..], false),
    ] {
        block_on(async move {
            let stage = test_stage();
            let stored = [("cache-control", "public, max-age=300, stale-if-error=60")];
            let page = upstream_response(http::StatusCode::OK, &stored, "page");
            exchange(&stage, &mut cached_context("/page", &[]), page).await;

            let mut request_headers = vec![("cache-control", "no-cache")];
            request_headers.extend_from_slice(headers);
            let mut ctx = method_context(method.clone(), "/page", &request_headers);
            let failed = upstream_response(http::StatusCode::BAD_GATEWAY, &[], "failed");
            let (asked_upstream, status, _) = exchange(&stage, &mut ctx, failed).await;
            assert!(asked_upstream);
            let expected = if may_use_stored { 200 } else { 502 };
            assert_eq!(status.as_u16(), expected, "{method} {headers:?}");
        });
    }
}

// Requirement: RFC 5861 section 4: "an error is any situation that would result
// in a 500, 502, 503, or 504 HTTP response status code being returned."
#[test]
fn stale_if_error_covers_only_the_statuses_of_rfc_5861() {
    for (status, may_use_stored) in [
        (500, true),
        (501, false),
        (502, true),
        (503, true),
        (504, true),
        (505, false),
        (507, false),
        (511, false),
        (404, false),
    ] {
        block_on(async move {
            let stage = test_stage();
            let stored = [("cache-control", "public, max-age=300, stale-if-error=60")];
            let page = upstream_response(http::StatusCode::OK, &stored, "page");
            exchange(&stage, &mut cached_context("/page", &[]), page).await;

            let mut ctx = cached_context("/page", &[("cache-control", "no-cache")]);
            let status = http::StatusCode::from_u16(status).unwrap();
            let failed = upstream_response(status, &[], "failed");
            let (_, answered, _) = exchange(&stage, &mut ctx, failed).await;
            let expected = if may_use_stored {
                http::StatusCode::OK
            } else {
                status
            };
            assert_eq!(answered, expected);
        });
    }
}

// Requirement: RFC 9111 section 3.2: a cache updates every stored field except,
// among others, "The Content-Length header field."
#[test]
fn a_304_does_not_change_the_stored_content_length() {
    block_on(async {
        let stage = test_stage();
        let stored = [
            ("cache-control", "public, max-age=300"),
            ("etag", "\"v1\""),
            ("content-length", "4"),
        ];
        let page = upstream_response(http::StatusCode::OK, &stored, "page");
        exchange(&stage, &mut cached_context("/page", &[]), page).await;

        let update = [("content-length", "0"), ("x-updated", "yes")];
        let not_modified = upstream_response(http::StatusCode::NOT_MODIFIED, &update, "");
        let mut ctx = cached_context("/page", &[("cache-control", "no-cache")]);
        let (_, revalidated) = exchange_response(&stage, &mut ctx, not_modified).await;

        let unused = upstream_response(http::StatusCode::OK, &[], "unused");
        let mut ctx = cached_context("/page", &[]);
        let (asked_upstream, hit) = exchange_response(&stage, &mut ctx, unused).await;
        assert!(!asked_upstream);
        for response in [revalidated, hit] {
            assert_eq!(response.headers()["content-length"], "4");
            // Control: other fields are updated.
            assert_eq!(response.headers()["x-updated"], "yes");
            assert_eq!(response.body(), "page");
        }
    });
}

// Requirement: RFC 9111 section 4.3.4: when no stored response has the strong
// validator of a 304, "the cache MUST NOT use the new response to update any
// stored responses."
#[test]
fn a_304_about_another_version_does_not_update_the_entry() {
    for (received_etag, is_kept) in [("\"v1\"", true), ("\"v2\"", false)] {
        block_on(async move {
            let stage = test_stage();
            let stored = [("cache-control", "public, max-age=300"), ("etag", "\"v1\"")];
            let page = upstream_response(http::StatusCode::OK, &stored, "version 1");
            exchange(&stage, &mut cached_context("/page", &[]), page).await;

            let update = [("etag", received_etag), ("x-updated", "yes")];
            let not_modified = upstream_response(http::StatusCode::NOT_MODIFIED, &update, "");
            let mut ctx = cached_context("/page", &[("cache-control", "no-cache")]);
            let (_, response) = exchange_response(&stage, &mut ctx, not_modified).await;
            assert_eq!(response.body(), "version 1");
            assert_eq!(response.headers()["etag"], "\"v1\"");
            assert_eq!(response.headers().contains_key("x-updated"), is_kept);

            let next = upstream_response(http::StatusCode::OK, &stored, "version 2");
            let mut ctx = cached_context("/page", &[]);
            let (asked_upstream, _, _) = exchange(&stage, &mut ctx, next).await;
            assert_eq!(asked_upstream, !is_kept, "{received_etag}");
        });
    }
}

// Requirement: RFC 9111 section 4.3.4: a strong tag in a 304 updates only
// responses with that strong tag. Section 4.3.3: a 304 confirms the stored
// response, and `If-None-Match` finds it by the weak comparison (RFC 9110 section
// 13.1.2), so the entry still answers. nginx sends `W/"v1"` with a compressed
// 200, and `"v1"` with the 304.
#[test]
fn a_304_with_the_tag_in_another_strength_keeps_the_entry_unchanged() {
    block_on(async {
        let stage = test_stage();
        let stored = [
            ("cache-control", "public, max-age=300"),
            ("etag", "W/\"v1\""),
            ("age", "9"),
        ];
        let page = upstream_response(http::StatusCode::OK, &stored, "page");
        exchange(&stage, &mut cached_context("/page", &[]), page).await;

        for (method, status) in [
            (http::Method::GET, http::StatusCode::NOT_MODIFIED),
            (http::Method::HEAD, http::StatusCode::OK),
        ] {
            let is_get = method == http::Method::GET;
            let update = [
                ("etag", "\"v1\""),
                ("content-length", "9000"),
                ("x-updated", "yes"),
            ];
            let reload = [("cache-control", "no-cache")];
            let mut ctx = method_context(method, "/page", &reload);
            let answer = upstream_response(status, &update, "");
            let (asked_upstream, response) = exchange_response(&stage, &mut ctx, answer).await;
            assert!(asked_upstream);
            if is_get {
                assert_eq!(response.body(), "page");
                assert_eq!(response.headers()["etag"], "W/\"v1\"");
                assert!(!response.headers().contains_key("x-updated"));
            }

            let next = upstream_response(http::StatusCode::OK, &[], "next");
            let mut ctx = cached_context("/page", &[]);
            let (asked_upstream, hit) = exchange_response(&stage, &mut ctx, next).await;
            assert!(!asked_upstream);
            assert_eq!(hit.body(), "page");
            assert!(!hit.headers().contains_key("x-updated"));
            // The 304 gave the entry no new lifetime.
            assert_eq!(hit.headers()["age"], "9");
        }
    });
}

fn set_host(ctx: &mut HttpContext, host: &'static str) {
    ctx.req
        .as_mut()
        .unwrap()
        .headers_mut()
        .insert(header::HOST, http::HeaderValue::from_static(host));
}

/// Whether the stage has a stored response for the request.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; the test runs on one thread"
)]
async fn is_stored(stage: &HttpCacheStage, mut ctx: HttpContext) -> bool {
    let probe = [("cache-control", "no-store")];
    let unused = upstream_response(http::StatusCode::OK, &probe, "probe");
    !exchange(stage, &mut ctx, unused).await.0
}

// Requirement: RFC 9111 section 4.4: "A cache MUST invalidate the target URI
// when it receives a non-error status code in response to an unsafe request
// method (including methods whose safety is unknown)."
#[test]
fn a_successful_write_removes_the_stored_response() {
    use http::Method;

    for (method, status, is_removed) in [
        ("POST", 200, true),
        ("PUT", 201, true),
        ("DELETE", 204, true),
        ("PATCH", 303, true),
        ("UNKNOWN", 200, true),
        ("POST", 400, false),
        ("DELETE", 500, false),
        ("HEAD", 200, false),
        ("OPTIONS", 200, false),
        ("TRACE", 200, false),
        ("QUERY", 200, false),
    ] {
        block_on(async move {
            let stage = test_stage();
            exchange(
                &stage,
                &mut cached_context("/item?id=1", &[]),
                public_page("v1"),
            )
            .await;

            let method = Method::from_bytes(method.as_bytes()).unwrap();
            let mut ctx = method_context(method.clone(), "/item?id=1", &[]);
            let status = http::StatusCode::from_u16(status).unwrap();
            let answer = upstream_response(status, &[], "");
            assert_eq!(exchange(&stage, &mut ctx, answer).await.1, status);

            let stored = is_stored(&stage, cached_context("/item?id=1", &[])).await;
            assert_eq!(stored, !is_removed, "{method} {status}");
        });
    }
}

#[test]
fn a_write_removes_every_variant_and_scope_of_its_url_only() {
    const SESSION: &str = "PHPSESSID=0123456789abcdef";

    block_on(async {
        let stage = test_stage();
        let english = || cached_context("/item", &[("accept-language", "en")]);
        let german = || cached_context("/item", &[("accept-language", "de")]);
        let account = || cached_context("/item", &[("cookie", SESSION)]);
        let other_url = || cached_context("/item?id=2", &[]);
        let linked = || cached_context("/linked", &[]);
        let other_host = || {
            let mut ctx = cached_context("/item", &[]);
            set_host(&mut ctx, "other.test");
            ctx
        };
        let vary = [
            ("cache-control", "public, max-age=60"),
            ("vary", "Accept-Language"),
        ];
        let private = [("cache-control", "private, max-age=60")];
        for (mut ctx, headers) in [
            (account(), &private[..]),
            (english(), &vary[..]),
            (german(), &vary[..]),
            (other_url(), &vary[..]),
            (linked(), &vary[..]),
            (other_host(), &vary[..]),
        ] {
            let page = upstream_response(http::StatusCode::OK, headers, "page");
            assert!(exchange(&stage, &mut ctx, page).await.0);
        }

        // A write by another client that names other URLs.
        let answer = [
            ("location", "https://example.com/linked"),
            ("content-location", "https://other.test/item"),
        ];
        let answer = upstream_response(http::StatusCode::CREATED, &answer, "");
        let mut ctx = method_context(http::Method::POST, "/item", &[]);
        exchange(&stage, &mut ctx, answer).await;

        for ctx in [account(), english(), german()] {
            assert!(!is_stored(&stage, ctx).await);
        }
        for ctx in [other_url(), linked(), other_host()] {
            assert!(is_stored(&stage, ctx).await);
        }
    });
}

// Requirement: RFC 9111 section 4.2.3: the age that the upstream reports is part
// of the age of the stored response, and section 4: "a cache MUST generate an
// Age header field, replacing any present in the response with a value equal to
// the stored response's current_age".
#[test]
fn the_upstream_age_counts_toward_the_stored_age() {
    for (age, expected) in [
        (Some("3500"), Some("3500")),
        // Only the first member of a list counts.
        (Some("3500, 7"), Some("3500")),
        (Some("3700"), None),
        // Controls: no age, and values that are not delta-seconds.
        (None, Some("0")),
        (Some("-5"), Some("0")),
        (Some("1.5"), Some("0")),
    ] {
        block_on(async move {
            let stage = test_stage();
            let mut headers = vec![("cache-control", "public, max-age=3600")];
            headers.extend(age.map(|age| ("age", age)));
            let page = upstream_response(http::StatusCode::OK, &headers, "page");
            let mut ctx = cached_context("/page", &[]);
            let (_, response) = exchange_response(&stage, &mut ctx, page).await;
            let forwarded = response.headers().get("age");
            assert_eq!(forwarded.map(|age| age.to_str().unwrap()), age);

            let unused = upstream_response(http::StatusCode::OK, &[], "unused");
            let mut ctx = cached_context("/page", &[]);
            let (asked_upstream, response) = exchange_response(&stage, &mut ctx, unused).await;
            assert_eq!(asked_upstream, expected.is_none(), "{age:?}");
            if let Some(expected) = expected {
                assert_eq!(response.headers()["age"], expected, "{age:?}");
            }
        });
    }
}

#[test]
fn the_age_of_a_304_counts_toward_the_stored_age() {
    block_on(async {
        let stage = test_stage();
        let stored = [("cache-control", "public, max-age=3600"), ("age", "9")];
        let page = upstream_response(http::StatusCode::OK, &stored, "page");
        exchange(&stage, &mut cached_context("/page", &[]), page).await;

        for (update, revalidated_age, next_age) in [
            (&[("age", "100")][..], Some("100"), "100"),
            (&[], None, "0"),
        ] {
            let not_modified = upstream_response(http::StatusCode::NOT_MODIFIED, update, "");
            let mut ctx = cached_context("/page", &[("cache-control", "no-cache")]);
            let (_, response) = exchange_response(&stage, &mut ctx, not_modified).await;
            let age = response.headers().get("age");
            assert_eq!(age.map(|age| age.to_str().unwrap()), revalidated_age);

            let unused = upstream_response(http::StatusCode::OK, &[], "unused");
            let mut ctx = cached_context("/page", &[]);
            let (asked_upstream, response) = exchange_response(&stage, &mut ctx, unused).await;
            assert!(!asked_upstream);
            assert_eq!(response.headers()["age"], next_age);
        }
    });
}

#[test]
fn a_response_that_is_not_stored_keeps_the_upstream_age() {
    block_on(async {
        let stage = test_stage();
        for method in [http::Method::GET, http::Method::POST] {
            let headers = [("cache-control", "no-store"), ("age", "42")];
            let answer = upstream_response(http::StatusCode::OK, &headers, "answer");
            let mut ctx = method_context(method, "/page", &[]);
            let (_, response) = exchange_response(&stage, &mut ctx, answer).await;
            assert_eq!(response.headers()["age"], "42");
        }
    });
}

// Requirement: RFC 9111 section 4.2.3: "A cache MUST interpret this value
// relative to the time the request was initiated".
#[test]
fn the_time_the_response_took_counts_toward_its_age() {
    block_on(async {
        let stage = test_stage();
        let mut ctx = cached_context("/slow", &[]);
        stage.run(&mut ctx).await.unwrap();
        let pending = ctx.extensions.get_mut::<super::RequestStateKey>().unwrap();
        pending.request_time -= std::time::Duration::from_secs(30);
        ctx.res = Some(public_page("slow"));
        stage.run_inverse(&mut ctx).await.unwrap();

        let unused = upstream_response(http::StatusCode::OK, &[], "unused");
        let mut ctx = cached_context("/slow", &[]);
        let (_, response) = exchange_response(&stage, &mut ctx, unused).await;
        assert_eq!(response.headers()["age"], "30");
    });
}

// Requirement: RFC 9110 section 13.2.1: preconditions are ignored when the
// answer without them "would have been a status code other than a 2xx
// (Successful) or 412 (Precondition Failed)".
#[test]
fn client_preconditions_do_not_change_a_stored_error_or_redirect() {
    for (status, expected) in [
        (200, 304),
        (203, 304),
        (301, 301),
        (308, 308),
        (404, 404),
        (410, 410),
    ] {
        block_on(async move {
            let stage = test_stage();
            let stored = [
                ("cache-control", "public, max-age=300"),
                ("etag", "\"v1\""),
                ("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ];
            let status = http::StatusCode::from_u16(status).unwrap();
            let page = upstream_response(status, &stored, "page");
            exchange(&stage, &mut cached_context("/page", &[]), page).await;

            for condition in [
                ("if-none-match", "\"v1\""),
                ("if-none-match", "*"),
                ("if-modified-since", "Thu, 22 Oct 2015 07:28:00 GMT"),
            ] {
                let unused = upstream_response(http::StatusCode::OK, &[], "unused");
                let mut ctx = cached_context("/page", &[condition]);
                let (asked_upstream, answered, _) = exchange(&stage, &mut ctx, unused).await;
                assert!(!asked_upstream);
                assert_eq!(answered.as_u16(), expected, "{status} {condition:?}");
            }
        });
    }
}

// Requirement: RFC 9111 section 4.3.2: "the cache SHOULD evaluate any applicable
// conditional header field preconditions received in that request".
#[test]
fn client_preconditions_count_for_revalidated_and_stale_answers() {
    for (upstream_status, client_etag, expected) in [
        (304, "\"v1\"", 304),
        (304, "\"v0\"", 200),
        (503, "\"v1\"", 304),
        (503, "\"v0\"", 200),
    ] {
        block_on(async move {
            let stage = test_stage();
            let stored = [
                ("cache-control", "public, max-age=300, stale-if-error=60"),
                ("etag", "\"v1\""),
            ];
            let page = upstream_response(http::StatusCode::OK, &stored, "page");
            exchange(&stage, &mut cached_context("/page", &[]), page).await;

            let upstream_status = http::StatusCode::from_u16(upstream_status).unwrap();
            let answer = upstream_response(upstream_status, &[], "");
            let request = [
                ("cache-control", "no-cache"),
                ("if-none-match", client_etag),
            ];
            let mut ctx = cached_context("/page", &request);
            let (_, status, body) = exchange(&stage, &mut ctx, answer).await;
            assert_eq!(status.as_u16(), expected, "{upstream_status} {client_etag}");
            assert_eq!(body, if expected == 304 { "" } else { "page" });
        });
    }
}

#[test]
fn client_preconditions_count_for_a_page_served_while_it_is_revalidated() {
    block_on(async {
        let stage = test_stage();
        let stored = [
            ("cache-control", "max-age=0, stale-while-revalidate=60"),
            ("etag", "\"v1\""),
        ];
        let page = upstream_response(http::StatusCode::OK, &stored, "page");
        exchange(&stage, &mut cached_context("/page", &[]), page).await;

        let unused = upstream_response(http::StatusCode::OK, &[], "unused");
        let mut follower = cached_context("/page", &[("if-none-match", "\"v1\"")]);
        let (asked_upstream, response) = exchange_response(&stage, &mut follower, unused).await;
        assert!(!asked_upstream);
        assert_eq!(response.status(), http::StatusCode::NOT_MODIFIED);
        let detail = response.headers()["cache-status"].to_str().unwrap();
        assert!(detail.contains("stale-while-revalidate"), "{detail}");
    });
}

// Requirement: RFC 9111 section 4.3.2: without `Last-Modified`, "a cache SHOULD
// use the stored response's Date field value (or, if no Date field is present,
// the time that the stored response was received)".
#[test]
fn if_modified_since_falls_back_to_the_date_of_the_response() {
    let hour = std::time::Duration::from_secs(3600);
    let http_date = |time| httpdate::fmt_http_date(time);
    let now = std::time::SystemTime::now();
    for date in [Some(http_date(now)), None] {
        for (since, expected) in [(now + hour, 304), (now - hour, 200)] {
            let (date, since) = (date.clone(), http_date(since));
            block_on(async move {
                let stage = test_stage();
                let mut stored = vec![("cache-control", "public, max-age=300")];
                stored.extend(date.as_deref().map(|date| ("date", date)));
                let page = upstream_response(http::StatusCode::OK, &stored, "page");
                exchange(&stage, &mut cached_context("/page", &[]), page).await;

                let unused = upstream_response(http::StatusCode::OK, &[], "unused");
                let mut ctx = cached_context("/page", &[("if-modified-since", &since)]);
                let (_, status, _) = exchange(&stage, &mut ctx, unused).await;
                assert_eq!(status.as_u16(), expected, "{date:?} {since}");
            });
        }
    }
}

// Requirement: RFC 9110 section 6.6.1: a recipient that gets a response without
// `Date` "MUST record the time it was received and append a corresponding Date
// header field" if it caches it. A 304 without one then says when it came.
#[test]
fn a_response_without_date_gets_the_time_it_was_received() {
    block_on(async {
        let stage = test_stage();
        let old = "Wed, 21 Oct 2015 07:28:00 GMT";
        let page = [("cache-control", "public, max-age=300")];
        let with_date = [page[0], ("date", old)];
        for (upstream, is_old) in [
            (upstream_response(http::StatusCode::OK, &page, ""), false),
            (
                upstream_response(http::StatusCode::OK, &with_date, ""),
                true,
            ),
            (
                upstream_response(http::StatusCode::NOT_MODIFIED, &[], ""),
                false,
            ),
        ] {
            let refresh = [("cache-control", "no-cache")];
            let mut ctx = cached_context("/page", &refresh);
            exchange(&stage, &mut ctx, upstream).await;
            let unused = upstream_response(http::StatusCode::OK, &[], "unused");
            let mut ctx = cached_context("/page", &[]);
            let (asked_upstream, response) = exchange_response(&stage, &mut ctx, unused).await;
            assert!(!asked_upstream);
            let dates: Vec<_> = response.headers().get_all("date").iter().collect();
            assert_eq!(dates.len(), 1);
            let date = httpdate::parse_http_date(dates[0].to_str().unwrap()).unwrap();
            let age = std::time::SystemTime::now().duration_since(date).unwrap();
            assert_eq!(age.as_secs() > 60, is_old, "{date:?}");
        }
    });
}

/// A stage with a fresh page, one with `Vary`, an expired one and one in its
/// stale-while-revalidate window.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; the test runs on one thread"
)]
async fn stage_with_pages() -> HttpCacheStage {
    let stage = test_stage();
    let page = [("cache-control", "public, max-age=300, stale-if-error=60")];
    let vary = [("cache-control", "public, max-age=300"), ("vary", "X-V")];
    let expired = [("cache-control", "public, max-age=1"), ("age", "9")];
    let in_window = [
        ("cache-control", "max-age=1, stale-while-revalidate=60"),
        ("age", "9"),
        ("etag", "\"v1\""),
    ];
    for (path, headers) in [
        ("/page", &page[..]),
        ("/vary", &vary[..]),
        ("/expired", &expired[..]),
        ("/stale", &in_window[..]),
    ] {
        let answer = upstream_response(http::StatusCode::OK, headers, "page");
        exchange(&stage, &mut cached_context(path, &[]), answer).await;
    }
    stage
}

// Requirement: RFC 9211 section 2.2 for `fwd` ("The most specific reason known to
// the cache SHOULD be used"), section 2.3 for `fwd-status`, section 2.4 for `ttl`, section 2.5
// ("stored" is a Boolean) and section 2.8 ("detail" is a String or a Token).
#[test]
fn cache_status_is_a_valid_list_with_the_reason() {
    for (method, path, request, status, response, expected) in [
        (
            "GET",
            "/page",
            &[][..],
            200,
            &[][..],
            "FerricCache; hit; ttl=300; detail=public",
        ),
        (
            "GET",
            "/new",
            &[],
            200,
            &[("cache-control", "public, max-age=60")],
            "FerricCache; fwd=uri-miss; stored; detail=storable",
        ),
        (
            "GET",
            "/new",
            &[],
            200,
            &[("cache-control", "no-store")],
            "FerricCache; fwd=uri-miss; stored=?0; detail=response-no-store",
        ),
        (
            "GET",
            "/vary",
            &[("x-v", "other")],
            200,
            &[("cache-control", "no-store")],
            "FerricCache; fwd=vary-miss; stored=?0; detail=response-no-store",
        ),
        (
            "GET",
            "/expired",
            &[],
            200,
            &[("cache-control", "no-store")],
            "FerricCache; fwd=stale; stored=?0; detail=response-no-store",
        ),
        (
            "GET",
            "/stale",
            &[],
            200,
            &[],
            "FerricCache; hit; ttl=-8; detail=\"stale-while-revalidate, public\"",
        ),
        (
            "GET",
            "/stale",
            &[("cache-control", "no-cache")],
            304,
            &[],
            "FerricCache; fwd=stale; fwd-status=304; detail=revalidated",
        ),
        (
            "GET",
            "/page",
            &[("cache-control", "no-cache")],
            304,
            &[],
            "FerricCache; fwd=request; fwd-status=304; detail=revalidated",
        ),
        (
            "GET",
            "/page",
            &[("cache-control", "no-cache")],
            503,
            &[],
            "FerricCache; fwd=request; fwd-status=503; ttl=300; detail=\"stale-if-error, public\"",
        ),
        (
            "POST",
            "/page",
            &[],
            400,
            &[],
            "FerricCache; fwd=method; stored=?0; detail=request-method",
        ),
    ] {
        block_on(async move {
            let stage = stage_with_pages().await;
            let method = http::Method::from_bytes(method.as_bytes()).unwrap();
            let mut ctx = method_context(method, path, request);
            let status = http::StatusCode::from_u16(status).unwrap();
            let answer = upstream_response(status, response, "");
            let (_, response) = exchange_response(&stage, &mut ctx, answer).await;
            let lines: Vec<_> = response.headers().get_all("cache-status").iter().collect();
            assert_eq!(lines, [expected], "{path} {request:?}");
        });
    }
}

// Requirement: RFC 9211 section 2: "An intermediary SHOULD NOT append a
// Cache-Status member to responses that it generates locally".
#[test]
fn a_locally_generated_504_has_no_cache_status() {
    block_on(async {
        let stage = test_stage();
        let mut ctx = cached_context("/page", &[("cache-control", "only-if-cached")]);
        let unused = upstream_response(http::StatusCode::OK, &[], "unused");
        let (asked_upstream, response) = exchange_response(&stage, &mut ctx, unused).await;
        assert!(!asked_upstream);
        assert_eq!(response.status(), http::StatusCode::GATEWAY_TIMEOUT);
        assert!(!response.headers().contains_key("cache-status"));
    });
}

// Requirement: the documentation says that `detail` has "the reason why the response
// was or wasn't stored".
#[test]
fn a_response_that_is_not_stored_says_why() {
    for (request, vary, expected) in [
        (&[][..], "*", "vary-any"),
        (&[], "accept encoding", "vary-invalid"),
        (&[], "accept-encoding", "storable"),
        (&[("range", "bytes=0-1")], "*", "request-range"),
        (&[("upgrade", "h2c")], "accept-encoding", "request-upgrade"),
        (&[("cache-control", "no-store")], "*", "request-no-store"),
    ] {
        block_on(async move {
            let stage = test_stage();
            let headers = [("cache-control", "public, max-age=300"), ("vary", vary)];
            let page = upstream_response(http::StatusCode::OK, &headers, "page");
            let mut ctx = cached_context("/page", request);
            let (_, response) = exchange_response(&stage, &mut ctx, page).await;
            let status = response.headers()["cache-status"].to_str().unwrap();
            assert!(status.ends_with(&format!("detail={expected}")), "{status}");
        });
    }
}

// Requirement: RFC 9110 section 6.5: trailers belong to the message, so the client
// that caused the fetch gets them, also when the response is stored.
#[test]
fn trailers_reach_the_client_of_a_stored_response() {
    block_on(async {
        let stage = test_stage();
        let mut trailers = HeaderMap::new();
        trailers.insert("x-checksum", http::HeaderValue::from_static("abc"));
        let stored = [("cache-control", "public, max-age=300")];
        let HttpResponse::Custom(page) = upstream_response(http::StatusCode::OK, &stored, "page")
        else {
            panic!("the helper builds a custom response")
        };
        let sent = trailers.clone();
        let page = page.map(|body| {
            body.with_trailers(std::future::ready(Some(Ok(sent))))
                .boxed_unsync()
        });

        let mut ctx = cached_context("/page", &[]);
        std::assert_matches!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        ctx.res = Some(HttpResponse::Custom(page));
        stage.run_inverse(&mut ctx).await.unwrap();
        let Some(HttpResponse::Custom(response)) = ctx.res.take() else {
            panic!("no response")
        };
        assert_eq!(http_body::Body::size_hint(response.body()).exact(), None);
        let body = response.into_body().collect().await.unwrap();
        assert_eq!(body.trailers(), Some(&trailers));
        assert_eq!(body.to_bytes(), "page");

        let unused = upstream_response(http::StatusCode::OK, &[], "unused");
        let mut ctx = cached_context("/page", &[]);
        let (asked_upstream, _, body) = exchange(&stage, &mut ctx, unused).await;
        assert!(!asked_upstream);
        assert_eq!(body, "page");
    });
}

#[test]
fn the_cache_status_of_the_upstream_is_kept() {
    block_on(async {
        let stage = test_stage();
        let stored = [
            ("cache-control", "public, max-age=300"),
            ("cache-status", "OriginCache; hit"),
        ];
        let page = upstream_response(http::StatusCode::OK, &stored, "page");
        exchange(&stage, &mut cached_context("/page", &[]), page).await;
        for (request, expected) in [
            (&[][..], "FerricCache; hit; ttl=300; detail=public"),
            (
                &[("range", "bytes=0-1")][..],
                "FerricCache; fwd=bypass; stored=?0; detail=request-range",
            ),
        ] {
            let answer = upstream_response(http::StatusCode::PARTIAL_CONTENT, &stored, "pa");
            let mut ctx = cached_context("/page", request);
            let (_, response) = exchange_response(&stage, &mut ctx, answer).await;
            assert_eq!(
                response.headers()["cache-status"].to_str().unwrap(),
                format!("OriginCache; hit, {expected}")
            );
        }
    });
}

// Requirement: RFC 9111 section 5.2.1.5: with `no-store`, "a cache MUST NOT store
// any part of either this request or any response to it."
#[test]
fn a_no_store_request_does_not_update_the_entry() {
    for (cache_control, is_updated) in [("max-age=0", true), ("max-age=0, no-store", false)] {
        block_on(async move {
            let stage = test_stage();
            let stored = [("cache-control", "public, max-age=300"), ("age", "9")];
            let page = upstream_response(http::StatusCode::OK, &stored, "page");
            exchange(&stage, &mut cached_context("/page", &[]), page).await;

            let update = [("x-updated", "yes")];
            let not_modified = upstream_response(http::StatusCode::NOT_MODIFIED, &update, "");
            let mut ctx = cached_context("/page", &[("cache-control", cache_control)]);
            let (_, response) = exchange_response(&stage, &mut ctx, not_modified).await;
            // The client itself gets the new fields in both cases.
            assert_eq!(response.headers()["x-updated"], "yes");
            assert_eq!(response.body(), "page");

            let unused = upstream_response(http::StatusCode::OK, &[], "unused");
            let mut ctx = cached_context("/page", &[]);
            let (_, hit) = exchange_response(&stage, &mut ctx, unused).await;
            assert_eq!(hit.headers().contains_key("x-updated"), is_updated);
            let age = if is_updated { "0" } else { "9" };
            assert_eq!(hit.headers()["age"], age);
        });
    }
}

// Requirement: RFC 9111 section 4.3.5: after a 200 answer to `HEAD`, a cache
// "SHOULD update or invalidate each of its stored GET responses that could have
// been chosen for that request".
#[test]
fn a_head_answer_updates_or_expires_the_stored_page() {
    let same = [("etag", "\"v1\""), ("x-updated", "yes")];
    let changed = [("etag", "\"v2\""), ("x-updated", "yes")];
    let unknown = [("x-updated", "yes")];
    let (no_cache, no_store) = ("no-cache", "max-age=0, no-store");
    for (request, status, answer, is_hit, is_updated) in [
        (no_cache, 200, &same[..], true, true),
        (no_cache, 200, &changed[..], false, false),
        (no_cache, 200, &unknown[..], true, false),
        (no_cache, 404, &changed[..], true, false),
        (no_store, 200, &same[..], true, false),
        (no_store, 200, &changed[..], false, false),
    ] {
        let answer = answer.to_vec();
        block_on(async move {
            let stage = test_stage();
            let stored = [("cache-control", "public, max-age=300"), ("etag", "\"v1\"")];
            let page = upstream_response(http::StatusCode::OK, &stored, "page");
            exchange(&stage, &mut cached_context("/page", &[]), page).await;

            let request = [("cache-control", request)];
            let mut head = method_context(http::Method::HEAD, "/page", &request);
            let status = http::StatusCode::from_u16(status).unwrap();
            let answer = upstream_response(status, &answer, "");
            exchange(&stage, &mut head, answer).await;

            let next = upstream_response(http::StatusCode::OK, &[], "next");
            let mut ctx = cached_context("/page", &[]);
            let (asked_upstream, response) = exchange_response(&stage, &mut ctx, next).await;
            assert_eq!(!asked_upstream, is_hit, "{request:?} {status}");
            assert_eq!(response.body(), if is_hit { "page" } else { "next" });
            assert_eq!(response.headers().contains_key("x-updated"), is_updated);
        });
    }
}

#[test]
fn a_head_answer_for_an_authorized_client_leaves_the_public_page() {
    block_on(async {
        let stage = test_stage();
        let stored = [("cache-control", "max-age=300"), ("etag", "\"public\"")];
        let page = upstream_response(http::StatusCode::OK, &stored, "page");
        exchange(&stage, &mut cached_context("/page", &[]), page).await;

        let request = [("authorization", "Basic abc")];
        let mut head = method_context(http::Method::HEAD, "/page", &request);
        let own = upstream_response(http::StatusCode::OK, &[("etag", "\"own\"")], "");
        assert!(exchange(&stage, &mut head, own).await.0);

        assert!(is_stored(&stage, cached_context("/page", &[])).await);
    });
}

// Requirement: RFC 5861 section 4: `stale-if-error` allows a stale response for
// its window after expiry, with or without `stale-while-revalidate`. RFC 9111
// section 5.2.2.2 forbids it with `must-revalidate`.
#[test]
fn stale_if_error_has_its_own_window() {
    const WINDOW: &str = "public, max-age=60, stale-if-error=100";
    const SHORT_SWR: &str = "public, max-age=60, stale-while-revalidate=10, stale-if-error=100";
    const STRICT: &str = "public, max-age=60, stale-if-error=100, must-revalidate";
    const SHARED: &str = "public, s-maxage=60, stale-if-error=100";
    const NONE: &str = "public, max-age=60";
    for (cache_control, age, may_use_stored) in [
        (WINDOW, "90", true),
        (WINDOW, "150", true),
        (WINDOW, "170", false),
        (SHORT_SWR, "150", true),
        (STRICT, "90", false),
        (SHARED, "90", false),
        (NONE, "90", false),
    ] {
        block_on(async move {
            let stage = test_stage();
            let stored = [("cache-control", cache_control), ("age", age)];
            let page = upstream_response(http::StatusCode::OK, &stored, "page");
            exchange(&stage, &mut cached_context("/page", &[]), page).await;

            let failed = upstream_response(http::StatusCode::BAD_GATEWAY, &[], "failed");
            let mut ctx = cached_context("/page", &[]);
            let (asked_upstream, _, body) = exchange(&stage, &mut ctx, failed).await;
            // The window never answers a request without an error.
            assert!(asked_upstream, "{cache_control} {age}");
            let expected = if may_use_stored { "page" } else { "failed" };
            assert_eq!(body, expected, "{cache_control} {age}");
        });
    }
}

#[test]
fn a_stale_if_error_window_that_is_off_is_not_stored() {
    use std::time::Duration;

    // `None` leaves the default, which is on.
    for (enabled, expected) in [(None, Some(Duration::from_secs(100))), (Some(false), None)] {
        block_on(async move {
            let configuration = cache_configuration(enabled.map(|enabled| {
                (
                    "enable_stale_if_error",
                    ServerConfigurationValue::Boolean(enabled, None),
                )
            }));
            let context = |headers: &[(&'static str, &str)]| {
                let mut ctx = cached_context("/page", headers);
                ctx.configuration = configuration.clone();
                ctx
            };
            let stage = test_stage();
            let headers = [
                ("cache-control", "public, max-age=60, stale-if-error=100"),
                ("etag", "\"v1\""),
            ];
            let page = upstream_response(http::StatusCode::OK, &headers, "page");
            let not_modified = upstream_response(http::StatusCode::NOT_MODIFIED, &headers, "");
            for (request, answer) in [
                (&[][..], page),
                (&[("cache-control", "no-cache")], not_modified),
            ] {
                assert!(exchange(&stage, &mut context(request), answer).await.0);

                let mut ctx = context(&[]);
                stage.run(&mut ctx).await.unwrap();
                let pending = ctx.extensions.get::<super::RequestStateKey>().unwrap();
                let candidates = pending.store.candidates(
                    &pending.base_key,
                    &pending.request_headers,
                    &pending.request_cookies,
                    None,
                    &pending.request_variables,
                );
                let windows: Vec<_> = candidates
                    .iter()
                    .map(|(_, entry)| entry.stale_if_error)
                    .collect();
                assert_eq!(windows, [expected], "{enabled:?}");
            }
        });
    }
}

// Requirement: RFC 9111 section 4: a cache "can use a response that is stored or
// storable to satisfy multiple requests", here those that waited for it. Section
// 5.2.2.2 forbids it with `must-revalidate` once the response is stale.
#[test]
fn followers_use_a_response_that_expired_while_it_was_fetched() {
    use std::time::Duration;

    const REFRESH: &[(&str, &str)] = &[("cache-control", "max-age=0")];

    let context = |headers: &[(&'static str, &str)]| {
        let mut ctx = cached_context("/slow", headers);
        ctx.configuration = config_with_coalesce_timeout(Some(5));
        ctx
    };
    for (cache_control, request, is_answered) in [
        ("public, max-age=1", &[][..], true),
        ("public, max-age=1", REFRESH, false),
        ("public, max-age=1, must-revalidate", &[][..], false),
        ("public, s-maxage=1", &[][..], false),
        ("no-cache", &[][..], false),
    ] {
        block_on(async move {
            let stage = test_stage();
            let expired = [("cache-control", "public, max-age=60"), ("age", "90")];
            let page = upstream_response(http::StatusCode::OK, &expired, "old");
            exchange(&stage, &mut context(&[]), page).await;

            let mut leader = context(&[]);
            stage.run(&mut leader).await.unwrap();
            let pending = leader.extensions.get_mut::<super::RequestStateKey>();
            pending.unwrap().request_time -= Duration::from_secs(2);

            let mut follower = context(request);
            let wait = stage.run(&mut follower);
            let answer_leader = async {
                // The follower waits by the time this runs.
                zincio::time::sleep(Duration::from_millis(20)).await;
                let headers = [("cache-control", cache_control)];
                leader.res = Some(upstream_response(http::StatusCode::OK, &headers, "new"));
                stage.run_inverse(&mut leader).await.unwrap();
            };
            let (outcome, ()) = futures_util::join!(wait, answer_leader);
            let expected = if is_answered {
                StageOutcome::Stop
            } else {
                StageOutcome::Continue
            };
            assert_eq!(outcome.unwrap(), expected, "{cache_control} {request:?}");
            if is_answered {
                let Some(HttpResponse::Custom(response)) = follower.res.take() else {
                    panic!("no response");
                };
                let body = response.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body, "new");
            }

            // Later requests did not wait, so they go to the upstream.
            let next = upstream_response(http::StatusCode::OK, &[], "next");
            assert!(exchange(&stage, &mut context(&[]), next).await.0);
        });
    }
}

// Requirement: RFC 9111 section 4.4: caches invalidate stored responses after a
// write "to keep their contents up to date". A response to a request that began
// before the write must not bring the old page back.
#[test]
fn a_page_that_a_write_overtook_is_not_stored() {
    use http::StatusCode;

    for (written_path, status, is_stored_after) in [
        ("/page", StatusCode::OK, false),
        ("/page", StatusCode::BAD_REQUEST, true),
        ("/other", StatusCode::OK, true),
    ] {
        block_on(async move {
            let stage = test_stage();
            let mut slow = cached_context("/page", &[]);
            assert_eq!(stage.run(&mut slow).await.unwrap(), StageOutcome::Continue);

            let mut write = method_context(http::Method::POST, written_path, &[]);
            let done = upstream_response(status, &[], "done");
            exchange(&stage, &mut write, done).await;

            slow.res = Some(public_page("old"));
            stage.run_inverse(&mut slow).await.unwrap();
            let Some(HttpResponse::Custom(response)) = slow.res.take() else {
                panic!("no response");
            };
            let cache_status = response.headers()["cache-status"].to_str().unwrap();
            assert_eq!(cache_status.contains("; stored;"), is_stored_after);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, "old");

            let is_kept = is_stored(&stage, cached_context("/page", &[])).await;
            assert_eq!(is_kept, is_stored_after, "{written_path} {status}");

            // Control: a request after the write is stored again.
            let mut next = cached_context("/page", &[]);
            exchange(&stage, &mut next, public_page("new")).await;
            assert!(is_stored(&stage, cached_context("/page", &[])).await);
        });
    }
}

// Requirement: `X-LiteSpeed-Purge` and cookies count in every answer of the
// upstream, also when Ferric sends a stored response in its place. RFC 6265 section
// 3: "Origin servers MAY send a Set-Cookie response header with any response."
#[test]
fn a_replaced_answer_still_purges_and_sets_its_cookies() {
    use http::StatusCode;

    let cookies: &[&str] = &["session=2", "_lscache_vary=b"];
    for (status, expected_cookies) in [
        (StatusCode::NOT_MODIFIED, cookies),
        // The page of the error is not sent.
        (StatusCode::BAD_GATEWAY, &[]),
    ] {
        block_on(async move {
            let stage = test_stage();
            let page = [
                ("cache-control", "public, max-age=60, stale-if-error=600"),
                ("etag", "\"v1\""),
            ];
            for path in ["/page", "/other", "/kept"] {
                let response = upstream_response(StatusCode::OK, &page, "body");
                exchange(&stage, &mut cached_context(path, &[]), response).await;
            }

            let answer = [
                ("etag", "\"v1\""),
                ("x-litespeed-purge", "url=/other"),
                ("set-cookie", cookies[0]),
                ("lsc-cookie", cookies[1]),
            ];
            let mut ctx = cached_context("/page", &[("cache-control", "no-cache")]);
            let upstream = upstream_response(status, &answer, "");
            let (_, response) = exchange_response(&stage, &mut ctx, upstream).await;
            let sent: Vec<_> = response.headers().get_all("set-cookie").iter().collect();
            assert_eq!(sent, expected_cookies, "{status}");
            assert_eq!(response.body(), "body", "{status}");

            assert!(!is_stored(&stage, cached_context("/other", &[])).await);
            assert!(is_stored(&stage, cached_context("/kept", &[])).await);
            // The cookies are not stored.
            let mut later = cached_context("/page", &[]);
            stage.run(&mut later).await.unwrap();
            let Some(HttpResponse::Custom(hit)) = later.res.take() else {
                panic!("the page is stored");
            };
            assert!(!hit.headers().contains_key("set-cookie"), "{status}");
        });
    }
}

// Requirement: a 304 confirms the page as it is now, so a purge that comes with
// it does not leave that page stale.
#[test]
fn a_304_refreshes_the_page_that_its_own_purge_expired() {
    block_on(async {
        let stage = test_stage();
        let mut first = cached_context("/page", &[]);
        exchange(&stage, &mut first, tagged_page("page", None)).await;
        let mut ctx = cached_context("/page", &[("cache-control", "no-cache")]);
        let answer = [("etag", "\"v1\""), ("x-litespeed-purge", "stale, tag=news")];
        let not_modified = upstream_response(http::StatusCode::NOT_MODIFIED, &answer, "");
        exchange(&stage, &mut ctx, not_modified).await;

        let mut later = cached_context("/page", &[]);
        assert_eq!(stage.run(&mut later).await.unwrap(), StageOutcome::Stop);
        let Some(HttpResponse::Custom(hit)) = later.res.take() else {
            panic!("the page is stored");
        };
        let cache_status = hit.headers()["cache-status"].to_str().unwrap();
        assert!(cache_status.contains("detail=public"), "{cache_status}");
    });
}

/// A cacheable page with the tag `news`.
fn tagged_page(body: &'static str, purge: Option<&str>) -> HttpResponse {
    let mut headers = vec![
        (
            "cache-control",
            "public, max-age=60, stale-while-revalidate=60",
        ),
        ("x-litespeed-tag", "news"),
        ("etag", "\"v1\""),
    ];
    headers.extend(purge.map(|purge| ("x-litespeed-purge", purge)));
    upstream_response(http::StatusCode::OK, &headers, body)
}

// Requirement: a purge says that the pages made before it are out of date. The
// answer to a request that began before the purge must not bring one back.
#[test]
fn a_page_that_a_purge_overtook_is_not_stored() {
    let purges = [
        ("tag=news", false),
        ("*", false),
        ("url=/page", false),
        ("stale, tag=news", false),
        ("tag=sport", true),
        ("url=/other", true),
        // The entry is public.
        ("private, tag=news", true),
    ];
    for (purge, is_stored_after) in purges {
        block_on(async move {
            let stage = test_stage();
            let mut slow = cached_context("/page", &[("cookie", "PHPSESSID=1")]);
            assert_eq!(stage.run(&mut slow).await.unwrap(), StageOutcome::Continue);

            let mut change = cached_context("/change", &[("cookie", "PHPSESSID=1")]);
            exchange(&stage, &mut change, tagged_page("changed", Some(purge))).await;

            slow.res = Some(tagged_page("old", None));
            stage.run_inverse(&mut slow).await.unwrap();
            let Some(HttpResponse::Custom(response)) = slow.res.take() else {
                panic!("no response");
            };
            let cache_status = response.headers()["cache-status"].to_str().unwrap();
            assert_eq!(
                cache_status.contains("; stored;"),
                is_stored_after,
                "{purge}"
            );
            assert_eq!(
                cache_status.contains("purged-meanwhile"),
                !is_stored_after,
                "{purge}"
            );
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body, "old");
            let is_kept = is_stored(&stage, cached_context("/page", &[])).await;
            assert_eq!(is_kept, is_stored_after, "{purge}");

            // Control: a request after the purge is stored, also with a purge of
            // its own.
            let mut next = cached_context("/page", &[]);
            exchange(&stage, &mut next, tagged_page("new", Some(purge))).await;
            assert!(
                is_stored(&stage, cached_context("/page", &[])).await,
                "{purge}"
            );
        });
    }
}

// Requirement: as above, for the `PURGE` method.
#[test]
fn a_page_that_a_purge_request_overtook_is_not_stored() {
    use ferric_core::config::ServerConfigurationValue;

    for (purged_path, is_stored_after) in [("/page", false), ("/other", true)] {
        block_on(async move {
            let stage = test_stage();
            let mut slow = cached_context("/page", &[]);
            stage.run(&mut slow).await.unwrap();

            let mut purge = method_context(
                http::Method::from_bytes(b"PURGE").unwrap(),
                purged_path,
                &[],
            );
            purge.configuration = cache_configuration([
                (
                    "purge_method",
                    ServerConfigurationValue::Boolean(true, None),
                ),
                (
                    "purge_allowed_ips",
                    ServerConfigurationValue::String("127.0.0.2".to_owned(), None),
                ),
            ]);
            assert_eq!(stage.run(&mut purge).await.unwrap(), StageOutcome::Stop);
            let Some(HttpResponse::Custom(response)) = purge.res.take() else {
                panic!("the purge is allowed");
            };
            assert_eq!(response.status(), http::StatusCode::OK);

            slow.res = Some(public_page("old"));
            stage.run_inverse(&mut slow).await.unwrap();
            let is_kept = is_stored(&stage, cached_context("/page", &[])).await;
            assert_eq!(is_kept, is_stored_after, "{purged_path}");
        });
    }
}

// Requirement: RFC 9111 section 3.5: a shared cache stores the answer to a request
// with `Authorization` only if the answer allows it. Ferric also stores no public
// response with `Set-Cookie`, since it can be meant for one client. An answer that
// updates an entry stores its fields, so the same rules apply.
#[test]
fn an_answer_for_one_client_does_not_update_a_public_entry() {
    use http::{Method, StatusCode};

    const PUBLIC: &str = "public, max-age=600";
    const AUTHORIZED: &[(&str, &str)] = &[
        ("cache-control", "no-cache"),
        ("authorization", "Basic abc"),
    ];
    const ANONYMOUS: &[(&str, &str)] = &[("cache-control", "no-cache")];

    for (request, cache_control, cookie, is_updated) in [
        (ANONYMOUS, PUBLIC, None, true),
        (ANONYMOUS, PUBLIC, Some("session=alice"), false),
        (AUTHORIZED, PUBLIC, None, true),
        (AUTHORIZED, "max-age=600", None, false),
    ] {
        for (method, status) in [
            (Method::GET, StatusCode::NOT_MODIFIED),
            (Method::HEAD, StatusCode::OK),
        ] {
            block_on(async move {
                let stage = test_stage();
                let stored = [("cache-control", PUBLIC), ("etag", "\"v1\"")];
                let page = upstream_response(StatusCode::OK, &stored, "page");
                exchange(&stage, &mut cached_context("/page", &[]), page).await;

                let mut fields = vec![
                    ("cache-control", cache_control),
                    ("etag", "\"v1\""),
                    ("x-user", "alice"),
                ];
                fields.extend(cookie.map(|cookie| ("set-cookie", cookie)));
                let mut ctx = method_context(method.clone(), "/page", request);
                let answer = upstream_response(status, &fields, "");
                let (_, own) = exchange_response(&stage, &mut ctx, answer).await;
                // The client itself gets the new fields.
                assert_eq!(own.headers()["x-user"], "alice");

                let unused = upstream_response(StatusCode::OK, &[], "unused");
                let mut ctx = cached_context("/page", &[]);
                let (asked_upstream, hit) = exchange_response(&stage, &mut ctx, unused).await;
                assert!(!asked_upstream, "{method} {cache_control} {cookie:?}");
                assert_eq!(hit.headers().contains_key("x-user"), is_updated);
                assert!(!hit.headers().contains_key("set-cookie"));
            });
        }
    }
}

// Requirement: RFC 9111 section 3.5, for a stored response whose permission the
// upstream withdraws.
#[test]
fn a_304_that_withdraws_the_permission_ends_authorized_reuse() {
    block_on(async {
        let stage = test_stage();
        let stored = [("cache-control", "public, max-age=600"), ("etag", "\"v1\"")];
        let page = upstream_response(http::StatusCode::OK, &stored, "page");
        exchange(&stage, &mut cached_context("/page", &[]), page).await;

        let authorized = [("authorization", "Basic abc")];
        assert!(is_stored(&stage, cached_context("/page", &authorized)).await);

        let reload = [authorized[0], ("cache-control", "no-cache")];
        let update = [("cache-control", "max-age=600"), ("etag", "\"v1\"")];
        let not_modified = upstream_response(http::StatusCode::NOT_MODIFIED, &update, "");
        exchange(&stage, &mut cached_context("/page", &reload), not_modified).await;

        assert!(!is_stored(&stage, cached_context("/page", &authorized)).await);
        assert!(is_stored(&stage, cached_context("/page", &[])).await);
    });
}

// Requirement: RFC 9111 section 3.5. The answer to `HEAD` is complete, so its own
// `Cache-Control` counts, not the stored one.
#[test]
fn a_head_answer_without_the_permission_does_not_update_a_public_entry() {
    for (request, is_updated) in [
        (&[][..], true),
        (&[("authorization", "Basic abc")][..], false),
    ] {
        block_on(async move {
            let stage = test_stage();
            let stored = [("cache-control", "public, max-age=600"), ("etag", "\"v1\"")];
            let page = upstream_response(http::StatusCode::OK, &stored, "page");
            exchange(&stage, &mut cached_context("/page", &[]), page).await;

            let mut headers = vec![("cache-control", "no-cache")];
            headers.extend(request);
            let mut head = method_context(http::Method::HEAD, "/page", &headers);
            let fields = [("etag", "\"v1\""), ("x-user", "alice")];
            let answer = upstream_response(http::StatusCode::OK, &fields, "");
            exchange(&stage, &mut head, answer).await;

            let unused = upstream_response(http::StatusCode::OK, &[], "unused");
            let mut ctx = cached_context("/page", &[]);
            let (_, hit) = exchange_response(&stage, &mut ctx, unused).await;
            assert_eq!(hit.body(), "page");
            assert_eq!(hit.headers().contains_key("x-user"), is_updated);
        });
    }
}
