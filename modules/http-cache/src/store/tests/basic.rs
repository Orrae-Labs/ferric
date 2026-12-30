use super::*;
use rustc_hash::FxHashMap;
#[test]
fn builds_distinct_public_and_private_keys() {
    let vary = VaryRule::default();
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let public = build_entry_key(
        "https://example.com/test",
        CacheScope::Public,
        None,
        &vary,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );
    let private = build_entry_key(
        "https://example.com/test",
        CacheScope::Private,
        Some("user=1"),
        &vary,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );

    assert_ne!(public, private);
}

#[test]
fn lookup_returns_matching_public_entry() {
    let store = CacheStore::new(4);
    let base_key = "https://example.com/page";
    let vary = VaryRule {
        header_names: vec![HeaderName::from_static("accept-language")],
        cookie_names: vec!["currency".to_string()],
        value: Some("mobile".to_string()),
        no_vary: false,
    };
    let headers = request_headers(&[(&HeaderName::from_static("accept-language"), "en-US")]);
    let cookies = request_cookies(&[("currency", "USD")]);

    let entry = stored_entry(base_key, CacheScope::Public, "cached-body", vary);
    let (stats, len) =
        store.insert_with_request(entry, None, &headers, &cookies, &FxHashMap::default());
    assert_eq!(stats.size_evictions, 0);
    assert_eq!(len, 1);

    let LookupOutcome {
        entry: lookup,
        stats,
        items: len,
    } = store.lookup(base_key, &headers, &cookies, None, &FxHashMap::default());
    let (lookup, _key, _hit) = lookup.expect("expected cache hit");
    assert_eq!(stats.expired_evictions, 0);
    assert_eq!(len, 1);
    assert_eq!(lookup.scope, CacheScope::Public);
    assert_eq!(lookup.status, StatusCode::OK);
    assert_eq!(lookup.body, Some(Bytes::from_static(b"cached-body")));
    assert!(lookup.age <= Duration::from_secs(1));
}

#[test]
fn lookup_prefers_private_entry_for_matching_private_key() {
    let store = CacheStore::new(4);
    let base_key = "https://example.com/account";
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let public = stored_entry(base_key, CacheScope::Public, "public", VaryRule::default());
    store.insert_with_request(public, None, &headers, &cookies, &FxHashMap::default());

    let private = stored_entry(
        base_key,
        CacheScope::Private,
        "private",
        VaryRule::default(),
    );
    store.insert_with_request(
        private,
        Some("user=1"),
        &headers,
        &cookies,
        &FxHashMap::default(),
    );

    let LookupOutcome { entry: lookup, .. } = store.lookup(
        base_key,
        &headers,
        &cookies,
        Some("user=1"),
        &FxHashMap::default(),
    );
    let (lookup, _, _) = lookup.expect("expected private cache hit");
    assert_eq!(lookup.scope, CacheScope::Private);
    assert_eq!(lookup.body, Some(Bytes::from_static(b"private")));

    let LookupOutcome { entry: lookup, .. } =
        store.lookup(base_key, &headers, &cookies, None, &FxHashMap::default());
    let (lookup, _, _) = lookup.expect("expected public cache hit");
    assert_eq!(lookup.scope, CacheScope::Public);
    assert_eq!(lookup.body, Some(Bytes::from_static(b"public")));
}

#[test]
fn insert_evicts_least_recently_used_entry_at_capacity() {
    let store = CacheStore::new(2);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    store.insert_with_request(
        stored_entry(
            "https://example.com/a",
            CacheScope::Public,
            "a",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );
    store.insert_with_request(
        stored_entry(
            "https://example.com/b",
            CacheScope::Public,
            "b",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );

    let LookupOutcome { entry: lookup, .. } = store.lookup(
        "https://example.com/a",
        &headers,
        &cookies,
        None,
        &FxHashMap::default(),
    );
    assert!(lookup.is_ok(), "expected a to become most recently used");

    let (stats, len) = store.insert_with_request(
        stored_entry(
            "https://example.com/c",
            CacheScope::Public,
            "c",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );
    assert_eq!(stats.size_evictions, 1);
    assert_eq!(len, 2);

    assert!(
        store
            .lookup(
                "https://example.com/b",
                &headers,
                &cookies,
                None,
                &FxHashMap::default()
            )
            .entry
            .is_err()
    );
    assert!(
        store
            .lookup(
                "https://example.com/a",
                &headers,
                &cookies,
                None,
                &FxHashMap::default()
            )
            .entry
            .is_ok()
    );
    assert!(
        store
            .lookup(
                "https://example.com/c",
                &headers,
                &cookies,
                None,
                &FxHashMap::default()
            )
            .entry
            .is_ok()
    );
}

#[test]
fn variant_map_per_base_is_bounded_and_evicts_oldest() {
    let store = CacheStore::new(1024);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();
    let base_key = "https://example.com/resource";

    for index in 0..(super::index::MAX_VARIANTS_PER_BASE + 20) {
        let vary = VaryRule {
            header_names: Vec::new(),
            cookie_names: vec![format!("variant_{index}")],
            value: None,
            no_vary: false,
        };
        store.insert_with_request(
            stored_entry(base_key, CacheScope::Public, "body", vary),
            None,
            &headers,
            &cookies,
            &FxHashMap::default(),
        );
    }

    let variants = store
        .index
        .variants(base_key)
        .map_or(0, |variants| variants.len());
    assert_eq!(variants, super::index::MAX_VARIANTS_PER_BASE);

    // The oldest variants were evicted, so their entries are unreachable.
    let oldest = StoredVariant {
        scope: CacheScope::Public,
        vary: VaryRule {
            header_names: Vec::new(),
            cookie_names: vec!["variant_0".to_string()],
            value: None,
            no_vary: false,
        },
    };
    let evicted = store
        .index
        .variants(base_key)
        .is_some_and(|variants| !variants.contains(&oldest));
    assert!(evicted, "oldest variant should be evicted");
}

// Requirement: requests for more URLs than the store has room for, over and over, still find
// entries, so storing an entry must not count as a use of it.
#[test]
fn entries_survive_a_scan_of_more_urls() {
    let store = CacheStore::new(100);
    let (headers, cookies) = (HeaderMap::new(), AHashMap::default());
    let variables = FxHashMap::default();
    let count_hits = || {
        let is_hit = |url: &String| {
            let found = store.lookup(url, &headers, &cookies, None, &variables);
            if found.entry.is_ok() {
                return true;
            }
            let entry = stored_entry(url, CacheScope::Public, "body", VaryRule::default());
            store.insert_with_request(entry, None, &headers, &cookies, &variables);
            false
        };
        (0..150)
            .map(|n| format!("https://example.com/{n}"))
            .filter(is_hit)
            .count()
    };
    assert_eq!(count_hits(), 0);
    let hits = count_hits();
    assert!(hits >= 50, "{hits} of 150");
}

// Requirement: a store never holds more than `max_entries`, also when a reload lowers the limit,
// and the response stored last stays.
#[test]
fn max_entries_is_never_exceeded() {
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();
    let variables = FxHashMap::default();
    for max_entries in [1, 5, 40, 1000] {
        let created = CacheStore::new(max_entries);
        let lowered = CacheStore::new(4096);
        lowered.set_max_entries(max_entries);
        for store in [created, lowered] {
            for index in 0..1100 {
                let url = format!("https://example.com/{index}");
                store.insert_with_request(
                    stored_entry(&url, CacheScope::Public, "x", VaryRule::default()),
                    None,
                    &headers,
                    &cookies,
                    &variables,
                );
                assert!(
                    store.len() <= max_entries,
                    "{} of {max_entries}",
                    store.len()
                );
                let newest = store.lookup(&url, &headers, &cookies, None, &variables);
                assert!(newest.entry.is_ok(), "{url} with {max_entries}");
            }
            assert_eq!(store.index.len(), store.len());
        }
    }
}

#[test]
fn set_max_entries_trims_entries_to_capacity() {
    let store = CacheStore::new(3);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    store.insert_with_request(
        stored_entry(
            "https://example.com/a",
            CacheScope::Public,
            "a",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );
    store.insert_with_request(
        stored_entry(
            "https://example.com/b",
            CacheScope::Public,
            "b",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );
    store.insert_with_request(
        stored_entry(
            "https://example.com/c",
            CacheScope::Public,
            "c",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );

    store.set_max_entries(1);

    assert_eq!(store.len(), 1);
    let survivors = [
        store
            .lookup(
                "https://example.com/a",
                &headers,
                &cookies,
                None,
                &FxHashMap::default(),
            )
            .entry
            .is_ok(),
        store
            .lookup(
                "https://example.com/b",
                &headers,
                &cookies,
                None,
                &FxHashMap::default(),
            )
            .entry
            .is_ok(),
        store
            .lookup(
                "https://example.com/c",
                &headers,
                &cookies,
                None,
                &FxHashMap::default(),
            )
            .entry
            .is_ok(),
    ];
    assert_eq!(
        survivors.into_iter().filter(|survived| *survived).count(),
        1
    );
}

/// Inserts an entry tagged `tag` and purgeable by `purge_url`, owned by
/// `private_key` when the scope is private.
fn insert_tagged(
    store: &CacheStore,
    url: &str,
    scope: CacheScope,
    body: &'static str,
    tag: &str,
    purge_url: &str,
    private_key: Option<&str>,
) {
    let mut entry = stored_entry(url, scope, body, VaryRule::default());
    entry.tags = vec![ScopedTag {
        scope,
        name: tag.to_string(),
    }];
    entry.purge_url = purge_url.to_string();
    store.insert_with_request(
        entry,
        private_key,
        &HeaderMap::new(),
        &AHashMap::default(),
        &FxHashMap::default(),
    );
}

fn lookup_body(store: &CacheStore, url: &str, private_key: Option<&str>) -> Option<Bytes> {
    store
        .lookup(
            url,
            &HeaderMap::new(),
            &AHashMap::default(),
            private_key,
            &FxHashMap::default(),
        )
        .entry
        .ok()
        .and_then(|entry| entry.0.body)
}

// Requirement: the documentation of `X-LiteSpeed-Tag` says "On private responses,
// `public:` prefixes stay public tags", so a purge of that public tag removes the
// response, for whichever client. Other public purges don't.
#[test]
fn a_public_purge_reaches_private_entries_by_their_public_tags() {
    let store = CacheStore::new(8);
    let url = "https://example.com/account";
    let mut entry = stored_entry(url, CacheScope::Private, "user-1", VaryRule::default());
    entry.purge_url = "/account".to_owned();
    entry.tags = [
        (CacheScope::Public, "prices"),
        (CacheScope::Private, "mine"),
    ]
    .map(|(scope, name)| ScopedTag {
        scope,
        name: name.to_owned(),
    })
    .to_vec();
    store.insert_with_request(
        entry,
        Some("user=1"),
        &HeaderMap::new(),
        &AHashMap::default(),
        &FxHashMap::default(),
    );
    for (selector, remaining) in [
        (PurgeSelector::All, 1),
        (PurgeSelector::Url("/account".to_owned()), 1),
        (PurgeSelector::UrlPath("/account".to_owned()), 1),
        (PurgeSelector::Tag("mine".to_owned()), 1),
        (PurgeSelector::Tag("prices".to_owned()), 0),
    ] {
        let operations = [PurgeOperation {
            scope: CacheScope::Public,
            selectors: vec![selector.clone()],
            mode: PurgeMode::Delete,
        }];
        store.purge(&operations, PrivatePurge::Client(Some("user=2")), None);
        assert_eq!(store.len(), remaining, "{selector:?}");
    }
}

#[test]
fn purge_respects_scope_selectors_and_private_key() {
    let store = CacheStore::new(8);
    insert_tagged(
        &store,
        "https://example.com/listing",
        CacheScope::Public,
        "public",
        "listing",
        "/listing",
        None,
    );
    insert_tagged(
        &store,
        "https://example.com/account",
        CacheScope::Private,
        "user-1",
        "account",
        "/account",
        Some("user=1"),
    );
    insert_tagged(
        &store,
        "https://example.com/account-2",
        CacheScope::Private,
        "user-2",
        "account",
        "/account",
        Some("user=2"),
    );

    let operations = vec![
        PurgeOperation {
            scope: CacheScope::Public,
            selectors: vec![PurgeSelector::Url("/listing".to_string())],
            mode: PurgeMode::Delete,
        },
        PurgeOperation {
            scope: CacheScope::Private,
            selectors: vec![PurgeSelector::Tag("account".to_string())],
            mode: PurgeMode::Delete,
        },
    ];

    let purged = store.purge(&operations, PrivatePurge::Client(Some("user=1")), None);
    assert_eq!(purged.deleted.total(), 2);
    assert_eq!(store.len(), 1);
    assert_eq!(
        lookup_body(&store, "https://example.com/listing", None),
        None
    );
    assert_eq!(
        lookup_body(&store, "https://example.com/account", Some("user=1")),
        None
    );
    // The other user's private entry under the same tag is not theirs to purge.
    assert_eq!(
        lookup_body(&store, "https://example.com/account-2", Some("user=2")),
        Some(Bytes::from_static(b"user-2"))
    );

    let purged = store.purge(&operations, PrivatePurge::Client(None), None);
    assert_eq!(purged.deleted.total(), 0);
    let purged = store.purge(&operations, PrivatePurge::AllClients, None);
    assert_eq!((purged.deleted.total(), store.len()), (1, 0));
}

#[test]
fn zero_capacity_store_skips_insert() {
    let store = CacheStore::new(0);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let (stats, len) = store.insert_with_request(
        stored_entry(
            "https://example.com/a",
            CacheScope::Public,
            "a",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );

    assert_eq!(stats.size_evictions, 0);
    assert_eq!(len, 0);
    assert_eq!(store.len(), 0);
}

// Requirement: RFC 9110 section 7.6.1 for the hop-by-hop fields, and RFC 9111
// section 3.1 for `Proxy-Authenticate`, `Proxy-Authentication-Info` and
// `Proxy-Authorization`, which a cache must not store.
#[test]
fn strip_store_headers_removes_hop_by_hop_and_age() {
    let mut headers = HeaderMap::new();
    headers.insert(AGE, HeaderValue::from_static("60"));
    headers.insert(COOKIE, HeaderValue::from_static("a=b"));
    headers.insert(CONNECTION, HeaderValue::from_static("X-Custom"));
    headers.insert(
        "X-Custom".parse::<HeaderName>().unwrap(),
        HeaderValue::from_static("1"),
    );
    headers.insert(
        HeaderName::from_static("keep-alive"),
        HeaderValue::from_static("timeout=5"),
    );
    headers.insert(
        PROXY_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=test"),
    );
    headers.insert(
        "proxy-authentication-info",
        HeaderValue::from_static("nextnonce=\"n\""),
    );
    headers.insert(PROXY_AUTHORIZATION, HeaderValue::from_static("Basic abc"));
    headers.insert("proxy-connection", HeaderValue::from_static("keep-alive"));
    headers.insert(TE, HeaderValue::from_static("trailers"));
    headers.insert(TRAILER, HeaderValue::from_static("X-Checksum"));
    headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));

    strip_store_headers(&mut headers);

    assert!(!headers.contains_key(AGE));
    assert!(headers.contains_key(COOKIE));
    assert!(!headers.contains_key(CONNECTION));
    assert!(!headers.contains_key("X-Custom"));
    assert!(!headers.contains_key("keep-alive"));
    assert!(!headers.contains_key(PROXY_AUTHENTICATE));
    assert!(!headers.contains_key("proxy-authentication-info"));
    assert!(!headers.contains_key(PROXY_AUTHORIZATION));
    assert!(!headers.contains_key("proxy-connection"));
    assert!(!headers.contains_key(TE));
    assert!(!headers.contains_key(TRAILER));
    assert!(!headers.contains_key(TRANSFER_ENCODING));
    assert!(!headers.contains_key(UPGRADE));
}

#[test]
fn strip_store_headers_always_removes_set_cookie() {
    let mut headers = HeaderMap::new();
    headers.insert(SET_COOKIE, HeaderValue::from_static("session=abc"));
    strip_store_headers(&mut headers);
    assert!(!headers.contains_key(SET_COOKIE));
}

#[test]
fn stored_entry_keeps_lsc_cookies_but_drops_origin_set_cookie() {
    let store = CacheStore::new(4);
    let base_key = "https://example.com/private";
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    // Origin sends a session cookie plus LSCache cookie metadata.
    let mut upstream_headers = HeaderMap::new();
    upstream_headers.insert(SET_COOKIE, HeaderValue::from_static("session=abc"));
    upstream_headers.insert(
        HeaderName::from_static("lsc-cookie"),
        HeaderValue::from_static("lsc_session=xyz"),
    );
    let lsc_cookies = crate::lscache::collect_lsc_cookies(&upstream_headers);
    strip_store_headers(&mut upstream_headers);

    let mut entry = stored_entry(
        base_key,
        CacheScope::Private,
        "cached-body",
        VaryRule::default(),
    );
    entry.headers = std::sync::Arc::new(upstream_headers);
    entry.lsc_cookies = std::sync::Arc::new(lsc_cookies);
    store.insert_with_request(
        entry,
        Some("user=1"),
        &headers,
        &cookies,
        &FxHashMap::default(),
    );

    let LookupOutcome { entry: lookup, .. } = store.lookup(
        base_key,
        &headers,
        &cookies,
        Some("user=1"),
        &FxHashMap::default(),
    );
    let (lookup, _, _) = lookup.expect("expected private cache hit");
    assert!(!lookup.headers.contains_key(SET_COOKIE));
    assert_eq!(lookup.lsc_cookies.len(), 1);
    assert_eq!(lookup.lsc_cookies[0].to_str().unwrap(), "lsc_session=xyz");
}

#[test]
fn nothing_servable_when_variants_exist_but_no_request_matches() {
    let store = CacheStore::new(4);
    let vary = VaryRule {
        header_names: vec![HeaderName::from_static("accept-language")],
        cookie_names: Vec::new(),
        value: None,
        no_vary: false,
    };
    let en_headers = request_headers(&[(&HeaderName::from_static("accept-language"), "en-US")]);
    let fr_headers = request_headers(&[(&HeaderName::from_static("accept-language"), "fr-FR")]);
    let cookies = AHashMap::default();

    store.insert_with_request(
        stored_entry("https://example.com/vary", CacheScope::Public, "en", vary),
        None,
        &en_headers,
        &cookies,
        &FxHashMap::default(),
    );

    // A request whose headers match no stored variant is told apart from one
    // for an unknown base key, because variants exist for it.
    let LookupOutcome { entry: lookup, .. } = store.lookup(
        "https://example.com/vary",
        &fr_headers,
        &cookies,
        None,
        &FxHashMap::default(),
    );
    assert_eq!(lookup.map(|_| ()), Err(LookupMiss::NoMatchingVariant));

    let LookupOutcome { entry: lookup, .. } = store.lookup(
        "https://example.com/other",
        &fr_headers,
        &cookies,
        None,
        &FxHashMap::default(),
    );
    assert_eq!(lookup.map(|_| ()), Err(LookupMiss::UnknownBaseKey));
}

const ACCEPT_ENCODING_WITH_DICTIONARY: &str = "gzip, br, zstd, dcb, dcz";
const ACCEPT_ENCODING_WITHOUT_DICTIONARY: &str = "gzip, br, zstd";
const FIRST_HASH: &str = ":pZGm1Av0IEBKARczz7exkNYsZb8LzaMrV7J32a2fFG4=:";
const SECOND_HASH: &str = ":Ws0LCPQgfOMJoeXzeQgGEvgsrEDQhxXc4h6p51C3sbQ=:";

fn dictionary_request(available_dictionary: Option<&str>) -> HeaderMap {
    let accept_encoding = HeaderName::from_static("accept-encoding");
    let available_dictionary_name = HeaderName::from_static("available-dictionary");
    available_dictionary.map_or_else(
        || request_headers(&[(&accept_encoding, ACCEPT_ENCODING_WITHOUT_DICTIONARY)]),
        |hash| {
            request_headers(&[
                (&accept_encoding, ACCEPT_ENCODING_WITH_DICTIONARY),
                (&available_dictionary_name, hash),
            ])
        },
    )
}

fn vary_on(names: &[&'static str]) -> VaryRule {
    VaryRule {
        header_names: names.iter().copied().map(HeaderName::from_static).collect(),
        cookie_names: Vec::new(),
        value: None,
        no_vary: false,
    }
}

fn cached_body(store: &CacheStore, base_key: &str, headers: &HeaderMap) -> Option<Bytes> {
    store
        .lookup(
            base_key,
            headers,
            &AHashMap::default(),
            None,
            &FxHashMap::default(),
        )
        .entry
        .ok()
        .and_then(|(entry, _key, _hit)| entry.body)
}

// An RFC 9842 origin answers the same URL two ways: a full response with
// `Vary: Accept-Encoding` for a client without a dictionary, and a delta with
// `Vary: Accept-Encoding, Available-Dictionary` for one with a dictionary.
// Both variants live under one base key; each request must reach only its own.
#[test]
fn full_response_and_dictionary_delta_variants_do_not_cross() {
    let store = CacheStore::new(8);
    let base_key = "https://example.com/app.js";
    let cookies = AHashMap::default();
    let variables = FxHashMap::default();

    store.insert_with_request(
        stored_entry(
            base_key,
            CacheScope::Public,
            "full-response",
            vary_on(&["accept-encoding"]),
        ),
        None,
        &dictionary_request(None),
        &cookies,
        &variables,
    );
    store.insert_with_request(
        stored_entry(
            base_key,
            CacheScope::Public,
            "delta-against-first",
            vary_on(&["accept-encoding", "available-dictionary"]),
        ),
        None,
        &dictionary_request(Some(FIRST_HASH)),
        &cookies,
        &variables,
    );

    assert_eq!(
        cached_body(&store, base_key, &dictionary_request(None)),
        Some(Bytes::from_static(b"full-response")),
        "a client without a dictionary gets the full response"
    );
    assert_eq!(
        cached_body(&store, base_key, &dictionary_request(Some(FIRST_HASH))),
        Some(Bytes::from_static(b"delta-against-first")),
        "a client with the first dictionary gets its delta"
    );
    // The second client advertises `dcb, dcz`, so the full-response variant
    // (keyed on the shorter `Accept-Encoding`) does not match either. A miss
    // is correct: the origin decides what that client gets.
    assert_eq!(
        cached_body(&store, base_key, &dictionary_request(Some(SECOND_HASH))),
        None,
        "a client with another dictionary gets neither cached variant"
    );
}

// The stale-while-revalidate route returns from a separate branch of the
// lookup. It must apply the same `Available-Dictionary` rule.
#[test]
fn stale_dictionary_delta_is_served_only_for_the_same_available_dictionary() {
    let store = CacheStore::new(8);
    let base_key = "https://example.com/app.js";
    let cookies = AHashMap::default();
    let variables = FxHashMap::default();
    let mut entry = stored_entry(
        base_key,
        CacheScope::Public,
        "delta-against-first",
        vary_on(&["accept-encoding", "available-dictionary"]),
    );
    // The store reads the clock itself, so the entry is made stale by
    // backdating it: expired 1 second ago, inside a 60-second
    // stale-while-revalidate window. The test holds while it runs in under
    // 59 seconds.
    entry.ttl = Duration::ZERO;
    entry.created_at = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("the monotonic clock is more than one second past its origin");
    entry.stale_while_revalidate = Some(Duration::from_secs(60));
    store.insert_with_request(
        entry,
        None,
        &dictionary_request(Some(FIRST_HASH)),
        &cookies,
        &variables,
    );

    let same = store.lookup(
        base_key,
        &dictionary_request(Some(FIRST_HASH)),
        &cookies,
        None,
        &variables,
    );
    let (same_entry, _key, hit) = same
        .entry
        .expect("stale delta is served for the same dictionary");
    std::assert_matches!(hit, LookupHit::StaleWhileRevalidate);
    assert_eq!(
        same_entry.body,
        Some(Bytes::from_static(b"delta-against-first"))
    );

    let other = store.lookup(
        base_key,
        &dictionary_request(Some(SECOND_HASH)),
        &cookies,
        None,
        &variables,
    );
    assert!(
        other.entry.is_err(),
        "a stale delta against one dictionary must not be served for another"
    );
}

// RFC 9842 section 6.2: a response compressed against a dictionary carries
// `Vary: Accept-Encoding, Available-Dictionary`. A cached delta must only be
// served to a request that offers the same dictionary hash, in either scope.
fn assert_delta_served_only_for_same_dictionary(scope: CacheScope, private_key: Option<&str>) {
    let store = CacheStore::new(8);
    let base_key = "https://example.com/app.js";
    let accept_encoding = HeaderName::from_static("accept-encoding");
    let vary = vary_on(&["accept-encoding", "available-dictionary"]);
    let cookies = AHashMap::default();
    let variables = FxHashMap::default();
    let with_first_dictionary = dictionary_request(Some(FIRST_HASH));
    let with_second_dictionary = dictionary_request(Some(SECOND_HASH));
    // Deliberately non-conformant (RFC 9842 section 6.1 forbids advertising
    // `dcb`/`dcz` without `Available-Dictionary`): keeping `Accept-Encoding`
    // equal to the stored request isolates `Available-Dictionary` as the only
    // key dimension that differs. Do not "fix" it.
    let without_dictionary =
        request_headers(&[(&accept_encoding, ACCEPT_ENCODING_WITH_DICTIONARY)]);

    let (_stats, stored_count) = store.insert_with_request(
        stored_entry(base_key, scope, "delta-against-first", vary),
        private_key,
        &with_first_dictionary,
        &cookies,
        &variables,
    );
    assert_eq!(stored_count, 1, "the delta must be stored");

    let first = store.lookup(
        base_key,
        &with_first_dictionary,
        &cookies,
        private_key,
        &variables,
    );
    let (first_entry, _key, _hit) = first.entry.expect("same dictionary hits");
    assert_eq!(first_entry.scope, scope);
    assert_eq!(
        first_entry.body,
        Some(Bytes::from_static(b"delta-against-first"))
    );

    let second = store.lookup(
        base_key,
        &with_second_dictionary,
        &cookies,
        private_key,
        &variables,
    );
    assert!(
        second.entry.is_err(),
        "a delta against one dictionary must not be served for another"
    );

    let none = store.lookup(
        base_key,
        &without_dictionary,
        &cookies,
        private_key,
        &variables,
    );
    assert!(
        none.entry.is_err(),
        "a delta must not be served to a client that offered no dictionary"
    );
}

#[test]
fn public_dictionary_delta_is_served_only_for_the_same_available_dictionary() {
    assert_delta_served_only_for_same_dictionary(CacheScope::Public, None);
}

#[test]
fn private_dictionary_delta_is_served_only_for_the_same_available_dictionary() {
    assert_delta_served_only_for_same_dictionary(CacheScope::Private, Some("user=1"));
}

// On a miss for a URL that already has stored variants, the cache stage
// coalesces concurrent requests on the key from `primary_candidate_key`.
// Requests that offer different dictionaries must get separate in-flight
// slots, or one would wait on a fetch whose response it cannot use
// (RFC 9842 section 6.2). This checks the key; the stage's use of it is
// covered only by the sequential e2e tests, not by a concurrent one.
#[test]
fn dictionary_requests_get_distinct_inflight_keys() {
    let store = CacheStore::new(8);
    let base_key = "https://example.com/app.js";
    let cookies = AHashMap::default();
    let variables = FxHashMap::default();
    let entry = stored_entry(
        base_key,
        CacheScope::Public,
        "delta-against-first",
        vary_on(&["accept-encoding", "available-dictionary"]),
    );
    store.insert_with_request(
        entry,
        None,
        &dictionary_request(Some(FIRST_HASH)),
        &cookies,
        &variables,
    );

    let first_key = store
        .primary_candidate_key(
            base_key,
            &dictionary_request(Some(FIRST_HASH)),
            &cookies,
            None,
            &variables,
        )
        .expect("the stored variant gives a candidate key");
    let second_key = store
        .primary_candidate_key(
            base_key,
            &dictionary_request(Some(SECOND_HASH)),
            &cookies,
            None,
            &variables,
        )
        .expect("the stored variant gives a candidate key");
    assert_ne!(first_key, second_key);

    std::assert_matches!(store.begin_fetch(&first_key), Fetch::Leader);
    std::assert_matches!(
        store.begin_fetch(&second_key),
        Fetch::Leader,
        "a request with another dictionary must not wait on the first fetch"
    );
    assert_eq!(store.active_locks(), 2);

    // Control: a second request with the same dictionary does coalesce.
    std::assert_matches!(store.begin_fetch(&first_key), Fetch::Follower(_));
    assert_eq!(store.active_locks(), 2);
}

// A 304 from the backend refreshes the stored delta's headers
// (RFC 9111 section 4.3.4). The refreshed entry keeps its `dcz` coding and
// body, and takes the new freshness lifetime.
#[test]
fn revalidated_dictionary_delta_keeps_its_coding() {
    let store = CacheStore::new(8);
    let base_key = "https://example.com/app.js";
    let cookies = AHashMap::default();
    let variables = FxHashMap::default();
    let mut entry = stored_entry(
        base_key,
        CacheScope::Public,
        "delta-against-first",
        vary_on(&["accept-encoding", "available-dictionary"]),
    );
    Arc::make_mut(&mut entry.headers)
        .insert(header::CONTENT_ENCODING, HeaderValue::from_static("dcz"));
    store.insert_with_request(
        entry,
        None,
        &dictionary_request(Some(FIRST_HASH)),
        &cookies,
        &variables,
    );
    let (_, first_key, _) = store
        .lookup(
            base_key,
            &dictionary_request(Some(FIRST_HASH)),
            &cookies,
            None,
            &variables,
        )
        .entry
        .expect("the delta is cached for the first dictionary");

    // A 304 should not carry Content-Encoding (RFC 9110 section 15.4.5).
    let mut not_modified = HeaderMap::new();
    not_modified.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=120"),
    );
    let refreshed = refresh(&store, &first_key, not_modified).expect("the entry exists to refresh");
    assert_eq!(
        refreshed.get(header::CONTENT_ENCODING),
        Some(&HeaderValue::from_static("dcz"))
    );

    let (same_entry, _, _) = store
        .lookup(
            base_key,
            &dictionary_request(Some(FIRST_HASH)),
            &cookies,
            None,
            &variables,
        )
        .entry
        .expect("the refreshed delta is served for the same dictionary");
    assert_eq!(same_entry.ttl, Duration::from_secs(120));
    assert_eq!(
        same_entry.body,
        Some(Bytes::from_static(b"delta-against-first"))
    );
}

/// A response with `body`, `date` seconds after the epoch and `age` seconds old.
fn dated_entry(body: &str, date: Option<u64>, age: u64, vary: VaryRule) -> StoredEntry {
    let mut entry = stored_entry("https://example.com/p", CacheScope::Public, body, vary);
    if let Some(date) = date {
        let date = httpdate::fmt_http_date(SystemTime::UNIX_EPOCH + Duration::from_secs(date));
        Arc::make_mut(&mut entry.headers)
            .insert(header::DATE, HeaderValue::from_str(&date).unwrap());
    }
    entry.created_at -= Duration::from_secs(age);
    entry
}

// Requirement: RFC 9111 section 4: "When more than one suitable response is
// stored, a cache MUST use the most recent one (as determined by the Date header
// field)."
#[test]
fn the_most_recent_of_several_matching_responses_is_used() {
    let on_language = || vary_on(&["accept-language"]);
    let request = request_headers(&[(&header::ACCEPT_LANGUAGE, "en")]);
    let cookies = AHashMap::default();
    let variables = FxHashMap::default();
    for (first, second, expected) in [
        ((Some(100), 0), (Some(200), 0), "second"),
        ((Some(200), 0), (Some(100), 0), "first"),
        // The same second, and no `Date`.
        ((Some(100), 5), (Some(100), 1), "second"),
        ((None, 5), (None, 1), "second"),
        ((None, 1), (None, 5), "first"),
        // A fresh response goes before a newer stale one.
        ((Some(100), 0), (Some(200), 90), "first"),
    ] {
        let store = CacheStore::new(4);
        for ((date, age), body, vary) in [
            (first, "first", VaryRule::default()),
            (second, "second", on_language()),
        ] {
            let mut entry = dated_entry(body, date, age, vary);
            entry.stale_while_revalidate = Some(Duration::from_secs(300));
            store.insert_with_request(entry, None, &request, &cookies, &variables);
        }
        let (found, _, _) = store
            .lookup(
                "https://example.com/p",
                &request,
                &cookies,
                None,
                &variables,
            )
            .entry
            .unwrap();
        assert_eq!(
            found.body,
            Some(Bytes::from(expected)),
            "{first:?} {second:?}"
        );
    }
}

// Requirement: RFC 5861 sections 3 and 4: each stale window counts from the expiry
// of the response, so the entry is kept for the longer one. RFC 9111 section
// 5.2.2.2: `must-revalidate` allows no stale use, so nothing needs the entry then.
#[test]
fn an_entry_is_kept_for_the_longer_of_its_stale_windows() {
    let seconds = |value: Option<u64>| value.map(Duration::from_secs);
    // The entries live for 60 seconds and are 100 seconds old.
    for (while_revalidate, if_error, must_revalidate, is_kept) in [
        (None, None, false, false),
        (None, Some(60), false, true),
        (Some(60), None, false, true),
        (Some(10), Some(60), false, true),
        (Some(60), Some(10), false, true),
        (Some(10), Some(20), false, false),
        (None, Some(60), true, false),
        (Some(60), None, true, false),
    ] {
        let mut entry = dated_entry("body", None, 100, VaryRule::default());
        entry.stale_while_revalidate = seconds(while_revalidate);
        entry.stale_if_error = seconds(if_error);
        entry.must_revalidate = must_revalidate;

        let restored = CacheStore::new(4);
        assert_eq!(
            restored.restore_entry("key".to_owned(), entry.clone()),
            is_kept
        );

        let store = CacheStore::new(4);
        store.insert_with_request(
            entry,
            None,
            &HeaderMap::new(),
            &AHashMap::default(),
            &FxHashMap::default(),
        );
        assert_eq!(store.cleanup_expired(), usize::from(!is_kept));
    }
}

/// An entry with an entity tag that lives for 60 seconds, without stale windows.
fn tagged_entry(path: &str, age: u64) -> StoredEntry {
    let base_key = format!("https://example.com/{path}");
    let mut entry = stored_entry(&base_key, CacheScope::Public, path, VaryRule::default());
    entry.etag = Some(HeaderValue::from_static("\"v1\""));
    entry.created_at -= Duration::from_secs(age);
    entry
}

fn insert_plain(store: &CacheStore, entry: StoredEntry) {
    store.insert_with_request(
        entry,
        None,
        &HeaderMap::new(),
        &AHashMap::default(),
        &FxHashMap::default(),
    );
}

fn has_page(store: &CacheStore, path: &str) -> bool {
    let candidates = store.candidates(
        &format!("https://example.com/{path}"),
        &HeaderMap::new(),
        &AHashMap::default(),
        None,
        &FxHashMap::default(),
    );
    !candidates.is_empty()
}

// Requirement: RFC 9111 section 4.3: a stale response with a validator can be
// confirmed by the upstream, so it is kept for an hour after its expiry, also with
// `must-revalidate`. A validator of an error can't be confirmed (RFC 9110 section
// 13.2.1).
#[test]
fn an_expired_entry_with_a_validator_is_kept_for_its_revalidation() {
    let error = StatusCode::NOT_FOUND;
    for (age, status, has_tag, must_revalidate, is_kept) in [
        (100, StatusCode::OK, true, false, true),
        (100, StatusCode::OK, true, true, true),
        (3600, StatusCode::OK, true, false, true),
        (3700, StatusCode::OK, true, false, false),
        (100, StatusCode::OK, false, false, false),
        (100, error, true, false, false),
    ] {
        let mut entry = tagged_entry("page", age);
        entry.status = status;
        entry.must_revalidate = must_revalidate;
        if !has_tag {
            entry.etag = None;
        }
        let restored = CacheStore::new(4);
        assert_eq!(
            restored.restore_entry("key".to_owned(), entry.clone()),
            is_kept
        );
        let store = CacheStore::new(4);
        insert_plain(&store, entry);
        assert_eq!(store.cleanup_expired(), usize::from(!is_kept), "{age}");
        assert_eq!(store.len(), usize::from(is_kept));
    }
}

// Requirement: an entry that only waits for a revalidation must not push out one
// that answers requests, and the one that expired first goes first.
#[test]
fn a_full_store_gives_up_expired_entries_first() {
    let store = CacheStore::new(4);
    for (path, age) in [("old", 200), ("a", 0), ("older", 300), ("b", 0)] {
        insert_plain(&store, tagged_entry(path, age));
    }
    store.cleanup_expired();
    let pages = ["a", "b", "old", "older", "c", "d"];
    let stored = || pages.map(|path| has_page(&store, path));
    assert_eq!(stored(), [true, true, true, true, false, false]);

    insert_plain(&store, tagged_entry("c", 0));
    assert_eq!(stored(), [true, true, true, false, true, false]);
    insert_plain(&store, tagged_entry("d", 0));
    assert_eq!(stored(), [true, true, false, false, true, true]);
    assert_eq!(store.len(), 4);
}

// Requirement: an entry that was confirmed since the last scan is fresh, and a
// replaced one needs no other place.
#[test]
fn a_confirmed_entry_keeps_its_place() {
    let store = CacheStore::new(3);
    for (path, age) in [("confirmed", 200), ("expired", 100), ("a", 0)] {
        insert_plain(&store, tagged_entry(path, age));
    }
    store.cleanup_expired();
    insert_plain(&store, tagged_entry("confirmed", 0));
    assert_eq!(store.len(), 3);
    insert_plain(&store, tagged_entry("b", 0));
    assert!(has_page(&store, "confirmed"));
    assert!(!has_page(&store, "expired"));
}

// Requirement: a smaller limit removes the entries that answer nothing first.
#[test]
fn a_lowered_limit_removes_expired_entries_first() {
    let store = CacheStore::new(4);
    for (path, age) in [("a", 0), ("old", 100), ("b", 0), ("older", 200)] {
        insert_plain(&store, tagged_entry(path, age));
    }
    store.cleanup_expired();
    store.set_max_entries(2);
    assert!(has_page(&store, "a") && has_page(&store, "b"));
    assert_eq!(store.len(), 2);
}
