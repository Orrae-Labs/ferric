use super::*;
use rustc_hash::FxHashMap;
#[test]
fn stored_entry_preserves_etag_and_last_modified() {
    let store = CacheStore::new(4);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let mut entry = stored_entry(
        "https://example.com/page",
        CacheScope::Public,
        "body",
        VaryRule::default(),
    );
    entry.etag = Some(HeaderValue::from_static("\"abc123\""));
    entry.last_modified = Some(HeaderValue::from_static("Wed, 01 Jan 2025 00:00:00 GMT"));

    store.insert_with_request(entry, None, &headers, &cookies, &FxHashMap::default());

    let LookupOutcome { entry: lookup, .. } = store.lookup(
        "https://example.com/page",
        &headers,
        &cookies,
        None,
        &FxHashMap::default(),
    );
    let (lookup, _, _) = lookup.expect("expected cache hit");
    assert_eq!(lookup.etag, Some(HeaderValue::from_static("\"abc123\"")));
    assert_eq!(
        lookup.last_modified,
        Some(HeaderValue::from_static("Wed, 01 Jan 2025 00:00:00 GMT"))
    );
}

#[test]
fn update_entry_headers_by_key_updates_validators() {
    let store = CacheStore::new(4);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let mut entry = stored_entry(
        "https://example.com/page",
        CacheScope::Public,
        "body",
        VaryRule::default(),
    );
    entry.etag = Some(HeaderValue::from_static("W/\"v1\""));

    store.insert_with_request(entry, None, &headers, &cookies, &FxHashMap::default());

    let mut new_headers = HeaderMap::new();
    new_headers.insert(http::header::ETAG, HeaderValue::from_static("\"v1\""));

    let result = refresh(
        &store,
        "https://example.com/page\nscope=public",
        new_headers,
    );

    assert!(result.is_some());
    let updated = result.unwrap();
    assert_eq!(
        updated.get(http::header::ETAG),
        Some(&HeaderValue::from_static("\"v1\""))
    );
}

#[test]
fn lookup_returns_cache_key_for_revalidation() {
    let store = CacheStore::new(4);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let entry = stored_entry(
        "https://example.com/page",
        CacheScope::Public,
        "body",
        VaryRule::default(),
    );
    store.insert_with_request(entry, None, &headers, &cookies, &FxHashMap::default());

    let LookupOutcome { entry: lookup, .. } = store.lookup(
        "https://example.com/page",
        &headers,
        &cookies,
        None,
        &FxHashMap::default(),
    );
    let (_, cache_key, _) = lookup.expect("expected cache hit");
    assert!(cache_key.contains("scope=public"));
}

#[test]
fn update_entry_headers_recalculates_ttl_from_304() {
    let store = CacheStore::new(4);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let entry = stored_entry(
        "https://example.com/page",
        CacheScope::Public,
        "body",
        VaryRule::default(),
    );
    store.insert_with_request(entry, None, &headers, &cookies, &FxHashMap::default());

    let mut new_headers = HeaderMap::new();
    new_headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=120"),
    );

    let _ = refresh(
        &store,
        "https://example.com/page\nscope=public",
        new_headers,
    );

    let LookupOutcome { entry: lookup, .. } = store.lookup(
        "https://example.com/page",
        &headers,
        &cookies,
        None,
        &FxHashMap::default(),
    );
    let (lookup, _, _) = lookup.expect("expected cache hit");
    assert_eq!(lookup.ttl, Duration::from_secs(120));
}

#[test]
fn update_entry_headers_recalculates_swr_and_must_revalidate() {
    let store = CacheStore::new(4);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let entry = stored_entry(
        "https://example.com/page",
        CacheScope::Public,
        "body",
        VaryRule::default(),
    );
    store.insert_with_request(entry, None, &headers, &cookies, &FxHashMap::default());

    let mut new_headers = HeaderMap::new();
    new_headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60, stale-while-revalidate=30, must-revalidate"),
    );

    let _ = refresh(
        &store,
        "https://example.com/page\nscope=public",
        new_headers,
    );

    let LookupOutcome {
        entry: Ok((lookup, _, hit)),
        ..
    } = store.lookup(
        "https://example.com/page",
        &headers,
        &cookies,
        None,
        &FxHashMap::default(),
    )
    else {
        panic!("expected cache hit");
    };
    std::assert_matches!(hit, LookupHit::Fresh);
    assert!(lookup.must_revalidate);
}

#[test]
fn update_entry_headers_replaces_not_appends_field_values() {
    let store = CacheStore::new(4);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let mut entry = stored_entry(
        "https://example.com/page",
        CacheScope::Public,
        "body",
        VaryRule::default(),
    );
    std::sync::Arc::make_mut(&mut entry.headers)
        .append(CACHE_CONTROL, HeaderValue::from_static("max-age=999"));
    store.insert_with_request(entry, None, &headers, &cookies, &FxHashMap::default());

    let mut new_headers = HeaderMap::new();
    new_headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=120"),
    );

    let result = refresh(
        &store,
        "https://example.com/page\nscope=public",
        new_headers,
    );

    let updated = result.expect("expected header update");
    let cache_control: Vec<&str> = updated
        .get_all(CACHE_CONTROL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert_eq!(cache_control, vec!["public, max-age=120"]);

    let LookupOutcome { entry: lookup, .. } = store.lookup(
        "https://example.com/page",
        &headers,
        &cookies,
        None,
        &FxHashMap::default(),
    );
    let (lookup, _, _) = lookup.expect("expected cache hit");
    assert_eq!(lookup.ttl, Duration::from_secs(120));

    // This test once expected the other fields of a 304 with `Set-Cookie` in the
    // public entry. They can be meant for one client, like the cookie.
    let mut personal = HeaderMap::new();
    personal.insert(CACHE_CONTROL, HeaderValue::from_static("public, max-age=5"));
    personal.insert(http::header::SET_COOKIE, HeaderValue::from_static("b=2"));
    let key = "https://example.com/page\nscope=public";
    assert_eq!(refresh(&store, key, personal), None);
    let entry = store.entries.get(key).unwrap();
    assert_eq!(entry.ttl, Duration::from_secs(120));
    assert!(!entry.headers.contains_key(http::header::SET_COOKIE));
}

#[test]
fn purge_all_scoped_to_requesting_host() {
    let store = CacheStore::new(8);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let mut host_a = stored_entry(
        "https://a.example.com/page",
        CacheScope::Public,
        "a",
        VaryRule::default(),
    );
    host_a.purge_host = "a.example.com".to_string();
    store.insert_with_request(host_a, None, &headers, &cookies, &FxHashMap::default());

    let mut host_b = stored_entry(
        "https://b.example.com/page",
        CacheScope::Public,
        "b",
        VaryRule::default(),
    );
    host_b.purge_host = "b.example.com".to_string();
    store.insert_with_request(host_b, None, &headers, &cookies, &FxHashMap::default());

    let operations = vec![PurgeOperation {
        scope: CacheScope::Public,
        selectors: vec![PurgeSelector::All],
        mode: PurgeMode::Delete,
    }];

    let purged = store.purge(&operations, PrivatePurge::AllClients, Some("b.example.com"));
    assert_eq!(purged.deleted.total(), 1);
    assert_eq!(store.len(), 1);
    assert!(
        store
            .lookup(
                "https://b.example.com/page",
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
                "https://a.example.com/page",
                &headers,
                &cookies,
                None,
                &FxHashMap::default()
            )
            .entry
            .is_ok()
    );

    // A host-ambiguous purge (no requesting host) is zone-wide.
    let purged = store.purge(&operations, PrivatePurge::AllClients, None);
    assert_eq!(purged.deleted.total(), 1);
    assert_eq!(store.len(), 0);
}

#[test]
fn tag_purge_scoped_to_requesting_host() {
    let store = CacheStore::new(8);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let mut host_a = stored_entry(
        "https://a.example.com/a",
        CacheScope::Public,
        "a",
        VaryRule::default(),
    );
    host_a.purge_host = "a.example.com".to_string();
    host_a.tags = vec![ScopedTag {
        scope: CacheScope::Public,
        name: "v1".to_string(),
    }];
    store.insert_with_request(host_a, None, &headers, &cookies, &FxHashMap::default());

    let mut host_b = stored_entry(
        "https://b.example.com/b",
        CacheScope::Public,
        "b",
        VaryRule::default(),
    );
    host_b.purge_host = "b.example.com".to_string();
    host_b.tags = vec![ScopedTag {
        scope: CacheScope::Public,
        name: "v1".to_string(),
    }];
    store.insert_with_request(host_b, None, &headers, &cookies, &FxHashMap::default());

    let operations = vec![PurgeOperation {
        scope: CacheScope::Public,
        selectors: vec![PurgeSelector::Tag("v1".to_string())],
        mode: PurgeMode::Delete,
    }];

    let purged = store.purge(&operations, PrivatePurge::AllClients, Some("a.example.com"));
    assert_eq!(purged.deleted.total(), 1);
    assert_eq!(store.len(), 1);
    assert!(
        store
            .lookup(
                "https://a.example.com/a",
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
                "https://b.example.com/b",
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
fn variants_cleaned_up_after_purge_removes_all_entries() {
    let store = CacheStore::new(8);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let entry = stored_entry(
        "https://example.com/page",
        CacheScope::Public,
        "body",
        VaryRule::default(),
    );
    store.insert_with_request(entry, None, &headers, &cookies, &FxHashMap::default());

    assert!(store.index.variants("https://example.com/page").is_some());

    let operations = vec![PurgeOperation {
        scope: CacheScope::Public,
        selectors: vec![PurgeSelector::All],
        mode: PurgeMode::Delete,
    }];
    store.purge(&operations, PrivatePurge::AllClients, None);

    assert!(store.index.variants("https://example.com/page").is_none());
}

#[test]
fn variants_removed_after_size_eviction() {
    let store = CacheStore::new(1);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let entry1 = stored_entry(
        "https://example.com/a",
        CacheScope::Public,
        "a",
        VaryRule::default(),
    );
    store.insert_with_request(entry1, None, &headers, &cookies, &FxHashMap::default());

    let entry2 = stored_entry(
        "https://example.com/b",
        CacheScope::Public,
        "b",
        VaryRule::default(),
    );
    let (stats, _) =
        store.insert_with_request(entry2, None, &headers, &cookies, &FxHashMap::default());

    // Inserting b evicts a; a's orphaned base key must be dropped
    assert_eq!(stats.size_evictions, 1);
    assert!(store.index.variants("https://example.com/a").is_none());
    assert!(store.index.variants("https://example.com/b").is_some());
}

#[test]
fn variants_kept_when_other_variant_survives_eviction() {
    let store = CacheStore::new(1);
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
        stored_entry(
            "https://example.com/page",
            CacheScope::Public,
            "en",
            vary.clone(),
        ),
        None,
        &en_headers,
        &cookies,
        &FxHashMap::default(),
    );
    let (stats, _) = store.insert_with_request(
        stored_entry("https://example.com/page", CacheScope::Public, "fr", vary),
        None,
        &fr_headers,
        &cookies,
        &FxHashMap::default(),
    );

    // The en variant is evicted, but the fr variant still references the base
    assert_eq!(stats.size_evictions, 1);
    assert!(store.index.variants("https://example.com/page").is_some());
    assert!(
        store
            .lookup(
                "https://example.com/page",
                &fr_headers,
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
                "https://example.com/page",
                &en_headers,
                &cookies,
                None,
                &FxHashMap::default()
            )
            .entry
            .is_err()
    );
}

#[test]
fn expired_entry_not_served_before_cleanup() {
    let store = CacheStore::new(4);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    store.insert_with_request(
        stored_entry(
            "https://example.com/page",
            CacheScope::Public,
            "body",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );
    {
        let mut expired_entry = store
            .entries
            .get("https://example.com/page\nscope=public")
            .expect("expected inserted entry");
        expired_entry.created_at = Instant::now()
            .checked_sub(Duration::from_secs(120))
            .unwrap();
        expired_entry.ttl = Duration::from_secs(1);
        assert!(
            store
                .entries
                .replace(
                    "https://example.com/page\nscope=public".to_string(),
                    expired_entry,
                    false,
                )
                .is_ok()
        );
    }

    // The cleanup task is not running: the expired entry is still present in
    // the cache, but the age checks skip it and it is not served.
    let outcome = store.lookup(
        "https://example.com/page",
        &headers,
        &cookies,
        None,
        &FxHashMap::default(),
    );
    assert_eq!(outcome.stats.expired_evictions, 0);
    assert!(outcome.entry.is_err());
    assert!(
        store
            .entries
            .get("https://example.com/page\nscope=public")
            .is_some()
    );
}

#[test]
fn purge_stale_expires_entry_for_stale_serving() {
    let store = CacheStore::new(8);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();
    let no_vars = FxHashMap::default();

    let mut entry = stored_entry(
        "https://example.com/page",
        CacheScope::Public,
        "v1",
        VaryRule::default(),
    );
    entry.stale_while_revalidate = Some(Duration::from_secs(120));
    entry.tags = vec![ScopedTag {
        scope: CacheScope::Public,
        name: "stale-tag".to_string(),
    }];
    store.insert_with_request(entry, None, &headers, &cookies, &no_vars);

    let operations = vec![PurgeOperation {
        scope: CacheScope::Public,
        selectors: vec![PurgeSelector::Tag("stale-tag".to_string())],
        mode: PurgeMode::Expire,
    }];
    let purged = store.purge(&operations, PrivatePurge::AllClients, None);
    assert_eq!(purged.expired.total(), 1);
    // Soft purge retains the entry (unlike a hard purge).
    assert_eq!(store.len(), 1);

    let LookupOutcome { entry: lookup, .. } = store.lookup(
        "https://example.com/page",
        &headers,
        &cookies,
        None,
        &no_vars,
    );
    let (_, _, hit) = lookup.expect("stale entry should still serve");
    std::assert_matches!(hit, LookupHit::StaleWhileRevalidate);
}

#[test]
fn purge_stale_without_window_behaves_like_miss() {
    let store = CacheStore::new(8);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();
    let no_vars = FxHashMap::default();

    // No stale-while-revalidate window: expiring can only miss.
    store.insert_with_request(
        stored_entry(
            "https://example.com/page",
            CacheScope::Public,
            "v1",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &no_vars,
    );

    let operations = vec![PurgeOperation {
        scope: CacheScope::Public,
        selectors: vec![PurgeSelector::All],
        mode: PurgeMode::Expire,
    }];
    let purged = store.purge(&operations, PrivatePurge::AllClients, None);
    assert_eq!(purged.expired.total(), 1);
    assert_eq!(store.len(), 1);

    let outcome = store.lookup(
        "https://example.com/page",
        &headers,
        &cookies,
        None,
        &no_vars,
    );
    assert_eq!(outcome.entry.map(|_| ()), Err(LookupMiss::Expired));
}

#[test]
fn vary_value_partitions_stored_variants() {
    let store = CacheStore::new(8);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();
    let vary = VaryRule {
        header_names: Vec::new(),
        cookie_names: Vec::new(),
        value: Some("device_class".to_string()),
        no_vary: false,
    };
    let mobile_vars: FxHashMap<String, String> =
        std::iter::once(("device_class".to_string(), "mobile".to_string())).collect();
    let desktop_vars = FxHashMap::default();

    store.insert_with_request(
        stored_entry(
            "https://example.com/page",
            CacheScope::Public,
            "mobile-body",
            vary.clone(),
        ),
        None,
        &headers,
        &cookies,
        &mobile_vars,
    );
    // A request without the variable misses the mobile variant.
    assert!(
        store
            .lookup(
                "https://example.com/page",
                &headers,
                &cookies,
                None,
                &desktop_vars
            )
            .entry
            .is_err()
    );

    store.insert_with_request(
        stored_entry(
            "https://example.com/page",
            CacheScope::Public,
            "desktop-body",
            vary,
        ),
        None,
        &headers,
        &cookies,
        &desktop_vars,
    );

    let mobile = store
        .lookup(
            "https://example.com/page",
            &headers,
            &cookies,
            None,
            &mobile_vars,
        )
        .entry
        .expect("mobile variant should hit");
    assert_eq!(
        mobile.0.body,
        Some(bytes::Bytes::from_static(b"mobile-body"))
    );
    let desktop = store
        .lookup(
            "https://example.com/page",
            &headers,
            &cookies,
            None,
            &desktop_vars,
        )
        .entry
        .expect("desktop variant should hit");
    assert_eq!(
        desktop.0.body,
        Some(bytes::Bytes::from_static(b"desktop-body"))
    );
}

fn authorized_request() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_static("Bearer t"),
    );
    headers
}

fn serves(
    store: &CacheStore,
    base_key: &str,
    headers: &HeaderMap,
    private_key: Option<&str>,
) -> bool {
    store
        .lookup(
            base_key,
            headers,
            &AHashMap::default(),
            private_key,
            &FxHashMap::default(),
        )
        .entry
        .is_ok()
}

#[test]
fn an_authorized_request_uses_a_public_entry_only_with_permission() {
    // RFC 9111 section 3.5: without `public`, `must-revalidate` or
    // `s-maxage`, a stored response must not answer a request with
    // `Authorization`, even when a request without it stored the response.
    for answers_authorized in [false, true] {
        let store = CacheStore::new(4);
        let base_key = "https://example.com/page";
        let mut entry = stored_entry(base_key, CacheScope::Public, "body", VaryRule::default());
        entry.answers_authorized = answers_authorized;
        store.insert_with_request(
            entry,
            None,
            &HeaderMap::new(),
            &AHashMap::default(),
            &FxHashMap::default(),
        );
        assert!(serves(&store, base_key, &HeaderMap::new(), None));
        assert_eq!(
            serves(&store, base_key, &authorized_request(), None),
            answers_authorized
        );
    }
}

#[test]
fn an_authorized_request_still_uses_its_own_private_entry() {
    let store = CacheStore::new(4);
    let base_key = "https://example.com/account";
    let mut entry = stored_entry(base_key, CacheScope::Private, "mine", VaryRule::default());
    entry.answers_authorized = false;
    store.insert_with_request(
        entry,
        Some("user=1"),
        &HeaderMap::new(),
        &AHashMap::default(),
        &FxHashMap::default(),
    );
    assert!(serves(
        &store,
        base_key,
        &authorized_request(),
        Some("user=1")
    ));
}

#[test]
fn revalidation_recomputes_the_authorized_permission() {
    let store = CacheStore::new(4);
    let base_key = "https://example.com/page";
    let key = "https://example.com/page\nscope=public";
    let mut entry = stored_entry(base_key, CacheScope::Public, "body", VaryRule::default());
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
    entry.headers = Arc::new(headers);
    entry.answers_authorized = false;
    store.insert_with_request(
        entry,
        None,
        &HeaderMap::new(),
        &AHashMap::default(),
        &FxHashMap::default(),
    );
    assert!(!serves(&store, base_key, &authorized_request(), None));

    // A 304 that now says `public` grants the permission.
    let mut not_modified = HeaderMap::new();
    not_modified.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60"),
    );
    refresh(&store, key, not_modified);
    assert!(serves(&store, base_key, &authorized_request(), None));

    // One that drops it again takes it away.
    let mut not_modified = HeaderMap::new();
    not_modified.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
    refresh(&store, key, not_modified);
    assert!(!serves(&store, base_key, &authorized_request(), None));
}

#[test]
fn the_url_index_holds_only_base_keys_with_entries() {
    let store = CacheStore::new(4);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();
    for listener in ["80", "443"] {
        let base_key = format!("https://example.com\0{listener}\0/page");
        let mut entry = stored_entry(&base_key, CacheScope::Public, "body", VaryRule::default());
        entry.purge_host = "example.com".to_string();
        store.insert_with_request(entry, None, &headers, &cookies, &FxHashMap::default());
    }
    let indexed = |store: &CacheStore| store.index.base_keys_of_url("/page");
    assert_eq!(indexed(&store), 2);

    let other_host = store.invalidate_url("other.test", "https://other.test\0/page");
    assert_eq!(other_host, ScopeCounts::default());
    assert_eq!(indexed(&store), 2);

    let removed = store.invalidate_url("example.com", "https://example.com\0/page");
    assert_eq!(removed.public, 2);
    assert_eq!(indexed(&store), 0);
    assert_eq!(store.index.len(), 0);
}

// Requirement: a purge that expires an entry says that it is out of date. The
// 304 to an earlier request must not make it fresh again, but one to a later
// request must.
#[test]
fn a_304_does_not_undo_a_purge_after_its_request() {
    let store = CacheStore::new(4);
    let mut entry = stored_entry("/page", CacheScope::Public, "body", VaryRule::default());
    entry.etag = Some(HeaderValue::from_static("\"v1\""));
    entry.stale_while_revalidate = Some(Duration::from_secs(60));
    store.insert_with_request(
        entry,
        None,
        &HeaderMap::new(),
        &AHashMap::default(),
        &FxHashMap::default(),
    );
    let key = "/page\nscope=public";
    let headers = request_headers(&[(&CACHE_CONTROL, "public, max-age=60")]);
    let refresh_at = |request_time| {
        let etag = HeaderValue::from_static("\"v1\"");
        let update = HeaderUpdate {
            headers: headers.clone(),
            vary: Some(&VaryRule::default()),
            ls_control: None,
            litespeed_override_cache_control: false,
            enable_stale_if_error: true,
            has_authorization: false,
            request_time,
            own_purge: None,
            validators: Validators {
                etag: Some(&etag),
                last_modified: None,
            },
        };
        store.update_entry_headers_by_key(key, update).is_some()
    };
    let before = Instant::now();
    let operations = [PurgeOperation {
        scope: CacheScope::Public,
        selectors: vec![PurgeSelector::All],
        mode: PurgeMode::Expire,
    }];
    store.purge(&operations, PrivatePurge::AllClients, None);

    assert!(!refresh_at(before));
    assert_eq!(store.entries.get(key).unwrap().ttl, Duration::ZERO);
    assert!(refresh_at(Instant::now() + Duration::from_nanos(1)));
    assert_eq!(store.entries.get(key).unwrap().ttl, Duration::from_secs(60));
}
