//! Entries whose `No-Vary-Search` lets them answer several URLs.

use super::*;

const NO_VARY_SEARCH: HeaderName = HeaderName::from_static("no-vary-search");
const IGNORES_UTM: &str = "params=(\"utm\")";

fn varied(base_key: &str, field: &'static str, body: &str) -> StoredEntry {
    let mut entry = stored_entry(base_key, CacheScope::Public, body, VaryRule::default());
    Arc::make_mut(&mut entry.headers).insert(NO_VARY_SEARCH, HeaderValue::from_static(field));
    entry
}

fn insert(store: &CacheStore, entry: StoredEntry) {
    store.insert_with_request(
        entry,
        None,
        &HeaderMap::new(),
        &AHashMap::default(),
        &FxHashMap::default(),
    );
}

fn found(store: &CacheStore, url: &str) -> Option<Bytes> {
    let outcome = store.lookup(
        url,
        &HeaderMap::new(),
        &AHashMap::default(),
        None,
        &FxHashMap::default(),
    );
    outcome.entry.ok().and_then(|(entry, ..)| entry.body)
}

fn fetch_key(store: &CacheStore, url: &str) -> Option<String> {
    store.primary_candidate_key(
        url,
        &HeaderMap::new(),
        &AHashMap::default(),
        None,
        &FxHashMap::default(),
    )
}

// Requirement: draft-ietf-httpbis-no-vary-search section 7.
#[test]
fn one_entry_answers_equivalent_urls() {
    let store = CacheStore::new(16);
    insert(&store, varied("/p?id=1&utm=a", IGNORES_UTM, "one"));
    for url in ["/p?id=1", "/p?id=1&utm=b", "/p?utm=c&id=1", "/p?id=1&utm=a"] {
        assert_eq!(found(&store, url).as_deref(), Some(&b"one"[..]), "{url}");
        assert_eq!(fetch_key(&store, url), fetch_key(&store, "/p?id=1"));
    }
    for url in ["/p?id=2", "/p", "/q?id=1", "/p?id=1&x=1"] {
        assert_eq!(found(&store, url), None, "{url}");
    }
    insert(&store, varied("/p?id=1&utm=z", IGNORES_UTM, "two"));
    assert_eq!(store.len(), 1);
    assert_eq!(found(&store, "/p?id=1").as_deref(), Some(&b"two"[..]));
}

// Requirement: the field of a response is only about that response.
#[test]
fn a_response_without_the_field_answers_its_own_url_only() {
    let store = CacheStore::new(16);
    insert(&store, varied("/p?id=1", IGNORES_UTM, "varied"));
    insert(
        &store,
        stored_entry("/p?id=2", CacheScope::Public, "plain", VaryRule::default()),
    );
    assert_eq!(found(&store, "/p?id=2").as_deref(), Some(&b"plain"[..]));
    assert_eq!(found(&store, "/p?id=2&utm=a"), None);
    assert_eq!(
        found(&store, "/p?id=1&utm=a").as_deref(),
        Some(&b"varied"[..])
    );
}

#[test]
fn concurrent_requests_for_equivalent_urls_share_a_fetch() {
    let store = CacheStore::new(16);
    insert(&store, varied("/p?id=1", IGNORES_UTM, "one"));
    // Nothing is stored for the other page, but what counts is known.
    let expected = fetch_key(&store, "/p?id=2&utm=a");
    assert!(expected.is_some());
    assert_eq!(fetch_key(&store, "/p?id=2&utm=b"), expected);
    assert_eq!(fetch_key(&store, "/p?id=2"), expected);
    assert_ne!(fetch_key(&store, "/p?id=3"), expected);
}

#[test]
fn a_write_and_a_purge_reach_equivalent_urls() {
    let store = CacheStore::new(16);
    let fill = || {
        insert(&store, varied("/p?id=1&utm=a", IGNORES_UTM, "one"));
        insert(&store, varied("/p?id=2&utm=a", IGNORES_UTM, "two"));
    };
    fill();
    assert_eq!(store.invalidate_url("", "/p?id=1&utm=b").total(), 1);
    assert_eq!(found(&store, "/p?id=1"), None);
    assert!(found(&store, "/p?id=2").is_some());
    fill();
    let operation = PurgeOperation {
        scope: CacheScope::Public,
        selectors: vec![PurgeSelector::Url("/p?utm=c&id=1".to_owned())],
        mode: PurgeMode::Delete,
    };
    let purged = store.purge(&[operation], PrivatePurge::AllClients, None);
    assert_eq!(purged.deleted.total(), 1);
    assert_eq!(found(&store, "/p?id=1"), None);
}

// Requirement: a response that was on its way during a write is not stored, although only
// its own field tells that the write was for it.
#[test]
fn a_write_during_the_request_counts_for_equivalent_urls() {
    let store = CacheStore::new(16);
    let time = Instant::now();
    store.invalidate_url("", "/p?utm=a");
    let outcome = store.store_response(
        varied("/p?utm=b", IGNORES_UTM, "old"),
        AnsweredRequest {
            headers: &HeaderMap::new(),
            cookies: &AHashMap::default(),
            variables: &FxHashMap::default(),
            private_key: None,
            time,
            own_purge: None,
        },
    );
    assert_eq!(outcome.not_stored, Some(NotStored::WrittenMeanwhile));
}

// Requirement: an entry whose field changes is not used by its old key.
#[test]
fn an_update_that_changes_the_field_removes_the_entry() {
    for (field, is_kept) in [(IGNORES_UTM, true), ("params=(\"ref\")", false)] {
        let store = CacheStore::new(16);
        let mut entry = varied("/p?utm=a", IGNORES_UTM, "one");
        entry.etag = Some(HeaderValue::from_static("\"1\""));
        insert(&store, entry);
        let key = fetch_key(&store, "/p").unwrap();
        let headers = request_headers(&[
            (&CACHE_CONTROL, "public, max-age=60"),
            (&NO_VARY_SEARCH, field),
        ]);
        assert!(refresh(&store, &key, headers).is_some());
        assert_eq!(found(&store, "/p?utm=b").is_some(), is_kept, "{field}");
    }
}

#[test]
fn variations_are_forgotten_with_their_last_entry() {
    let store = CacheStore::new(16);
    insert(&store, varied("/p?id=1", IGNORES_UTM, "one"));
    insert(&store, varied("/p?id=2", IGNORES_UTM, "two"));
    insert(&store, varied("/p?id=2", "key-order", "two"));
    assert_eq!(store.index.varied_paths(), 1);
    // The latest rule is tried first, and the older one still works.
    assert!(found(&store, "/p?id=1&utm=a").is_some());
    assert!(found(&store, "/p?id=2&utm=a").is_none());
    store.invalidate_url("", "/p?id=1");
    assert!(found(&store, "/p?&id=2").is_some());
    store.invalidate_url("", "/p?id=2");
    assert_eq!(store.index.varied_paths(), 0);

    insert(&store, varied("/p?id=1", IGNORES_UTM, "one"));
    store.set_max_entries(0);
    assert_eq!(store.index.varied_paths(), 0);
}
