use std::pin::pin;

use futures_util::FutureExt;
use rustc_hash::FxHashMap;

use super::*;

#[test]
fn begin_fetch_returns_leader_and_follower() {
    let store = CacheStore::new(4);

    std::assert_matches!(store.begin_fetch("key1"), Fetch::Leader);
    assert_eq!(store.active_locks(), 1);

    std::assert_matches!(store.begin_fetch("key1"), Fetch::Follower(_));
    assert_eq!(store.active_locks(), 1);

    store.complete_fetch("key1");
    assert_eq!(store.active_locks(), 0);
}

#[test]
fn complete_fetch_notifies_waiters() {
    let store = CacheStore::new(4);
    let key = "https://example.com/notify-test";

    std::assert_matches!(store.begin_fetch(key), Fetch::Leader);
    let notify = follow(&store, key);
    let mut notified = pin!(notify.notified());
    assert_eq!(notified.as_mut().now_or_never(), None);

    store.complete_fetch(key);
    assert_eq!(notified.now_or_never(), Some(()));
}

#[test]
fn vary_variants_have_distinct_inflight_keys() {
    let store = Arc::new(CacheStore::new(4));
    let base_key = "https://example.com/vary";
    let cookies = AHashMap::default();

    let ae = HeaderName::from_static("accept-encoding");
    let vary = VaryRule {
        header_names: vec![ae.clone()],
        cookie_names: Vec::new(),
        value: None,
        no_vary: false,
    };

    let gzip_headers = request_headers(&[(&ae, "gzip")]);
    let br_headers = request_headers(&[(&ae, "br")]);

    store.insert_with_request(
        stored_entry(base_key, CacheScope::Public, "gzip-body", vary.clone()),
        None,
        &gzip_headers,
        &cookies,
        &FxHashMap::default(),
    );
    store.insert_with_request(
        stored_entry(base_key, CacheScope::Public, "br-body", vary),
        None,
        &br_headers,
        &cookies,
        &FxHashMap::default(),
    );

    let gzip_key = store
        .primary_candidate_key(
            base_key,
            &gzip_headers,
            &cookies,
            None,
            &FxHashMap::default(),
        )
        .expect("gzip candidate key");
    let br_key = store
        .primary_candidate_key(base_key, &br_headers, &cookies, None, &FxHashMap::default())
        .expect("br candidate key");
    assert_ne!(
        gzip_key, br_key,
        "distinct vary variants must map to distinct entry keys"
    );

    std::assert_matches!(store.begin_fetch(&gzip_key), Fetch::Leader);
    std::assert_matches!(
        store.begin_fetch(&br_key),
        Fetch::Leader,
        "variant B must get its own in-flight slot, not coalesce onto variant A"
    );
    let br_notify = follow(&store, &br_key);
    let mut br_notified = pin!(br_notify.notified());

    store.complete_fetch(&gzip_key);
    assert_eq!(
        br_notified.as_mut().now_or_never(),
        None,
        "variant B follower must not be woken by variant A's completion"
    );
    store.complete_fetch(&br_key);
    assert_eq!(br_notified.now_or_never(), Some(()));
}

#[tokio::test]
async fn follower_wait_times_out_when_leader_never_completes() {
    let store = Arc::new(CacheStore::new(4));
    let key = "https://example.com/hung-leader";

    std::assert_matches!(store.begin_fetch(key), Fetch::Leader);
    let follower_notify = follow(&store, key);

    let timed_out = tokio::time::timeout(Duration::from_millis(50), follower_notify.notified())
        .await
        .is_err();
    assert!(
        timed_out,
        "a follower must stop coalescing when the leader never completes its fetch"
    );
}

#[tokio::test]
async fn follower_gets_cached_response_after_leader_stores() {
    let store = Arc::new(CacheStore::new(4));
    let base_key = "https://example.com/leader-follower";

    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    // Insert and expire
    store.insert_with_request(
        stored_entry(base_key, CacheScope::Public, "old", VaryRule::default()),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );
    {
        let mut entry = store
            .entries
            .get(&format!("{base_key}\nscope=public"))
            .expect("expected entry");
        entry.created_at = Instant::now().checked_sub(Duration::from_secs(10)).unwrap();
        entry.ttl = Duration::from_secs(1);
        store
            .entries
            .replace(format!("{base_key}\nscope=public"), entry, false)
            .ok();
    }

    // Leader begins
    std::assert_matches!(store.begin_fetch(base_key), Fetch::Leader);
    let notify = follow(&store, base_key);

    // Spawn a follower that waits
    let store_clone = store.clone();
    let base_key_clone = base_key.to_string();
    let headers_clone = headers.clone();
    let cookies_clone = cookies.clone();
    let follower_handle = tokio::spawn(async move {
        // Follower waits
        notify.notified().await;
        // After notification, re-check cache
        let LookupOutcome { entry: lookup, .. } = store_clone.lookup(
            &base_key_clone,
            &headers_clone,
            &cookies_clone,
            None,
            &FxHashMap::default(),
        );
        lookup.ok().and_then(|(entry, _, _)| entry.body)
    });

    // Give follower time to start waiting
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // Leader stores the response
    store.insert_with_request(
        stored_entry(
            base_key,
            CacheScope::Public,
            "new-data",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );
    store.complete_fetch(base_key);

    // Follower should get the new cached response
    let body = follower_handle.await.unwrap();
    assert_eq!(body, Some(Bytes::from_static(b"new-data")));
}

#[tokio::test]
async fn leader_non_cacheable_wakes_followers_without_cached_entry() {
    let store = Arc::new(CacheStore::new(4));
    let base_key = "https://example.com/non-cacheable";

    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    // Insert and expire
    store.insert_with_request(
        stored_entry(base_key, CacheScope::Public, "old", VaryRule::default()),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );
    {
        let mut entry = store
            .entries
            .get(&format!("{base_key}\nscope=public"))
            .expect("expected entry");
        entry.created_at = Instant::now().checked_sub(Duration::from_secs(10)).unwrap();
        entry.ttl = Duration::from_secs(1);
        store
            .entries
            .replace(format!("{base_key}\nscope=public"), entry, false)
            .ok();
    }

    // Leader begins
    std::assert_matches!(store.begin_fetch(base_key), Fetch::Leader);
    let notify = follow(&store, base_key);

    let store_clone = store.clone();
    let base_key_clone = base_key.to_string();
    let headers_clone = headers.clone();
    let cookies_clone = cookies.clone();
    let follower_handle = tokio::spawn(async move {
        notify.notified().await;
        let LookupOutcome { entry: lookup, .. } = store_clone.lookup(
            &base_key_clone,
            &headers_clone,
            &cookies_clone,
            None,
            &FxHashMap::default(),
        );
        lookup.is_err()
    });

    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    // Leader decides NOT to store (non-cacheable response)
    // Just complete the fetch without inserting
    store.complete_fetch(base_key);

    let follower_saw_miss = follower_handle.await.unwrap();
    assert!(
        follower_saw_miss,
        "follower should see miss after non-cacheable leader"
    );
}
