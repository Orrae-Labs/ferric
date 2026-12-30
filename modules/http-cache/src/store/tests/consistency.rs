//! The entries, their index and the journal stay in step.

use rustc_hash::FxHashMap;

use super::*;

fn insert(store: &CacheStore, url: &str, body: &str) {
    store.store_response(
        stored_entry(url, CacheScope::Public, body, VaryRule::default()),
        AnsweredRequest {
            headers: &HeaderMap::new(),
            cookies: &AHashMap::default(),
            variables: &FxHashMap::default(),
            private_key: None,
            time: Instant::now(),
            own_purge: None,
        },
    );
}

fn purge_all(store: &CacheStore) {
    let operations = [PurgeOperation {
        scope: CacheScope::Public,
        selectors: vec![PurgeSelector::All],
        mode: PurgeMode::Delete,
    }];
    store.purge(&operations, PrivatePurge::AllClients, None);
}

fn body_of(store: &CacheStore, url: &str) -> Option<Bytes> {
    store
        .lookup(
            url,
            &HeaderMap::new(),
            &AHashMap::default(),
            None,
            &FxHashMap::default(),
        )
        .entry
        .ok()
        .and_then(|(entry, _, _)| entry.body)
}

// Requirement: a base key is known exactly while it has entries, also when an
// insertion runs together with a purge, an expiry or an eviction. Otherwise the
// entry can't be found, or the memory of the base key is never released.
#[test]
fn the_index_matches_the_entries_after_concurrent_changes() {
    const ROUNDS: usize = 20_000;

    let url = "https://example.com\0/page";
    let store = CacheStore::new(64);
    let round = std::sync::Barrier::new(2);
    let mut mismatches = 0;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..ROUNDS {
                round.wait();
                insert(&store, url, "x");
                round.wait();
            }
        });
        for number in 0..ROUNDS {
            round.wait();
            if number % 2 == 0 {
                purge_all(&store);
            } else {
                store.invalidate_url("", url);
            }
            round.wait();
            // The other thread waits for the next round.
            let is_known = store.index.variants(url).is_some();
            mismatches += usize::from(is_known != (store.len() == 1));
        }
    });
    assert_eq!(mismatches, 0);
}

// Requirement: the entries that a lower `max_entries` evicts, and those that
// don't fit when the zone is restored, leave no base key behind.
#[test]
fn a_lower_limit_leaves_no_base_keys_behind() {
    let lowered = CacheStore::new(4096);
    let restored = CacheStore::new(5);
    for index in 0..1000 {
        let url = format!("https://example.com/{index}");
        insert(&lowered, &url, "x");
        let entry = stored_entry(&url, CacheScope::Public, "x", VaryRule::default());
        assert!(restored.restore_entry(format!("{url}\nscope=public"), entry));
    }
    lowered.set_max_entries(5);
    for store in [lowered, restored] {
        assert!((1..=5).contains(&store.len()));
        assert_eq!(store.index.len(), store.len());
    }
}

// Requirement: a cleanup removes an entry only if nothing can use it, also when
// a fresh response replaced the expired one since the cleanup saw it.
#[test]
fn a_replaced_entry_is_not_removed_as_expired() {
    let store = CacheStore::new(4);
    let key = "https://example.com/page\nscope=public";
    insert(&store, "https://example.com/page", "old");
    store.expire(key);
    insert(&store, "https://example.com/page", "new");
    assert!(
        store
            .remove_if(key, |entry| entry.current_use() == EntryUse::None)
            .is_none()
    );
    assert_eq!(
        body_of(&store, "https://example.com/page").as_deref(),
        Some(&b"new"[..])
    );

    store.expire(key);
    assert!(
        store
            .remove_if(key, |entry| entry.current_use() == EntryUse::None)
            .is_some()
    );
    assert_eq!(store.index.len(), 0);
}

// Requirement: the cleanup of expired entries ends with its zone.
#[tokio::test]
async fn the_cleanup_task_does_not_keep_the_store() {
    let store = Arc::new(CacheStore::new(4));
    store.ensure_cleanup_task(&tokio::runtime::Handle::current());
    tokio::task::yield_now().await;
    let released = Arc::downgrade(&store);
    drop(store);
    assert!(released.upgrade().is_none());
}
