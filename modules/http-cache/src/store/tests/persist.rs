#![cfg(test)]

use super::*;

use rustc_hash::FxHashMap;

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::HeaderMap;
use http::HeaderValue;
use http::header::CACHE_CONTROL;
use tempfile::TempDir;
use tokio::sync::Notify;

use crate::policy::CacheScope;
use crate::store::persist::record::{
    DecodedRecord, FORMAT_MARKER, FileContents, decode_next, encode_put,
};
use crate::store::persist::writer::{
    JOURNAL_FILE, PersistManager, RestoreStop, SNAPSHOT_FILE, ZonePersistState, restore_zone,
};
use crate::store::types::{StoredEntry, VaryRule};

fn wake_pair() -> Arc<Notify> {
    Arc::new(Notify::new())
}

fn persist_zone(dir: PathBuf) -> Arc<ZonePersistState> {
    Arc::new(ZonePersistState::new(
        "zone".to_string(),
        dir,
        true,
        Duration::from_secs(1),
        1024,
        wake_pair(),
        None,
    ))
}

fn attached_store(max_entries: usize, dir: PathBuf) -> (Arc<CacheStore>, Arc<ZonePersistState>) {
    let store = Arc::new(CacheStore::new(max_entries));
    let persist = persist_zone(dir);
    store.attach_persistence(persist.clone());
    (store, persist)
}

#[expect(
    clippy::future_not_send,
    reason = "the restore future is `Send` exactly when its callbacks are; this test helper awaits it in place"
)]
async fn restore_into(store: &Arc<CacheStore>, dir: &Path) {
    let stats = restore_zone(
        dir,
        |key, entry| store.restore_entry(key, entry),
        |key| {
            store.restore_delete(&key);
        },
    )
    .await;
    assert_eq!(stats.stopped, None);
}

#[test]
fn round_trip_restores_inserted_entries() {
    zincio::RuntimeBuilder::new()
        .build()
        .unwrap()
        .block_on(async move {
            let dir = TempDir::new().unwrap();
            let (store, persist) = attached_store(16, dir.path().to_path_buf());
            let headers = HeaderMap::new();
            let cookies = AHashMap::default();

            let mut entry = stored_entry(
                "https://example.com/page",
                CacheScope::Public,
                "body-1",
                VaryRule::default(),
            );
            entry.purge_url = "/page".to_string();
            entry.purge_host = "example.com".to_string();
            store.insert_with_request(entry, None, &headers, &cookies, &FxHashMap::default());
            persist.flush_all_sync().unwrap();

            let fresh = Arc::new(CacheStore::new(16));
            restore_into(&fresh, dir.path()).await;

            let LookupOutcome { entry: lookup, .. } = fresh.lookup(
                "https://example.com/page",
                &headers,
                &cookies,
                None,
                &FxHashMap::default(),
            );
            let (lookup, _, _) = lookup.expect("expected restored cache hit");
            assert_eq!(lookup.scope, CacheScope::Public);
            assert_eq!(lookup.body, Some(Bytes::from_static(b"body-1")));
        });
}

// Requirement: files of another format are not read, and a journal of another
// format takes the snapshot with it, because it can delete entries of it. What
// is stored afterwards is restored.
#[test]
fn files_of_another_format_start_an_empty_cache() {
    zincio::RuntimeBuilder::new()
        .build()
        .unwrap()
        .block_on(async move {
            let mut other_format = FORMAT_MARKER.to_vec();
            *other_format.last_mut().unwrap() += 1;
            other_format.extend(encode_put("other", &public_entry()).unwrap());
            for name in [SNAPSHOT_FILE, JOURNAL_FILE] {
                let dir = TempDir::new().unwrap();
                let zone = persist_zone(dir.path().to_path_buf());
                zone.register_entry_source(Arc::new(|visit| visit("live", &public_entry())));
                zone.compact().unwrap();
                zone.record_put("queued", &public_entry());
                zone.flush_all_sync().unwrap();
                std::fs::write(dir.path().join(name), &other_format).unwrap();

                let mut keys = Vec::new();
                let stats = restore_zone(
                    dir.path(),
                    |key, _| {
                        keys.push(key);
                        true
                    },
                    |_| {},
                )
                .await;
                assert_eq!(stats.stopped, Some(RestoreStop::OtherFormat), "{name}");
                assert_eq!(stats.records, 0, "{name}");
                assert_eq!(keys, [] as [String; 0], "{name}");

                // The restarted server writes the journal, then compacts.
                let zone = persist_zone(dir.path().to_path_buf());
                zone.record_put("k1", &public_entry());
                zone.flush_all_sync().unwrap();
                let journal = decode_file(&zone.journal_path());
                std::assert_matches!(
                    journal.last(),
                    Some(DecodedRecord::Put { key, .. }) if key == "k1"
                );
                zone.register_entry_source(Arc::new(|visit| visit("k1", &public_entry())));
                zone.compact().unwrap();
                let stats = restore_zone(dir.path(), |key, _| key == "k1", |_| {}).await;
                assert_eq!(stats.stopped, None, "{name}");
                assert_eq!(stats.puts, 1, "{name}");
            }
        });
}

// Requirement: a crash within the marker of the journal loses only the journal.
#[test]
fn a_truncated_marker_keeps_the_snapshot() {
    zincio::RuntimeBuilder::new()
        .build()
        .unwrap()
        .block_on(async move {
            let dir = TempDir::new().unwrap();
            let zone = persist_zone(dir.path().to_path_buf());
            zone.register_entry_source(Arc::new(|visit| visit("k1", &public_entry())));
            zone.compact().unwrap();
            std::fs::write(zone.journal_path(), &FORMAT_MARKER[..3]).unwrap();

            let stats = restore_zone(dir.path(), |key, _| key == "k1", |_| {}).await;
            assert_eq!(stats.puts, 1);
            assert_eq!(stats.stopped, Some(RestoreStop::JournalTruncated));

            // The next records follow a whole marker.
            let zone = persist_zone(dir.path().to_path_buf());
            zone.record_delete("k1");
            zone.flush_all_sync().unwrap();
            assert_eq!(
                decode_file(&zone.journal_path()),
                vec![DecodedRecord::Delete { key: "k1".into() }]
            );
        });
}

#[test]
fn purge_persists_tombstone() {
    zincio::RuntimeBuilder::new()
        .build()
        .unwrap()
        .block_on(async move {
            let dir = TempDir::new().unwrap();
            let (store, persist) = attached_store(16, dir.path().to_path_buf());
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
            let purged = store.purge(
                &[PurgeOperation {
                    scope: CacheScope::Public,
                    selectors: vec![PurgeSelector::Url("https://example.com/page".to_string())],
                    mode: PurgeMode::Delete,
                }],
                PrivatePurge::AllClients,
                None,
            );
            assert_eq!(purged.deleted.total(), 1);
            assert_eq!(store.len(), 0);
            persist.flush_all_sync().unwrap();

            let fresh = Arc::new(CacheStore::new(16));
            restore_into(&fresh, dir.path()).await;

            let LookupOutcome { entry: lookup, .. } = fresh.lookup(
                "https://example.com/page",
                &headers,
                &cookies,
                None,
                &FxHashMap::default(),
            );
            assert!(
                lookup.is_err(),
                "tombstone must suppress the restored entry"
            );
        });
}

#[test]
fn evicted_entry_is_not_restored_at_the_same_capacity() {
    zincio::RuntimeBuilder::new()
        .build()
        .unwrap()
        .block_on(async move {
            let dir = TempDir::new().unwrap();
            let (store, persist) = attached_store(1, dir.path().to_path_buf());
            let headers = HeaderMap::new();
            let cookies = AHashMap::default();

            let mut first = stored_entry(
                "https://example.com/a",
                CacheScope::Public,
                "a",
                VaryRule::default(),
            );
            first.purge_url = "/a".to_string();
            first.purge_host = "example.com".to_string();
            store.insert_with_request(first, None, &headers, &cookies, &FxHashMap::default());
            let mut second = stored_entry(
                "https://example.com/b",
                CacheScope::Public,
                "b",
                VaryRule::default(),
            );
            second.purge_url = "/b".to_string();
            second.purge_host = "example.com".to_string();
            store.insert_with_request(second, None, &headers, &cookies, &FxHashMap::default());
            persist.flush_all_sync().unwrap();

            let fresh = Arc::new(CacheStore::new(1));
            restore_into(&fresh, dir.path()).await;

            let LookupOutcome { entry: a, .. } = fresh.lookup(
                "https://example.com/a",
                &headers,
                &cookies,
                None,
                &FxHashMap::default(),
            );
            assert!(a.is_err(), "evicted entry must not be restored");
            let LookupOutcome { entry: b, .. } = fresh.lookup(
                "https://example.com/b",
                &headers,
                &cookies,
                None,
                &FxHashMap::default(),
            );
            assert!(b.is_ok(), "live entry must be restored");
        });
}

// Requirement: the journal alone gives the cache that the server had. An evicted
// entry is not in it, whatever the capacity, and a replaced one is.
#[test]
fn the_journal_has_a_record_for_every_eviction() {
    let dir = TempDir::new().unwrap();
    let (store, persist) = attached_store(1, dir.path().to_path_buf());
    for (url, body) in [("/a", "a1"), ("/a", "a2"), ("/b", "b")] {
        store.insert_with_request(
            stored_entry(url, CacheScope::Public, body, VaryRule::default()),
            None,
            &HeaderMap::new(),
            &AHashMap::default(),
            &FxHashMap::default(),
        );
    }
    persist.flush_all_sync().unwrap();
    let records: Vec<_> = decode_file(&persist.journal_path())
        .into_iter()
        .map(|record| match record {
            DecodedRecord::Put { key, .. } => format!("put {key}"),
            DecodedRecord::Delete { key } => format!("delete {key}"),
        })
        .collect();
    assert_eq!(
        records,
        [
            "put /a\nscope=public",
            "put /a\nscope=public",
            "put /b\nscope=public",
            "delete /a\nscope=public",
        ]
    );
}

// Requirement: a record that is too old to restore still replaces the entry of
// an earlier record for the same key.
#[test]
fn an_expired_record_removes_the_entry_before_it() {
    let store = CacheStore::new(4);
    let entry = public_entry();
    assert!(store.restore_entry("key".to_owned(), entry.clone()));
    let expired = StoredEntry {
        ttl: Duration::ZERO,
        ..entry
    };
    assert!(!store.restore_entry("key".to_owned(), expired));
    assert_eq!(store.len(), 0);
}

#[test]
fn restore_entry_drops_expired() {
    let store = Arc::new(CacheStore::new(16));
    let mut entry = stored_entry(
        "https://example.com/old",
        CacheScope::Public,
        "stale",
        VaryRule::default(),
    );
    entry.created_at = Instant::now()
        .checked_sub(Duration::from_secs(120))
        .unwrap();
    entry.ttl = Duration::from_secs(60);
    entry.stale_while_revalidate = None;

    assert!(!store.restore_entry("https://example.com/old".to_string(), entry));

    let LookupOutcome { entry: lookup, .. } = store.lookup(
        "https://example.com/old",
        &HeaderMap::new(),
        &AHashMap::default(),
        None,
        &FxHashMap::default(),
    );
    assert!(lookup.is_err());
}

#[test]
fn restore_entry_skips_when_capacity_zero() {
    let store = Arc::new(CacheStore::new(0));
    let entry = stored_entry(
        "https://example.com/x",
        CacheScope::Public,
        "x",
        VaryRule::default(),
    );
    assert!(!store.restore_entry("https://example.com/x".to_string(), entry));
}

#[test]
fn restore_entry_rebuilds_variants() {
    zincio::RuntimeBuilder::new()
        .build()
        .unwrap()
        .block_on(async move {
            let dir = TempDir::new().unwrap();
            let (store, persist) = attached_store(16, dir.path().to_path_buf());
            let cookies = AHashMap::default();

            let vary = VaryRule {
                header_names: vec![HeaderName::from_static("accept-language")],
                cookie_names: Vec::new(),
                value: None,
                no_vary: false,
            };
            let headers_en =
                request_headers(&[(&HeaderName::from_static("accept-language"), "en-US")]);
            let headers_fr =
                request_headers(&[(&HeaderName::from_static("accept-language"), "fr-FR")]);

            store.insert_with_request(
                stored_entry(
                    "https://example.com/page",
                    CacheScope::Public,
                    "en",
                    vary.clone(),
                ),
                None,
                &headers_en,
                &cookies,
                &FxHashMap::default(),
            );
            store.insert_with_request(
                stored_entry("https://example.com/page", CacheScope::Public, "fr", vary),
                None,
                &headers_fr,
                &cookies,
                &FxHashMap::default(),
            );
            persist.flush_all_sync().unwrap();

            let fresh = Arc::new(CacheStore::new(16));
            restore_into(&fresh, dir.path()).await;

            let LookupOutcome { entry: en, .. } = fresh.lookup(
                "https://example.com/page",
                &headers_en,
                &cookies,
                None,
                &FxHashMap::default(),
            );
            assert_eq!(
                en.expect("expected en variant").0.body,
                Some(Bytes::from_static(b"en"))
            );
            let LookupOutcome { entry: fr, .. } = fresh.lookup(
                "https://example.com/page",
                &headers_fr,
                &cookies,
                None,
                &FxHashMap::default(),
            );
            assert_eq!(
                fr.expect("expected fr variant").0.body,
                Some(Bytes::from_static(b"fr"))
            );
        });
}

#[test]
fn update_entry_headers_records_admitted_replace() {
    zincio::RuntimeBuilder::new()
        .build()
        .unwrap()
        .block_on(async move {
            let dir = TempDir::new().unwrap();
            let (store, persist) = attached_store(16, dir.path().to_path_buf());
            let headers = HeaderMap::new();
            let cookies = AHashMap::default();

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
                &FxHashMap::default(),
            );
            let mut refreshed = HeaderMap::new();
            refreshed.insert(
                CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=60"),
            );
            refreshed.insert(
                HeaderName::from_static("x-refreshed"),
                HeaderValue::from_static("yes"),
            );
            let stored = refresh(
                &store,
                "https://example.com/page\nscope=public",
                refreshed.clone(),
            );
            assert!(stored.is_some());
            persist.flush_all_sync().unwrap();

            let fresh = Arc::new(CacheStore::new(16));
            restore_into(&fresh, dir.path()).await;

            let LookupOutcome { entry: lookup, .. } = fresh.lookup(
                "https://example.com/page",
                &headers,
                &cookies,
                None,
                &FxHashMap::default(),
            );
            let lookup = lookup.expect("expected restored cache hit").0;
            assert_eq!(
                lookup.headers.get("x-refreshed").unwrap(),
                HeaderValue::from_static("yes")
            );
        });
}

fn public_entry() -> StoredEntry {
    let mut headers = HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60"),
    );
    StoredEntry {
        scope: CacheScope::Public,
        base_key: "https://example.com/page".to_string(),
        vary: VaryRule::default(),
        status: http::StatusCode::OK,
        headers: std::sync::Arc::new(headers),
        body: Some(Bytes::from_static(b"body")),
        lsc_cookies: std::sync::Arc::new(Vec::new()),
        created_at: std::time::Instant::now(),
        ttl: Duration::from_secs(60),
        private_key: None,
        tags: Vec::new(),
        purge_url: "/page".to_string(),
        purge_host: "example.com".to_string(),
        etag: None,
        last_modified: None,
        stale_while_revalidate: None,
        stale_if_error: None,
        must_revalidate: false,
        answers_authorized: true,
    }
}

fn decode_file(path: &std::path::Path) -> Vec<DecodedRecord> {
    let mut data = Vec::new();
    std::fs::File::open(path)
        .unwrap()
        .read_to_end(&mut data)
        .unwrap();
    let FileContents::Records(data) = FileContents::new(&data) else {
        panic!("expected the current format");
    };
    let mut records = Vec::new();
    let mut pos = 0;
    while let Some((record, next)) = decode_next(data, pos).unwrap() {
        records.push(record);
        pos = next;
    }
    records
}

#[test]
fn journal_roundtrip_in_order() {
    let dir = TempDir::new().unwrap();
    let zone = ZonePersistState::new(
        "zone".to_string(),
        dir.path().to_path_buf(),
        false,
        Duration::from_secs(1),
        4,
        wake_pair(),
        None,
    );
    zone.record_put("k1", &public_entry());
    zone.record_delete("k2");
    zone.record_put("k3", &public_entry());
    zone.flush_all_sync().unwrap();

    let records = decode_file(&zone.journal_path());
    assert_eq!(records.len(), 3);
    let DecodedRecord::Put { key, .. } = &records[0] else {
        panic!("expected Put");
    };
    assert_eq!(key, "k1");
    assert_eq!(records[1], DecodedRecord::Delete { key: "k2".into() });
    let DecodedRecord::Put { key, .. } = &records[2] else {
        panic!("expected Put");
    };
    assert_eq!(key, "k3");
}

#[test]
fn append_across_reopen() {
    let dir = TempDir::new().unwrap();
    {
        let manager = PersistManager::new();
        let zone = manager.register_zone(
            "zone".to_string(),
            dir.path().to_path_buf(),
            false,
            Duration::from_secs(1),
        );
        zone.record_put("k1", &public_entry());
        zone.flush_all_sync().unwrap();
    }
    // A fresh manager on the same directory continues the journal.
    let manager = PersistManager::new();
    let zone = manager.register_zone(
        "zone".to_string(),
        dir.path().to_path_buf(),
        false,
        Duration::from_secs(1),
    );
    zone.record_put("k2", &public_entry());
    zone.flush_all_sync().unwrap();

    let records = decode_file(&zone.journal_path());
    assert_eq!(records.len(), 2);
    let DecodedRecord::Put { key, .. } = &records[0] else {
        panic!("expected Put");
    };
    assert_eq!(key, "k1");
    let DecodedRecord::Put { key, .. } = &records[1] else {
        panic!("expected Put");
    };
    assert_eq!(key, "k2");
}

#[test]
fn private_entries_filtered() {
    let dir = TempDir::new().unwrap();
    let mut entry = public_entry();
    entry.scope = CacheScope::Private;
    entry.private_key = Some("user=alice".to_string());

    let zone = ZonePersistState::new(
        "zone".to_string(),
        dir.path().to_path_buf(),
        false,
        Duration::from_secs(1),
        8,
        wake_pair(),
        None,
    );
    zone.record_put("k1", &entry);
    zone.flush_all_sync().unwrap();
    // Nothing was queued: no journal file was created.
    assert!(!zone.journal_path().exists());

    // Tombsones are never filtered.
    zone.record_delete("k1");
    zone.flush_all_sync().unwrap();
    assert_eq!(
        decode_file(&zone.journal_path()),
        vec![DecodedRecord::Delete { key: "k1".into() }]
    );

    // With include_private, private entries are written.
    let zone = ZonePersistState::new(
        "zone".to_string(),
        dir.path().to_path_buf(),
        true,
        Duration::from_secs(1),
        8,
        wake_pair(),
        None,
    );
    zone.record_put("k2", &entry);
    zone.flush_all_sync().unwrap();
    let records = decode_file(&zone.journal_path());
    let DecodedRecord::Put {
        key,
        entry: decoded,
    } = records.last().unwrap()
    else {
        panic!("expected Put");
    };
    assert_eq!(key, "k2");
    assert_eq!(decoded.scope, CacheScope::Private);
}

/// The keys that a restart would restore from `dir`.
fn restored_keys(dir: &Path) -> Vec<String> {
    let dir = dir.to_path_buf();
    zincio::RuntimeBuilder::new()
        .build()
        .unwrap()
        .block_on(async move {
            let keys = std::cell::RefCell::new(std::collections::BTreeSet::new());
            restore_zone(
                &dir,
                |key, _| keys.borrow_mut().insert(key),
                |key| {
                    keys.borrow_mut().remove(&key);
                },
            )
            .await;
            keys.into_inner().into_iter().collect()
        })
}

/// A zone with the entry `old` on disk, and then a full queue that lost the
/// `Delete` of it. Only `new` is live.
fn overflown_zone(dir: &Path) -> ZonePersistState {
    let zone = ZonePersistState::new(
        "zone".to_string(),
        dir.to_path_buf(),
        false,
        Duration::ZERO,
        4,
        wake_pair(),
        None,
    );
    zone.register_entry_source(Arc::new(|visit| visit("new", &public_entry())));
    zone.record_put("old", &public_entry());
    zone.compact().unwrap();
    zone.record_put("old", &public_entry());
    zone.flush_all_sync().unwrap();
    assert!(!zone.compact_due());

    zone.record_delete("old");
    for _ in 0..4 {
        zone.record_put("new", &public_entry());
    }
    assert_eq!(zone.records_dropped_on_overflow(), 5);
    zone
}

// Requirement: the waiting records have a limit in bytes, since each one can
// contain a whole response. One record of any length fits.
#[test]
fn the_queue_is_limited_by_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let length = encode_put("a", &public_entry()).unwrap().len();
    let zone = ZonePersistState::new(
        "zone".to_string(),
        dir.path().to_path_buf(),
        false,
        Duration::ZERO,
        1024,
        wake_pair(),
        None,
    )
    .with_queue_bytes(2 * length);
    for _ in 0..2 {
        zone.record_put("a", &public_entry());
        zone.record_put("b", &public_entry());
        zone.flush().unwrap();
    }
    assert_eq!(zone.records_dropped_on_overflow(), 0);

    let long_key = "k".repeat(3 * length);
    zone.record_put(&long_key, &public_entry());
    assert_eq!(zone.records_dropped_on_overflow(), 0);
    zone.record_put("a", &public_entry());
    assert_eq!(zone.records_dropped_on_overflow(), 2);
    assert!(zone.compact_due());
}

// Requirement: "Deletions such as `PURGE` persist", so a purged entry stays away
// after a restart also when the queue was full.
#[test]
fn an_overflow_does_not_bring_deleted_entries_back() {
    let dir = TempDir::new().unwrap();
    let zone = overflown_zone(dir.path());
    // Nothing is written on top of the gap.
    zone.record_put("later", &public_entry());
    zone.flush().unwrap();
    assert_eq!(restored_keys(dir.path()), ["new", "old"]);

    assert!(zone.compact_due());
    assert!(zone.maybe_compact(&|| false).unwrap());
    assert_eq!(restored_keys(dir.path()), ["new"]);
    assert!(!zone.compact_due());
    zone.record_put("later", &public_entry());
    zone.flush().unwrap();
    assert_eq!(restored_keys(dir.path()), ["later", "new"]);

    let dir = TempDir::new().unwrap();
    let zone = overflown_zone(dir.path());
    // As at the shutdown.
    zone.flush_all_sync().unwrap();
    assert_eq!(restored_keys(dir.path()), ["new"]);
}

// Requirement: the end of the server writes the last changes, so a snapshot in progress makes way
// for them. What was on disk before stays valid, and records that the journal misses still count.
#[test]
fn an_interrupted_compaction_changes_nothing() {
    let dir = TempDir::new().unwrap();
    let zone = overflown_zone(dir.path());
    let visited = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&visited);
    zone.register_entry_source(Arc::new(move |visit| {
        for key in ["first", "second", "new"] {
            count.fetch_add(1, Ordering::Relaxed);
            visit(key, &public_entry());
        }
    }));
    let is_stopping = || visited.load(Ordering::Relaxed) >= 2;
    assert!(!zone.maybe_compact(&is_stopping).unwrap());
    assert_eq!(restored_keys(dir.path()), ["new", "old"]);
    assert!(!dir.path().join("snapshot.tmp").exists());
    assert!(zone.is_active() && zone.compact_due());

    assert!(!zone.maybe_compact(&|| true).unwrap());
    assert_eq!(visited.load(Ordering::Relaxed), 3, "a second one has begun");
    zone.register_entry_source(Arc::new(|visit| visit("new", &public_entry())));
    zone.flush_all_sync().unwrap();
    assert_eq!(restored_keys(dir.path()), ["new"]);
}

// Requirement: the process can end while the snapshot at the end is written. If the journal misses
// a purge, nothing may be restored then.
#[test]
fn the_last_snapshot_leaves_no_old_files_behind() {
    let dir = TempDir::new().unwrap();
    let zone = overflown_zone(dir.path());
    zone.record_put("later", &public_entry());
    let path = dir.path().to_path_buf();
    let restored = Arc::new(parking_lot::Mutex::new(None));
    let during_the_snapshot = Arc::clone(&restored);
    zone.register_entry_source(Arc::new(move |visit| {
        *during_the_snapshot.lock() = Some(restored_keys(&path));
        visit("new", &public_entry());
    }));
    zone.flush_all_sync().unwrap();
    assert_eq!(restored.lock().take(), Some(Vec::new()));
    assert_eq!(restored_keys(dir.path()), ["new"]);
}

// Requirement: when the lost records can't be made up for, nothing is restored
// after a restart, because a purged entry could be.
#[test]
fn a_failure_that_loses_records_removes_the_files() {
    let dir = TempDir::new().unwrap();
    let zone = overflown_zone(dir.path());
    // Neither a file nor empty, so the snapshot can't be written.
    std::fs::create_dir_all(dir.path().join("snapshot.tmp/in-the-way")).unwrap();
    assert!(!zone.maybe_compact(&|| false).unwrap());
    assert!(!zone.is_active());
    assert_eq!(restored_keys(dir.path()), [] as [String; 0]);
}

// Requirement: a compaction that fails while the journal is complete loses
// nothing. It is tried again after the interval, not in every turn of the writer.
#[test]
fn a_failed_compaction_is_retried_after_the_interval() {
    let dir = TempDir::new().unwrap();
    let zone = persist_zone(dir.path().to_path_buf());
    zone.register_entry_source(Arc::new(|visit| visit("k1", &public_entry())));
    zone.record_put("k1", &public_entry());
    std::fs::create_dir_all(dir.path().join("snapshot.tmp/in-the-way")).unwrap();
    assert!(zone.compact_due());
    zone.maybe_compact(&|| false).unwrap_err();
    assert!(zone.is_active());
    assert!(!zone.compact_due());
    assert_eq!(restored_keys(dir.path()), ["k1"]);
}

#[test]
fn io_failure_disables_zone() {
    let dir = TempDir::new().unwrap();
    // Make the journal path unopenable: a directory in its place.
    std::fs::create_dir(dir.path().join(JOURNAL_FILE)).unwrap();

    let manager = PersistManager::new();
    let zone = manager.register_zone(
        "zone".to_string(),
        dir.path().to_path_buf(),
        false,
        Duration::from_secs(1),
    );
    zone.record_put("k1", &public_entry());
    manager.flush_all();
    assert!(!zone.is_active());
    let first_reason = zone.disable_reason().map(str::to_owned);
    assert!(first_reason.is_some());

    // Subsequent records are dropped and further flushes are no-ops.
    zone.record_put("k2", &public_entry());
    manager.flush_all();
    assert!(!zone.is_active());
    // The first (and only) reported error is unchanged.
    assert_eq!(zone.disable_reason(), first_reason.as_deref());
}

#[test]
fn flush_due_respects_interval() {
    let dir = TempDir::new().unwrap();
    let zone = ZonePersistState::new(
        "zone".to_string(),
        dir.path().to_path_buf(),
        false,
        Duration::from_secs(3600),
        8,
        wake_pair(),
        None,
    );
    // Due immediately after creation (no flush yet this "interval").
    assert!(zone.flush_due());
    zone.record_put("k1", &public_entry());
    zone.flush_all_sync().unwrap();
    assert!(!zone.flush_due());

    let zone = ZonePersistState::new(
        "zone".to_string(),
        dir.path().to_path_buf(),
        false,
        Duration::from_millis(10),
        8,
        wake_pair(),
        None,
    );
    assert!(zone.flush_due());
    zone.flush_all_sync().unwrap();
    std::thread::sleep(Duration::from_millis(30));
    assert!(zone.flush_due());
}

// Requirement: zones with the same label have their own state, so that a
// compaction of one does not drop the entries of the other.
#[test]
fn zones_with_the_same_label_do_not_share_their_state() {
    let dir = TempDir::new().unwrap();
    let manager = PersistManager::new();
    let register = |name: &str| {
        let interval = Duration::from_secs(1);
        manager.register_zone("global".to_owned(), dir.path().join(name), false, interval)
    };
    let (first, second) = (register("a"), register("b"));
    assert_ne!(first.journal_path(), second.journal_path());
    assert!(Arc::ptr_eq(&first, &register("a")));
}

#[test]
fn writer_task_flushes_periodically() {
    let dir = TempDir::new().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let manager = PersistManager::new();
    manager.start_on(rt.handle());
    let zone = manager.register_zone(
        "zone".to_string(),
        dir.path().to_path_buf(),
        false,
        Duration::from_millis(20),
    );
    zone.record_put("k1", &public_entry());

    // Poll until the writer task has written the journal.
    let mut found = false;
    for _ in 0..100 {
        std::thread::sleep(Duration::from_millis(20));
        if zone.journal_path().exists() {
            let records = decode_file(&zone.journal_path());
            if matches!(&records.first(), Some(DecodedRecord::Put { key, .. }) if key == "k1") {
                found = true;
                break;
            }
        }
    }
    assert!(found, "writer task did not flush the journal");
    manager.stop();
    // Give the task a chance to observe the stop and exit cleanly.
    std::thread::sleep(Duration::from_millis(50));
}

#[test]
fn compact_writes_snapshot_and_truncates_journal() {
    let dir = TempDir::new().unwrap();
    let zone = ZonePersistState::new(
        "zone".to_string(),
        dir.path().to_path_buf(),
        false,
        Duration::from_secs(1),
        8,
        wake_pair(),
        None,
    );
    let mut live = HashMap::new();
    live.insert("k1".to_string(), public_entry());
    live.insert("k2".to_string(), public_entry());
    zone.register_entry_source(Arc::new(move |visit| {
        for (key, entry) in &live {
            visit(key, entry);
        }
    }));

    zone.record_put("k1", &public_entry());
    zone.record_put("k2", &public_entry());
    zone.record_put("k3", &public_entry());
    zone.flush_all_sync().unwrap();
    assert_eq!(decode_file(&zone.journal_path()).len(), 3);

    let stats = zone.compact().unwrap().unwrap();
    assert_eq!(stats.entries, 2);

    // The snapshot holds only the live entries, the journal is empty.
    let mut snapshot_keys: Vec<String> = decode_file(&dir.path().join(SNAPSHOT_FILE))
        .iter()
        .map(|record| match record {
            DecodedRecord::Put { key, .. } | DecodedRecord::Delete { key } => key.clone(),
        })
        .collect();
    snapshot_keys.sort();
    assert_eq!(snapshot_keys, vec!["k1", "k2"]);
    assert_eq!(decode_file(&zone.journal_path()), [] as [DecodedRecord; 0]);

    // Appends continue in the truncated journal.
    zone.record_put("k4", &public_entry());
    zone.flush_all_sync().unwrap();
    let journal = decode_file(&zone.journal_path());
    assert_eq!(journal.len(), 1);
    let DecodedRecord::Put { key, .. } = &journal[0] else {
        panic!("expected Put");
    };
    assert_eq!(key, "k4");
}

#[test]
fn compact_without_source_is_noop() {
    let dir = TempDir::new().unwrap();
    let zone = ZonePersistState::new(
        "zone".to_string(),
        dir.path().to_path_buf(),
        false,
        Duration::from_secs(1),
        8,
        wake_pair(),
        None,
    );
    zone.record_put("k1", &public_entry());
    zone.flush_all_sync().unwrap();
    assert_eq!(zone.compact().unwrap(), None);
    assert!(!zone.maybe_compact(&|| false).unwrap());
    assert!(!dir.path().join(SNAPSHOT_FILE).exists());
    assert_eq!(decode_file(&zone.journal_path()).len(), 1);
}

// Requirement: the source that registers last is the one compaction dumps,
// also when it registers while a compaction runs the earlier source.
#[test]
fn a_source_registered_during_a_compaction_is_kept() {
    let dir = TempDir::new().unwrap();
    let zone = persist_zone(dir.path().to_path_buf());
    let registering_zone = Arc::downgrade(&zone);
    zone.register_entry_source(Arc::new(move |visit| {
        visit("earlier", &public_entry());
        registering_zone
            .upgrade()
            .unwrap()
            .register_entry_source(Arc::new(|visit| visit("later", &public_entry())));
    }));

    for expected_key in ["earlier", "later"] {
        assert_eq!(zone.compact().unwrap().unwrap().entries, 1);
        let snapshot = decode_file(&dir.path().join(SNAPSHOT_FILE));
        std::assert_matches!(
            snapshot.as_slice(),
            [DecodedRecord::Put { key, .. }] if key == expected_key
        );
    }
}

#[test]
fn maybe_compact_respects_interval() {
    let dir = TempDir::new().unwrap();
    let zone = ZonePersistState::new(
        "zone".to_string(),
        dir.path().to_path_buf(),
        false,
        Duration::from_secs(1),
        8,
        wake_pair(),
        None,
    )
    .with_compact_interval(Duration::from_millis(10));
    zone.register_entry_source(Arc::new(|visit| {
        let _ = visit;
    }));
    assert!(zone.compact_due());
    assert!(zone.maybe_compact(&|| false).unwrap());
    assert!(!zone.compact_due());
    std::thread::sleep(Duration::from_millis(30));
    assert!(zone.compact_due());
    assert!(zone.maybe_compact(&|| false).unwrap());
}

#[test]
fn restore_replays_snapshot_then_journal() {
    zincio::RuntimeBuilder::new()
        .build()
        .unwrap()
        .block_on(async move {
            let dir = TempDir::new().unwrap();
            let zone = ZonePersistState::new(
                "zone".to_string(),
                dir.path().to_path_buf(),
                false,
                Duration::from_secs(1),
                8,
                wake_pair(),
                None,
            );
            let mut live = HashMap::new();
            live.insert("k1".to_string(), public_entry());
            live.insert("k2".to_string(), public_entry());
            zone.register_entry_source(Arc::new(move |visit| {
                for (key, entry) in &live {
                    visit(key, entry);
                }
            }));
            zone.compact().unwrap();
            zone.record_put("k3", &public_entry());
            zone.record_delete("k1");
            zone.flush_all_sync().unwrap();

            let mut puts = Vec::new();
            let mut deletes = Vec::new();
            let stats = restore_zone(
                dir.path(),
                |key, _entry| {
                    puts.push(key);
                    true
                },
                |key| deletes.push(key),
            )
            .await;
            assert_eq!(stats.records, 4);
            assert_eq!(stats.puts, 3);
            assert_eq!(stats.deletes, 1);
            assert_eq!(stats.skipped, 0);
            assert_eq!(stats.stopped, None);
            puts.sort();
            deletes.sort();
            assert_eq!(puts, vec!["k1", "k2", "k3"]);
            assert_eq!(deletes, vec!["k1"]);
        });
}

#[test]
fn restore_absent_files_is_clean() {
    zincio::RuntimeBuilder::new()
        .build()
        .unwrap()
        .block_on(async move {
            let dir = TempDir::new().unwrap();
            let stats = restore_zone(dir.path(), |_, _| true, |_| {}).await;
            assert_eq!(stats.records, 0);
            assert_eq!(stats.puts, 0);
            assert_eq!(stats.stopped, None);
        });
}

#[test]
fn restore_reports_corrupt_journal() {
    zincio::RuntimeBuilder::new()
        .build()
        .unwrap()
        .block_on(async move {
            let dir = TempDir::new().unwrap();
            let zone = ZonePersistState::new(
                "zone".to_string(),
                dir.path().to_path_buf(),
                false,
                Duration::from_secs(1),
                8,
                wake_pair(),
                None,
            );
            zone.record_put("k1", &public_entry());
            zone.flush_all_sync().unwrap();
            {
                use std::io::Write;
                let mut file = OpenOptions::new()
                    .append(true)
                    .open(zone.journal_path())
                    .unwrap();
                // 12 garbage bytes: the length field is implausible.
                file.write_all(&[0xffu8; 12]).unwrap();
            }
            let mut puts = 0;
            let stats = restore_zone(
                dir.path(),
                |_, _| {
                    puts += 1;
                    true
                },
                |_| {},
            )
            .await;
            assert_eq!(puts, 1);
            assert_eq!(stats.stopped, Some(RestoreStop::JournalCorrupt));
        });
}

#[test]
fn restore_reports_truncated_tail() {
    zincio::RuntimeBuilder::new()
        .build()
        .unwrap()
        .block_on(async move {
            let dir = TempDir::new().unwrap();
            let zone = ZonePersistState::new(
                "zone".to_string(),
                dir.path().to_path_buf(),
                false,
                Duration::from_secs(1),
                8,
                wake_pair(),
                None,
            );
            zone.record_put("k1", &public_entry());
            zone.record_put("k2", &public_entry());
            zone.flush_all_sync().unwrap();
            // Cut into the middle of the second record.
            let path = zone.journal_path();
            let data = std::fs::read(&path).unwrap();
            std::fs::write(&path, &data[..data.len() - 5]).unwrap();

            let mut puts = 0;
            let stats = restore_zone(
                dir.path(),
                |_, _| {
                    puts += 1;
                    true
                },
                |_| {},
            )
            .await;
            assert_eq!(puts, 1);
            assert_eq!(stats.stopped, Some(RestoreStop::JournalTruncated));
        });
}

#[test]
fn restore_counts_skipped_entries() {
    zincio::RuntimeBuilder::new()
        .build()
        .unwrap()
        .block_on(async move {
            let dir = TempDir::new().unwrap();
            let zone = ZonePersistState::new(
                "zone".to_string(),
                dir.path().to_path_buf(),
                false,
                Duration::from_secs(1),
                8,
                wake_pair(),
                None,
            );
            let mut live = HashMap::new();
            live.insert("k1".to_string(), public_entry());
            live.insert("k2".to_string(), public_entry());
            zone.register_entry_source(Arc::new(move |visit| {
                for (key, entry) in &live {
                    visit(key, entry);
                }
            }));
            zone.compact().unwrap();

            let stats = restore_zone(dir.path(), |key, _entry| key != "k1", |_| {}).await;
            assert_eq!(stats.records, 2);
            assert_eq!(stats.puts, 1);
            assert_eq!(stats.skipped, 1);
            assert_eq!(stats.stopped, None);
        });
}

#[cfg(unix)]
#[test]
fn persisted_files_are_readable_by_the_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let zone_dir = dir.path().join("persist/zone");
    let (store, persist) = attached_store(16, zone_dir.clone());
    let store_page = || {
        store.insert_with_request(
            stored_entry(
                "https://example.com/page",
                CacheScope::Public,
                "body",
                VaryRule::default(),
            ),
            None,
            &HeaderMap::new(),
            &AHashMap::default(),
            &FxHashMap::default(),
        );
    };
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

    store_page();
    persist.compact().unwrap();
    assert_eq!(mode(&zone_dir), 0o700);
    assert_eq!(mode(zone_dir.parent().unwrap()), 0o700);
    assert_eq!(mode(&zone_dir.join(SNAPSHOT_FILE)), 0o600);
    assert_eq!(mode(&zone_dir.join(JOURNAL_FILE)), 0o600);

    // A temporary file that a crash left behind.
    let stale = zone_dir.join("snapshot.tmp");
    std::fs::write(&stale, "stale").unwrap();
    std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o644)).unwrap();
    persist.compact().unwrap();
    assert_eq!(mode(&zone_dir.join(SNAPSHOT_FILE)), 0o600);
}
