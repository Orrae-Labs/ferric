#![cfg(test)]

use super::*;

use std::time::Duration;

use bytes::Bytes;
use http::header::{
    AGE, CACHE_CONTROL, CONNECTION, COOKIE, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, SET_COOKIE,
    TE, TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};

use crate::lscache::{PurgeMode, PurgeSelector, ScopedTag};

mod basic;
mod coalesce;
mod consistency;
mod persist;
mod search;
mod update;

fn follow(store: &CacheStore, cache_key: &str) -> OwnedNotified {
    match store.begin_fetch(cache_key) {
        Fetch::Follower(completion) => completion,
        Fetch::Leader => panic!("no fetch is in flight for {cache_key}"),
    }
}

fn request_headers(pairs: &[(&HeaderName, &str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in pairs {
        headers.append(*name, HeaderValue::from_str(value).unwrap());
    }
    headers
}

fn request_cookies(pairs: &[(&str, &str)]) -> AHashMap<String, String> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
        .collect()
}

/// Updates the entry at `key` with the fields of a 304 about that entry.
fn refresh(store: &CacheStore, key: &str, headers: HeaderMap) -> Option<Arc<HeaderMap>> {
    let entry = store.entries.get(key)?;
    store.update_entry_headers_by_key(
        key,
        HeaderUpdate {
            headers,
            vary: Some(&VaryRule::default()),
            ls_control: None,
            litespeed_override_cache_control: false,
            enable_stale_if_error: true,
            has_authorization: false,
            request_time: Instant::now(),
            own_purge: None,
            validators: Validators {
                etag: entry.etag.as_ref(),
                last_modified: entry.last_modified.as_ref(),
            },
        },
    )
}

fn stored_entry(base_key: &str, scope: CacheScope, body: &str, vary: VaryRule) -> StoredEntry {
    let mut headers = HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60"),
    );

    StoredEntry {
        scope,
        base_key: base_key.to_string(),
        vary,
        status: StatusCode::OK,
        headers: Arc::new(headers),
        body: Some(Bytes::from(body.to_string())),
        lsc_cookies: Arc::new(Vec::new()),
        created_at: Instant::now(),
        ttl: Duration::from_secs(60),
        private_key: None,
        tags: Vec::new(),
        purge_url: base_key.to_string(),
        purge_host: String::new(),
        etag: None,
        last_modified: None,
        stale_while_revalidate: None,
        stale_if_error: None,
        must_revalidate: false,
        answers_authorized: true,
    }
}
