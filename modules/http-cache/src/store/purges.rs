//! What was purged from a zone recently.

use std::collections::VecDeque;
use std::time::Instant;

use parking_lot::Mutex;

use crate::lscache::{PurgeMode, PurgeOperation};

use super::purge::{PrivatePurge, purge_mode};
use super::types::StoredEntry;

/// How many purges are remembered, so that frequent ones can't fill the memory.
const MAX_PURGES: usize = 256;

/// Names a purge, so that the response that asked for it can be stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PurgeId(u64);

/// The recent purges, so that the answer to an earlier request is not stored
/// after the purge removed its entry.
#[derive(Default)]
pub(super) struct RecentPurges {
    log: Mutex<PurgeLog>,
}

#[derive(Default)]
struct PurgeLog {
    next_id: u64,
    /// The latest at the end.
    purges: VecDeque<RecentPurge>,
    /// When the latest purge ran that `purges` no longer has.
    forgotten: Option<Instant>,
}

struct RecentPurge {
    id: PurgeId,
    time: Instant,
    operations: Vec<PurgeOperation>,
    owner: PurgeOwner,
    host: Option<String>,
}

enum PurgeOwner {
    AllClients,
    Client(Option<String>),
}

impl RecentPurge {
    fn mode_for(&self, entry: &StoredEntry) -> Option<PurgeMode> {
        let private = match &self.owner {
            PurgeOwner::AllClients => PrivatePurge::AllClients,
            PurgeOwner::Client(key) => PrivatePurge::Client(key.as_deref()),
        };
        purge_mode(entry, &self.operations, private, self.host.as_deref())
    }
}

impl RecentPurges {
    pub(super) fn record(
        &self,
        operations: &[PurgeOperation],
        private: PrivatePurge<'_>,
        host: Option<&str>,
    ) -> PurgeId {
        let operations = operations.to_vec();
        let owner = match private {
            PrivatePurge::AllClients => PurgeOwner::AllClients,
            PrivatePurge::Client(key) => PurgeOwner::Client(key.map(str::to_owned)),
        };
        let host = host.map(str::to_owned);
        let mut log = self.log.lock();
        let id = PurgeId(log.next_id);
        log.next_id = log.next_id.wrapping_add(1);
        if log.purges.len() >= MAX_PURGES {
            log.forgotten = log.purges.pop_front().map(|purge| purge.time);
        }
        log.purges.push_back(RecentPurge {
            id,
            // Under the lock, so that the times are in order.
            time: Instant::now(),
            operations,
            owner,
            host,
        });
        id
    }

    /// Whether a purge at `time` or later was, or may have been, for the entry.
    /// The purge `own` doesn't count.
    pub(super) fn any_since(
        &self,
        entry: &StoredEntry,
        time: Instant,
        own: Option<PurgeId>,
    ) -> bool {
        let log = self.log.lock();
        log.forgotten >= Some(time)
            || log
                .purges
                .iter()
                .rev()
                .take_while(|purge| purge.time >= time)
                .any(|purge| Some(purge.id) != own && purge.mode_for(entry).is_some())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::lscache::PurgeSelector;
    use crate::policy::CacheScope;

    fn entry(url: &str) -> StoredEntry {
        StoredEntry {
            scope: CacheScope::Private,
            base_key: url.to_owned(),
            vary: crate::store::VaryRule::default(),
            status: http::StatusCode::OK,
            headers: std::sync::Arc::default(),
            body: None,
            lsc_cookies: std::sync::Arc::default(),
            created_at: Instant::now(),
            ttl: Duration::from_secs(60),
            private_key: Some("user=1".to_owned()),
            tags: Vec::new(),
            purge_url: url.to_owned(),
            purge_host: "example.com".to_owned(),
            etag: None,
            last_modified: None,
            stale_while_revalidate: None,
            stale_if_error: None,
            must_revalidate: false,
            answers_authorized: true,
        }
    }

    fn purge_of(url: &str) -> [PurgeOperation; 1] {
        [PurgeOperation {
            scope: CacheScope::Private,
            selectors: vec![PurgeSelector::Url(url.to_owned())],
            mode: PurgeMode::Delete,
        }]
    }

    #[test]
    fn a_purge_counts_for_what_it_removes_and_for_earlier_requests() {
        let host = Some("example.com");
        for (url, private, purged_host, is_counted) in [
            ("/page", PrivatePurge::AllClients, host, true),
            ("/page", PrivatePurge::AllClients, None, true),
            ("/page", PrivatePurge::Client(Some("user=1")), host, true),
            ("/page", PrivatePurge::Client(Some("user=2")), host, false),
            ("/page", PrivatePurge::Client(None), host, false),
            ("/page", PrivatePurge::AllClients, Some("other.test"), false),
            ("/other", PrivatePurge::AllClients, host, false),
        ] {
            let purges = RecentPurges::default();
            let before = Instant::now();
            let id = purges.record(&purge_of(url), private, purged_host);
            let after = Instant::now() + Duration::from_nanos(1);
            let page = entry("/page");
            assert_eq!(
                purges.any_since(&page, before, None),
                is_counted,
                "{url} {private:?} {purged_host:?}"
            );
            assert!(!purges.any_since(&page, before, Some(id)));
            assert!(!purges.any_since(&page, after, None));
        }
    }

    #[test]
    fn many_purges_are_bounded_and_none_is_missed() {
        let purges = RecentPurges::default();
        let before = Instant::now();
        purges.record(&purge_of("/page"), PrivatePurge::AllClients, None);
        for _ in 0..MAX_PURGES {
            purges.record(&purge_of("/other"), PrivatePurge::AllClients, None);
        }
        assert_eq!(purges.log.lock().purges.len(), MAX_PURGES);
        assert!(purges.any_since(&entry("/page"), before, None));
        let after = Instant::now() + Duration::from_nanos(1);
        assert!(!purges.any_since(&entry("/page"), after, None));
    }
}
