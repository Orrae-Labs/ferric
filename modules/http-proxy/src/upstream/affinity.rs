//! Session affinity (sticky session) implementation.

use std::hash::Hasher;
use std::sync::Arc;

use ferron_core::cast::u64_to_f64;
use parking_lot::RwLock;
use rustc_hash::FxHashSet;

use crate::types::upstream::ResolvedUpstream;
use crate::upstream::lb::ConsistentHashRing;

/// How many rings a `proxy` block keeps. Around a DNS change, some requests
/// still have the previous backends.
const MAX_RINGS: usize = 4;

/// Assigns the affinity keys of one `proxy` block to its backends.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum AffinityMap {
    /// Only DNS changes the backends. One ring for each of the last lists, the
    /// newest first.
    Rings(RwLock<Vec<Arc<ConsistentHashRing>>>),
    /// Each request can have other backends, so a client could make every
    /// request build a ring. Rendezvous hashing needs none.
    Rendezvous,
}

impl AffinityMap {
    #[inline]
    #[must_use]
    pub(crate) const fn new(backends_depend_on_request: bool) -> Self {
        if backends_depend_on_request {
            Self::Rendezvous
        } else {
            Self::Rings(RwLock::new(Vec::new()))
        }
    }

    /// The index in `backends` of the backend for `key`.
    fn get(
        &self,
        key: &[u8],
        backends: &[Arc<ResolvedUpstream>],
        excluded: &FxHashSet<usize>,
    ) -> Option<usize> {
        match self {
            Self::Rings(rings) => {
                let is_current = |ring: &Arc<ConsistentHashRing>| !ring.needs_rebuild(backends);
                if let Some(ring) = rings.read().iter().find(|ring| is_current(ring)) {
                    return ring.get(key, excluded);
                }
                // Large weights make this slow, so no lock is held meanwhile.
                let ring = Arc::new(ConsistentHashRing::new(backends));
                let mut rings = rings.write();
                // Another request can have been faster.
                if !rings.iter().any(is_current) {
                    rings.truncate(MAX_RINGS - 1);
                    rings.insert(0, Arc::clone(&ring));
                }
                drop(rings);
                ring.get(key, excluded)
            }
            Self::Rendezvous => rendezvous(key, backends, excluded),
        }
    }
}

/// Weighted rendezvous hashing: each backend gets a score for `key`, and the
/// highest one wins. Like on a ring, another set of backends moves only the
/// clients of the backends that changed.
fn rendezvous(
    key: &[u8],
    backends: &[Arc<ResolvedUpstream>],
    excluded: &FxHashSet<usize>,
) -> Option<usize> {
    let score = |backend: &ResolvedUpstream| {
        let mut hasher = crate::upstream::get_ahasher();
        hasher.write(ConsistentHashRing::backend_key(backend).as_bytes());
        hasher.write(key);
        // Between 0 and 1, so the logarithm is negative.
        let hash = u64_to_f64(hasher.finish()) / u64_to_f64(u64::MAX);
        -f64::from(backend.weight) / hash.ln()
    };
    backends
        .iter()
        .enumerate()
        .filter(|(index, backend)| backend.weight > 0 && !excluded.contains(index))
        .map(|(index, backend)| (index, score(backend)))
        .max_by(|(_, first), (_, second)| first.total_cmp(second))
        .map(|(index, _)| index)
}

/// Resolve an affinity key to a backend index.
///
/// For cookie and header affinity, the key is a backend identifier
/// (hash of the upstream URL). For IP and hash affinity, the key
/// is used directly.
#[inline]
pub(super) fn resolve_affinity_index(
    affinity_type: &crate::types::affinity::AffinityType,
    affinity_key: &[u8],
    backends: &[Arc<ResolvedUpstream>],
    excluded_backend_indexes: &FxHashSet<usize>,
    map: &AffinityMap,
) -> Option<usize> {
    if backends.is_empty() {
        return None;
    }

    match affinity_type {
        crate::types::affinity::AffinityType::Cookie(_)
        | crate::types::affinity::AffinityType::Header(_)
        | crate::types::affinity::AffinityType::Ip
        | crate::types::affinity::AffinityType::Hash { .. } => {
            map.get(affinity_key, backends, excluded_backend_indexes)
        }
    }
}
