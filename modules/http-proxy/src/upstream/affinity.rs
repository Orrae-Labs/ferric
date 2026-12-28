//! Session affinity (sticky session) implementation.

use std::sync::Arc;

use parking_lot::RwLock;
use rustc_hash::FxHashSet;

use crate::types::upstream::ResolvedUpstream;
use crate::upstream::lb::ConsistentHashRing;

/// Resolve an affinity key to a backend index.
///
/// For cookie and header affinity, the key is a backend identifier
/// (hash of the upstream URL). For IP and hash affinity, the key
/// is used directly with the consistent hash ring.
#[inline]
pub(super) fn resolve_affinity_index(
    affinity_type: &crate::types::affinity::AffinityType,
    affinity_key: &[u8],
    backends: &[Arc<ResolvedUpstream>],
    excluded_backend_indexes: &FxHashSet<usize>,
    ring: &RwLock<ConsistentHashRing>,
) -> Option<usize> {
    if backends.is_empty() {
        return None;
    }

    match affinity_type {
        crate::types::affinity::AffinityType::Cookie(_)
        | crate::types::affinity::AffinityType::Header(_)
        | crate::types::affinity::AffinityType::Ip
        | crate::types::affinity::AffinityType::Hash { .. } => {
            {
                let ring = ring.read();
                if !ring.needs_rebuild(backends) {
                    return ring.get(affinity_key, excluded_backend_indexes);
                }
            }
            // For a moment after a DNS lookup, other requests can still have the
            // previous backends, so none may rebuild the ring before `get`.
            let mut ring = ring.write();
            if ring.needs_rebuild(backends) {
                ring.rebuild(backends);
            }
            ring.get(affinity_key, excluded_backend_indexes)
        }
    }
}
