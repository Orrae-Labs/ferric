//! Ketama-style consistent hash ring for canary variant selection.

use std::hash::{BuildHasher, Hasher};

use crate::config::CanaryVariant;

/// Virtual nodes per unit of weight, as long as no weight exceeds
/// [`MAX_UNSCALED_WEIGHT`].
const VNODES_PER_WEIGHT: u64 = 160;

/// With a higher weight than this, all weights are scaled down by one factor. This
/// limits a variant to 16,000 virtual nodes (256 KiB).
const MAX_UNSCALED_WEIGHT: u32 = 100;

/// Returns an `AHasher` with a consistent seed.
///
/// This produces deterministic hashing of affinity keys, so that the same
/// key always maps to the same variant across processes and reloads.
#[inline]
fn get_ahasher() -> ahash::AHasher {
    // Hard-coded seed values, matching the reverse proxy consistent hash ring.
    ahash::RandomState::with_seeds(
        0x0f1f_dc6e_fcc9_7fd9,
        0x942b_d4a9_d2ec_6246,
        0xcf8d_27c1_af15_7eb4,
        0xda2d_3937_288c_c846,
    )
    .build_hasher()
}

/// Ketama-style consistent hash ring over named variants.
///
/// Each variant contributes a number of virtual nodes proportional to its
/// weight. Keys are hashed onto the ring and served by the variant whose
/// virtual node follows their hash.
///
/// Consistent hashing keeps existing assignments stable when the
/// configuration changes: adjusting a variant's weight only moves the keys
/// whose nearest virtual node was added or removed, so preferences survive
/// weight changes and configuration reloads.
#[derive(Clone, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct VariantRing {
    nodes: Vec<(u64, usize)>,
}

impl VariantRing {
    /// Build a ring from the given variants. Heavier variants receive
    /// proportionally more virtual nodes, and each has at least one.
    pub(crate) fn new(variants: &[CanaryVariant]) -> Self {
        let scale = variants
            .iter()
            .map(|variant| variant.weight)
            .fold(MAX_UNSCALED_WEIGHT, u32::max);
        let mut nodes = Vec::new();

        for (idx, variant) in variants.iter().enumerate() {
            let most_vnodes = u64::from(MAX_UNSCALED_WEIGHT) * VNODES_PER_WEIGHT;
            let vnode_count = (u64::from(variant.weight) * most_vnodes / u64::from(scale)).max(1);
            for vnode in 0..vnode_count {
                let key = format!("{}#{}", variant.name, vnode);
                let mut h = get_ahasher();
                h.write(key.as_bytes());
                nodes.push((h.finish(), idx));
            }
        }

        nodes.sort_by_key(|&(hash, _)| hash);

        Self { nodes }
    }

    /// Map a key to a variant index.
    ///
    /// Returns `None` when the ring has no virtual nodes.
    #[inline]
    pub(crate) fn get(&self, key: &[u8]) -> Option<usize> {
        if self.nodes.is_empty() {
            return None;
        }

        let mut h = get_ahasher();
        h.write(key);
        let hash = h.finish();

        let start_idx = self.nodes.partition_point(|(h, _)| *h < hash);
        self.nodes
            .get(start_idx)
            .or_else(|| self.nodes.first())
            .map(|node| node.1)
    }

    #[cfg(test)]
    #[inline]
    const fn len(&self) -> usize {
        self.nodes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[inline]
    fn make_variant(name: &str, weight: u32) -> CanaryVariant {
        CanaryVariant {
            name: name.to_string(),
            weight,
        }
    }

    #[test]
    fn test_ring_basic() {
        let ring = VariantRing::new(&[
            make_variant("stable", 1),
            make_variant("new", 1),
            make_variant("experimental", 1),
        ]);

        // Same key always maps to the same variant
        let key1 = b"test-key-1";
        let idx1 = ring.get(key1).unwrap();
        let idx2 = ring.get(key1).unwrap();
        assert_eq!(idx1, idx2);

        // All variants are reachable with enough keys
        let mut seen = [false; 3];
        for i in 0..1000 {
            let key = format!("key-{i}");
            seen[ring.get(key.as_bytes()).unwrap()] = true;
        }
        assert!(seen.iter().all(|&s| s), "Not all variants were reachable");
    }

    #[test]
    fn test_ring_empty() {
        let ring = VariantRing::new(&[]);
        assert!(ring.get(b"test").is_none());
        assert_eq!(ring.len(), 0);
    }

    #[test]
    fn test_ring_vnode_count_capped() {
        for weight in [100, 500, u32::MAX] {
            let ring = VariantRing::new(&[make_variant("huge", weight)]);
            assert_eq!(ring.len(), 16_000, "{weight}");
        }
    }

    // Requirement: a variant gets the share of the clients that its weight has of all
    // weights, however high they are, and no variant is without a virtual node.
    #[test]
    fn high_weights_keep_their_ratio() {
        for (heavy, light, share) in [(900, 100, 0.9), (200, 100, 0.667), (90, 10, 0.9)] {
            let ring =
                VariantRing::new(&[make_variant("heavy", heavy), make_variant("light", light)]);
            let heavy_count = (0..10_000)
                .filter(|i| ring.get(format!("key-{i}").as_bytes()) == Some(0))
                .count();
            let ratio = f64::from(u32::try_from(heavy_count).unwrap()) / 10_000.0;
            assert!((ratio - share).abs() < 0.03, "{heavy}:{light} is {ratio}");
        }
        let ring = VariantRing::new(&[make_variant("a", u32::MAX), make_variant("b", 1)]);
        assert_eq!(ring.len(), 16_001);
    }

    #[test]
    fn test_ring_weighted_distribution() {
        let ring = VariantRing::new(&[make_variant("heavy", 3), make_variant("light", 1)]);

        // With weights 3:1, the heavy variant should get ~75% of keys
        let total = 10_000;
        let mut heavy_count = 0;
        for i in 0..total {
            let key = format!("key-{i}");
            if ring.get(key.as_bytes()).unwrap() == 0 {
                heavy_count += 1;
            }
        }

        let ratio = f64::from(heavy_count) / f64::from(total);
        assert!(
            (0.70..0.80).contains(&ratio),
            "Expected ~75% for weight-3 variant, got {:.2}%",
            ratio * 100.0
        );
    }

    #[test]
    fn test_ring_rebuilt_identical_for_same_config() {
        let variants = vec![make_variant("stable", 90), make_variant("new", 10)];
        let ring_a = VariantRing::new(&variants);
        let ring_b = VariantRing::new(&variants);

        for i in 0..10_000 {
            let key = format!("key-{i}");
            assert_eq!(
                ring_a.get(key.as_bytes()),
                ring_b.get(key.as_bytes()),
                "ring mapping changed for the same configuration"
            );
        }
    }

    #[test]
    fn test_ring_weight_change_moves_only_boundary_keys() {
        let ring_original =
            VariantRing::new(&[make_variant("stable", 90), make_variant("new", 10)]);
        let ring_modified =
            VariantRing::new(&[make_variant("stable", 85), make_variant("new", 15)]);

        let total = 20_000;
        let mut changed = 0u32;
        for i in 0..total {
            let key = format!("key-{i}");
            if ring_original.get(key.as_bytes()) != ring_modified.get(key.as_bytes()) {
                changed += 1;
            }
        }

        // Only the clients whose nearest virtual node was removed flip; the
        // rest keep their variant. The expected flip rate tracks the weight
        // delta (~5%). Assert far away from both 0% and 100%.
        let ratio = f64::from(changed) / f64::from(total);
        assert!(
            (0.01..0.15).contains(&ratio),
            "Expected ~5% of keys to move on a 5-point weight change, got {:.2}%",
            ratio * 100.0
        );
    }

    #[test]
    fn test_ring_large_weight_change_remaps_proportional_share() {
        let ring_original =
            VariantRing::new(&[make_variant("stable", 50), make_variant("new", 50)]);
        let ring_modified =
            VariantRing::new(&[make_variant("stable", 90), make_variant("new", 10)]);

        let total = 20_000;
        let mut changed = 0u32;
        for i in 0..total {
            let key = format!("key-{i}");
            if ring_original.get(key.as_bytes()) != ring_modified.get(key.as_bytes()) {
                changed += 1;
            }
        }

        // Moving from 50/50 to 90/10 remaps roughly half the clients (the
        // share proportional to the weight delta of the changed variant).
        let ratio = f64::from(changed) / f64::from(total);
        assert!(
            (0.25..0.70).contains(&ratio),
            "Expected ~40% of keys to move on a 40-point weight change, got {:.2}%",
            ratio * 100.0
        );
    }
}
