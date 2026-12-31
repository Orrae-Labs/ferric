//! `MTCProof` (section 6.2) and inclusion proofs of subtrees (section 4.3.2).

use aws_lc_rs::digest::{Context, SHA256, SHA256_OUTPUT_LEN};

pub(super) type Hash = [u8; SHA256_OUTPUT_LEN];

/// `HASH` over the concatenation of `parts`.
pub(super) fn hash(parts: &[&[u8]]) -> Hash {
    let mut context = Context::new(&SHA256);
    for part in parts {
        context.update(part);
    }
    let mut hash = [0; SHA256_OUTPUT_LEN];
    hash.copy_from_slice(context.finish().as_ref());
    hash
}

/// The entries `start..end` of a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Subtree {
    pub(super) start: u64,
    pub(super) end: u64,
}

impl Subtree {
    /// Whether the range is a subtree of a Merkle tree (section 4.1).
    fn is_valid(self) -> bool {
        self.end.checked_sub(self.start).is_some_and(|size| {
            size.checked_next_power_of_two()
                .map_or(self.start == 0, |width| {
                    self.start & width.saturating_sub(1) == 0
                })
        })
    }

    /// The hash of the subtree, if `inclusion_proof` shows that the entry at `index` with the hash
    /// `entry` is in it. The caller has to compare it with a hash that it trusts.
    pub(super) fn root(self, index: u64, entry: Hash, inclusion_proof: &[u8]) -> Option<Hash> {
        let (nodes, []) = inclusion_proof.as_chunks::<SHA256_OUTPUT_LEN>() else {
            return None;
        };
        if !self.is_valid() || !(self.start..self.end).contains(&index) {
            return None;
        }
        let mut position = index - self.start;
        let mut last = self.end - self.start - 1;
        let mut root = entry;
        for node in nodes {
            if last == 0 {
                return None;
            }
            if position & 1 == 1 || position == last {
                root = hash(&[&[1], node, &root]);
                // `last` is not 0 and not below `position`, so a set bit is found.
                while position & 1 == 0 {
                    position >>= 1;
                    last >>= 1;
                }
            } else {
                root = hash(&[&[1], &root, node]);
            }
            position >>= 1;
            last >>= 1;
        }
        (last == 0).then_some(root)
    }
}

/// A decoded `MTCProof`.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Proof<'a> {
    /// The extensions of the log entry, with their length.
    pub(super) extensions: &'a [u8],
    pub(super) subtree: Subtree,
    /// The hashes of the inclusion proof, one after the other.
    pub(super) path: &'a [u8],
    /// The IDs of the cosigners with their signatures.
    pub(super) signatures: Vec<(&'a [u8], &'a [u8])>,
}

impl<'a> Proof<'a> {
    pub(super) fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (entry_extensions, rest) = vector::<2>(bytes)?;
        check_extensions(entry_extensions)?;
        let extensions = bytes.get(..entry_extensions.len() + 2)?;
        let (start, rest) = integer::<6>(rest)?;
        let (end, rest) = integer::<6>(rest)?;
        let (path, rest) = vector::<2>(rest)?;
        let (mut cosignatures, rest) = vector::<3>(rest)?;
        if !rest.is_empty() {
            return None;
        }

        let mut signatures: Vec<(&[u8], &[u8])> = Vec::new();
        while !cosignatures.is_empty() {
            let (cosigner, rest) = vector::<1>(cosignatures)?;
            let (signature, rest) = vector::<2>(rest)?;
            let follows = signatures.last().is_none_or(|(previous, _)| {
                (previous.len(), *previous) < (cosigner.len(), cosigner)
            });
            if cosigner.is_empty() || !follows {
                return None;
            }
            signatures.push((cosigner, signature));
            cosignatures = rest;
        }
        Some(Self {
            extensions,
            subtree: Subtree { start, end },
            path,
            signatures,
        })
    }
}

/// `None` if the types of the extensions of a log entry do not ascend (section 5.2.1).
fn check_extensions(mut extensions: &[u8]) -> Option<()> {
    let mut previous = None;
    while !extensions.is_empty() {
        let (extension_type, rest) = integer::<2>(extensions)?;
        let (_, rest) = vector::<2>(rest)?;
        if previous.is_some_and(|previous| extension_type <= previous) {
            return None;
        }
        previous = Some(extension_type);
        extensions = rest;
    }
    Some(())
}

/// The big-endian integer of `N` bytes at the start of `bytes`, and the bytes after it.
fn integer<const N: usize>(bytes: &[u8]) -> Option<(u64, &[u8])> {
    const { assert!(N <= 8, "the integer fits into `u64`") };
    let (digits, rest) = bytes.split_at_checked(N)?;
    let value = digits
        .iter()
        .fold(0, |value, digit| value << 8 | u64::from(*digit));
    Some((value, rest))
}

/// The content of the vector with a length of `N` bytes at the start of `bytes`, and the bytes
/// after it.
fn vector<const N: usize>(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = integer::<N>(bytes)?;
    rest.split_at_checked(usize::try_from(length).ok()?)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    /// The hash of the entries `start..end`, where entry `i` is the byte `i` (section 2.1.1 of
    /// RFC 9162).
    fn tree(start: u8, end: u8) -> Hash {
        match end - start {
            0 => hash(&[]),
            1 => hash(&[&[0, start]]),
            size => {
                let middle = start + (1 << (size - 1).ilog2());
                hash(&[&[1], &tree(start, middle), &tree(middle, end)])
            }
        }
    }

    /// The inclusion proof of the entry at `index` (section 2.1.3.1 of RFC 9162).
    fn prove(index: u8, start: u8, end: u8) -> Vec<Hash> {
        if end - start == 1 {
            return Vec::new();
        }
        let middle = start + (1 << (end - start - 1).ilog2());
        let (mut path, sibling) = if index < middle {
            (prove(index, start, middle), tree(middle, end))
        } else {
            (prove(index, middle, end), tree(start, middle))
        };
        path.push(sibling);
        path
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut hex, byte| {
            write!(hex, "{byte:02x}").unwrap();
            hex
        })
    }

    fn subtrees() -> impl Iterator<Item = (u8, u8)> {
        (0..=130).flat_map(|end| {
            (0..end)
                .filter(move |start| {
                    Subtree {
                        start: u64::from(*start),
                        end: u64::from(end),
                    }
                    .is_valid()
                })
                .map(move |start| (start, end))
        })
    }

    // Requirement: the accumulated test vectors of the draft for subtree inclusion proofs.
    #[test]
    fn inclusion_proofs_match_the_test_vectors() {
        const EXPECTED: &str = "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f";

        let mut lines = String::new();
        for (start, end) in subtrees() {
            let subtree = Subtree {
                start: u64::from(start),
                end: u64::from(end),
            };
            for index in start..end {
                let path = prove(index, start, end);
                let entry = hash(&[&[0, index]]);
                let root = |proof: &[u8]| subtree.root(u64::from(index), entry, proof);
                assert_eq!(root(path.as_flattened()), Some(tree(start, end)));
                if let Some((_, shorter)) = path.split_last() {
                    assert_eq!(root(shorter.as_flattened()), None);
                }
                assert_eq!(root(&[path.as_flattened(), &[0; 32]].concat()), None);
                assert_eq!(root(&[path.as_flattened(), &[0]].concat()), None);

                write!(lines, "{index} [{start}, {end})").unwrap();
                for node in &path {
                    write!(lines, " {}", hex(node)).unwrap();
                }
                lines.push('\n');
            }
        }
        assert_eq!(hex(&hash(&[lines.as_bytes()])), EXPECTED);
    }

    // Requirement: the test vectors of the draft for the validity of large subtrees, and an entry
    // outside of the subtree is not in it.
    #[test]
    fn only_subtrees_have_a_root() {
        for (start, end, is_valid) in [
            (0, (1 << 47) + 1, true),
            (0, (1 << 48) - 1, true),
            (0, (1 << 62) + 1, true),
            (0, (1 << 63) - 1, true),
            (0, (1 << 63) + 1, true),
            (0, u64::MAX, true),
            (1 << 46, (1 << 47) + 1, false),
            (1 << 46, (1 << 48) - 1, false),
            (1 << 61, (1 << 62) + 1, false),
            (1 << 61, (1 << 63) - 1, false),
            (1 << 62, (1 << 63) + 1, false),
            (1 << 62, u64::MAX, false),
            (2, 1, false),
        ] {
            assert_eq!(
                Subtree { start, end }.is_valid(),
                is_valid,
                "{start}..{end}"
            );
        }
        let subtree = Subtree { start: 4, end: 5 };
        let entry = [7; 32];
        assert_eq!(subtree.root(4, entry, &[]), Some(entry));
        assert_eq!(subtree.root(3, entry, &[]), None);
        assert_eq!(subtree.root(5, entry, &[]), None);
        assert_eq!(Subtree { start: 4, end: 4 }.root(4, entry, &[]), None);
    }

    // Requirement (sections 5.2.1 and 6.2): extensions and cosigners are ordered and unique, and
    // nothing follows the proof.
    #[test]
    fn only_well_formed_proofs_are_read() {
        let proof = |extensions: &[u8], cosignatures: &[u8]| {
            let length = |bytes: &[u8]| u8::try_from(bytes.len()).unwrap();
            [
                &[0, length(extensions)][..],
                extensions,
                &[0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 1, 0, 0, 1, 9],
                &[0, 0, length(cosignatures)],
                cosignatures,
            ]
            .concat()
        };
        let valid = proof(
            &[0, 1, 0, 0, 0, 2, 0, 1, 5],
            &[1, 9, 0, 1, 7, 2, 1, 1, 0, 0],
        );
        assert_eq!(
            Proof::parse(&valid),
            Some(Proof {
                extensions: &[0, 9, 0, 1, 0, 0, 0, 2, 0, 1, 5],
                subtree: Subtree { start: 8, end: 256 },
                path: &[9],
                signatures: vec![(&[9], &[7]), (&[1, 1], &[])],
            })
        );
        for length in 0..valid.len() {
            assert_eq!(Proof::parse(&valid[..length]), None);
        }
        assert_eq!(Proof::parse(&[&valid[..], &[0]].concat()), None);
        for (extensions, cosignatures) in [
            (&[0, 1, 0, 0, 0, 1, 0, 0][..], &[][..]),
            (&[0, 2, 0, 0, 0, 1, 0, 0], &[]),
            (&[0, 1, 0, 1], &[]),
            (&[], &[1, 9, 0, 0, 1, 9, 0, 0]),
            (&[], &[1, 9, 0, 0, 1, 8, 0, 0]),
            (&[], &[2, 1, 1, 0, 0, 1, 9, 0, 0]),
            (&[], &[0, 0, 0]),
        ] {
            assert_eq!(Proof::parse(&proof(extensions, cosignatures)), None);
        }
    }
}
