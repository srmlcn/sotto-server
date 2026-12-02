//! The verifiable map: every account's current state and every username's current
//! owner, under one root that each signed tree head commits to. A lookup comes with a
//! proof against that root, so the server can't answer one person differently from
//! the log everyone else sees.
//!
//! It is a sparse Merkle tree over 256-bit keys in which a subtree holding a single
//! leaf is replaced by that leaf, and an empty subtree hashes to 32 zero bytes:
//!
//! - leaf: `SHA-256(0x00 || key || value_hash)`
//! - node: `SHA-256(0x01 || left || right)`; bit `i` of the key (most significant
//!   first) picks the side at depth `i`.
//!
//! A proof lists the sibling hashes from the root down to where the key's path ends:
//! at its own leaf (present), at nothing (absent), or at another key's leaf (absent).
//! The formats are frozen; clients verify with their own implementation.
//!
//! Roots and proofs are computed from the sorted leaves on demand: O(n log n) per
//! change, which is plenty for the in-memory server. A node cache comes with
//! persistent storage.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::merkle::Hash;

pub const EMPTY: Hash = [0u8; 32];

pub fn leaf_hash(key: &Hash, value_hash: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(key);
    h.update(value_hash);
    h.finalize().into()
}

pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    crate::merkle::node_hash(left, right)
}

pub fn bit(key: &Hash, i: usize) -> bool {
    (key[i / 8] >> (7 - i % 8)) & 1 == 1
}

/// Where a key's path ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// Sibling hashes, from depth 0 (just under the root) downwards.
    pub siblings: Vec<Hash>,
    /// The leaf the path ends at, as `(key, value_hash)`; `None` for an empty subtree.
    pub leaf: Option<(Hash, Hash)>,
}

#[derive(Debug, Default, Clone)]
pub struct Map {
    leaves: BTreeMap<Hash, Hash>,
    root: Option<Hash>,
}

fn subtree(leaves: &[(Hash, Hash)], depth: usize) -> Hash {
    match leaves {
        [] => EMPTY,
        [(k, v)] => leaf_hash(k, v),
        _ => {
            let s = leaves.partition_point(|(k, _)| !bit(k, depth));
            node_hash(
                &subtree(&leaves[..s], depth + 1),
                &subtree(&leaves[s..], depth + 1),
            )
        }
    }
}

impl Map {
    pub fn set(&mut self, key: Hash, value_hash: Hash) {
        self.leaves.insert(key, value_hash);
        self.root = None;
    }

    pub fn get(&self, key: &Hash) -> Option<&Hash> {
        self.leaves.get(key)
    }

    fn sorted(&self) -> Vec<(Hash, Hash)> {
        self.leaves.iter().map(|(k, v)| (*k, *v)).collect()
    }

    pub fn root(&mut self) -> Hash {
        if let Some(r) = self.root {
            return r;
        }
        let r = subtree(&self.sorted(), 0);
        self.root = Some(r);
        r
    }

    pub fn prove(&self, key: &Hash) -> Proof {
        let all = self.sorted();
        let mut slice = all.as_slice();
        let mut siblings = Vec::new();
        let mut depth = 0;
        loop {
            match slice {
                [] => {
                    return Proof {
                        siblings,
                        leaf: None,
                    }
                }
                [(k, v)] => {
                    return Proof {
                        siblings,
                        leaf: Some((*k, *v)),
                    }
                }
                _ => {
                    let s = slice.partition_point(|(k, _)| !bit(k, depth));
                    let (left, right) = slice.split_at(s);
                    if bit(key, depth) {
                        siblings.push(subtree(left, depth + 1));
                        slice = right;
                    } else {
                        siblings.push(subtree(right, depth + 1));
                        slice = left;
                    }
                    depth += 1;
                }
            }
        }
    }
}

/// Checks `proof` for `key` against `root`. `value_hash` is what the prover claims the
/// key maps to: `Some` for present, `None` for absent. Mirrors the client's check.
pub fn verify(root: &Hash, key: &Hash, value_hash: Option<&Hash>, proof: &Proof) -> bool {
    let depth = proof.siblings.len();
    if depth > 256 {
        return false;
    }
    let mut node = match (&proof.leaf, value_hash) {
        (Some((k, v)), Some(want)) if k == key && v == want => leaf_hash(k, v),
        (Some((k, v)), None) if k != key => {
            if (0..depth).any(|i| bit(k, i) != bit(key, i)) {
                return false;
            }
            leaf_hash(k, v)
        }
        (None, None) => EMPTY,
        _ => return false,
    };
    for i in (0..depth).rev() {
        node = if bit(key, i) {
            node_hash(&proof.siblings[i], &node)
        } else {
            node_hash(&node, &proof.siblings[i])
        };
    }
    &node == root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(i: u32) -> Hash {
        Sha256::digest(i.to_be_bytes()).into()
    }

    #[test]
    fn presence_and_absence_proofs_check_out() {
        let mut m = Map::default();
        assert_eq!(m.root(), EMPTY);
        assert!(verify(&EMPTY, &k(1), None, &m.prove(&k(1))));
        for i in 0..50 {
            m.set(k(i), k(1000 + i));
        }
        let root = m.root();
        for i in 0..50 {
            let p = m.prove(&k(i));
            assert!(verify(&root, &k(i), Some(&k(1000 + i)), &p));
            assert!(!verify(&root, &k(i), Some(&k(7)), &p));
            assert!(!verify(&root, &k(i), None, &p));
        }
        for i in 50..80 {
            let p = m.prove(&k(i));
            assert!(verify(&root, &k(i), None, &p), "{i}");
            assert!(!verify(&root, &k(i), Some(&k(1)), &p));
        }
    }

    #[test]
    fn a_changed_value_changes_the_root() {
        let mut m = Map::default();
        m.set(k(1), k(2));
        m.set(k(3), k(4));
        let before = m.root();
        let stale = m.prove(&k(1));
        m.set(k(1), k(5));
        let after = m.root();
        assert_ne!(before, after);
        assert!(!verify(&after, &k(1), Some(&k(2)), &stale));
    }
}
