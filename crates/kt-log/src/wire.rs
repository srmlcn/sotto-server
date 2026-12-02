//! JSON bodies of the key transparency API. Hashes and signatures are standard base64.
//! Clients mirror these in sotto-core.

use serde::{Deserialize, Serialize};

pub use crate::entry::{Certificate, Claim};

/// A tree head the log signed: its size, the log's Merkle root and the map root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedHead {
    pub tree_size: u64,
    pub log_root: String,
    pub map_root: String,
    pub timestamp_ms: u64,
    /// Ed25519 by the log key over [`crate::head_message`].
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofLeaf {
    pub key: String,
    pub value_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MapProof {
    /// From just under the root downwards.
    pub siblings: Vec<String>,
    /// Where the path ends: the key's own leaf, another key's leaf, or nothing.
    pub leaf: Option<ProofLeaf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountRecord {
    pub username: Option<String>,
    /// Every device certificate the log holds for the account, in log order.
    pub devices: Vec<Certificate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountProof {
    pub account: String,
    /// `None`: the log has never seen this account.
    pub record: Option<AccountRecord>,
    pub proof: MapProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NameRecord {
    pub account: String,
    /// 0 while in use; otherwise when its owner renamed away from it.
    pub released_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NameProof {
    pub username: String,
    /// `None`: nobody has ever had this username.
    pub record: Option<NameRecord>,
    pub proof: MapProof,
}

/// The current head, the log's public key, and a proof that the head extends the
/// tree size the client asked about (`since`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    /// Ed25519 public key that signs tree heads, standard base64.
    pub log_key: String,
    pub head: SignedHead,
    /// Consistency proof from `since` to `head.tree_size`; empty when `since` is 0, the
    /// current size, or (a client error, or a rolled-back log) larger.
    pub consistency: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Lookup {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// The tree size the client last verified.
    #[serde(default)]
    pub since: u64,
}

/// The answer to a lookup or claim: proofs against `view.head`'s map root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LookupResult {
    #[serde(flatten)]
    pub view: View,
    /// Present for a username lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<NameProof>,
    /// The account asked about, or the one the username belongs to (if it is in use).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<AccountProof>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimRequest {
    pub claim: Claim,
    #[serde(default)]
    pub since: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Consistency {
    pub proof: Vec<String>,
}

/// Raw log entries, standard base64 of the exact bytes that were hashed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entries {
    pub entries: Vec<String>,
}
