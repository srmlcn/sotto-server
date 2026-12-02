//! Log entries, the rules that decide which ones are valid, and the account and
//! username state they add up to. Anyone replaying the log with these rules (a client,
//! or an independent auditor) arrives at the same state and the same map root.
//!
//! Byte layouts here are frozen formats shared with sotto-core's `sotto-kt` crate.

use std::collections::HashMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdKey};
use p256::ecdsa::signature::Verifier;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::merkle::Hash;

/// How long a username someone renamed away from stays reserved for them.
/// Spencer's decision (2026-12-02): 30 days.
pub const USERNAME_HOLD_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// How far a claim's signing time may be from when the server logs it.
pub const CLAIM_CLOCK_SKEW_MS: u64 = 10 * 60 * 1000;

pub const MIN_USERNAME: usize = 3;
pub const MAX_USERNAME: usize = 32;

/// Names nobody can claim, so nobody can pose as the service.
pub const RESERVED_USERNAMES: &[&str] = &[
    "admin",
    "administrator",
    "help",
    "mod",
    "moderator",
    "official",
    "root",
    "security",
    "sotto",
    "staff",
    "support",
    "system",
];

const CERT_CONTEXT: &[u8] = b"sotto/device-certificate/v1";
const CLAIM_CONTEXT: &[u8] = b"sotto/username-claim/v1";

pub fn base32(bytes: &[u8]) -> String {
    data_encoding::BASE32_NOPAD
        .encode(bytes)
        .to_ascii_lowercase()
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    data_encoding::BASE32_NOPAD
        .decode(s.trim().to_ascii_uppercase().as_bytes())
        .ok()
}

/// A device certificate exactly as `sotto-identity` serializes it: the account's root
/// key vouching for one device key. Keys and signature are lowercase base32.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Certificate {
    pub account_key: String,
    pub device_key: String,
    pub issued_at_ms: u64,
    pub signature: String,
}

/// A certificate's decoded parts, once its signature checks out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedCert {
    pub account: [u8; 32],
    pub device_key: Vec<u8>,
    pub hash: Hash,
}

impl Certificate {
    /// Decodes the certificate and checks the root key's signature on it.
    pub fn check(&self) -> Result<CheckedCert, Invalid> {
        let bad = || Invalid("the device certificate is malformed".into());
        let account: [u8; 32] = base32_decode(&self.account_key)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(bad)?;
        let device_key = base32_decode(&self.device_key).ok_or_else(bad)?;
        let sig = base32_decode(&self.signature).ok_or_else(bad)?;
        let len = u8::try_from(device_key.len()).map_err(|_| bad())?;
        let vk = EdKey::from_bytes(&account).map_err(|_| bad())?;
        let sig = EdSignature::from_slice(&sig).map_err(|_| bad())?;
        let mut msg = CERT_CONTEXT.to_vec();
        msg.extend_from_slice(&account);
        msg.push(len);
        msg.extend_from_slice(&device_key);
        msg.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        vk.verify_strict(&msg, &sig)
            .map_err(|_| Invalid("the device certificate's signature is invalid".into()))?;
        let mut h = Sha256::new();
        h.update(b"sotto/kt/cert/v1");
        h.update(account);
        h.update([len]);
        h.update(&device_key);
        h.update(self.issued_at_ms.to_be_bytes());
        h.update(sig.to_bytes());
        Ok(CheckedCert {
            account,
            device_key,
            hash: h.finalize().into(),
        })
    }
}

/// A device's signed request to give its account a username.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Claim {
    /// Account ID (lowercase base32 of the root key).
    pub account: String,
    pub username: String,
    /// The signing device's key, lowercase base32 (SEC1 compressed P-256).
    pub device_key: String,
    pub signed_at_ms: u64,
    /// DER ECDSA P-256 over [`claim_message`], standard base64.
    pub signature: String,
}

/// What a device signs to claim `username` for `account`.
pub fn claim_message(account: &[u8; 32], username: &str, signed_at_ms: u64) -> Vec<u8> {
    let mut m = CLAIM_CONTEXT.to_vec();
    m.extend_from_slice(account);
    m.push(u8::try_from(username.len()).unwrap_or(u8::MAX));
    m.extend_from_slice(username.as_bytes());
    m.extend_from_slice(&signed_at_ms.to_be_bytes());
    m
}

/// One log entry. Stored and hashed as the exact JSON bytes the server wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Entry {
    /// A device joined an account.
    Device {
        logged_at_ms: u64,
        certificate: Certificate,
    },
    /// An account took a username (and, on a rename, put its old one on hold).
    Username { logged_at_ms: u64, claim: Claim },
}

impl Entry {
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("entries serialize")
    }
}

/// Why an entry breaks the rules. The text is safe to show to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid(pub String);

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Checks a username's shape: 3 to 32 of `a-z 0-9 _ .`, not starting or ending with a
/// dot, no two dots in a row, and not reserved. Expects it already lowercased.
pub fn check_username(name: &str) -> Result<(), Invalid> {
    let n = name.chars().count();
    if !(MIN_USERNAME..=MAX_USERNAME).contains(&n) {
        return Err(Invalid(format!(
            "usernames are {MIN_USERNAME} to {MAX_USERNAME} characters"
        )));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.')
    {
        return Err(Invalid(
            "usernames use only lowercase letters, digits, _ and .".into(),
        ));
    }
    if name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return Err(Invalid(
            "a username can't start or end with a dot, or have two in a row".into(),
        ));
    }
    if RESERVED_USERNAMES.contains(&name) {
        return Err(Invalid("that username is reserved".into()));
    }
    Ok(())
}

/// An account as the log describes it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Account {
    pub username: Option<String>,
    /// Every device certificate, in log order.
    pub devices: Vec<(Certificate, CheckedCert)>,
    /// Signing time of the latest accepted claim; older claims can't be replayed.
    pub last_claim_ms: u64,
}

/// Who holds a username. `released_at_ms` is 0 while it's in use; after a rename it is
/// when the owner left it, and the name is held for them for [`USERNAME_HOLD_MS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameOwner {
    pub account: [u8; 32],
    pub released_at_ms: u64,
}

/// Map keys and values.
pub mod map_value {
    use super::*;

    pub fn account_key(account: &[u8; 32]) -> Hash {
        key(1, account)
    }

    pub fn name_key(username: &str) -> Hash {
        key(2, username.as_bytes())
    }

    fn key(kind: u8, id: &[u8]) -> Hash {
        let mut h = Sha256::new();
        h.update(b"sotto/kt/map-key/v1");
        h.update([kind]);
        h.update(id);
        h.finalize().into()
    }

    pub fn account_hash(username: Option<&str>, device_hashes: &[Hash]) -> Hash {
        let mut h = Sha256::new();
        h.update(b"sotto/kt/account/v1");
        match username {
            Some(u) => {
                h.update([1u8, u8::try_from(u.len()).unwrap_or(u8::MAX)]);
                h.update(u.as_bytes());
            }
            None => h.update([0u8]),
        }
        h.update(
            u32::try_from(device_hashes.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for d in device_hashes {
            h.update(d);
        }
        h.finalize().into()
    }

    pub fn name_hash(owner: &NameOwner) -> Hash {
        let mut h = Sha256::new();
        h.update(b"sotto/kt/name/v1");
        h.update(owner.account);
        h.update(owner.released_at_ms.to_be_bytes());
        h.finalize().into()
    }
}

/// Everything the log says so far.
#[derive(Debug, Clone, Default)]
pub struct State {
    pub accounts: HashMap<[u8; 32], Account>,
    pub names: HashMap<String, NameOwner>,
}

/// A checked entry, ready to apply.
#[derive(Debug, Clone)]
pub enum Change {
    Device {
        certificate: Certificate,
        checked: CheckedCert,
    },
    Username {
        account: [u8; 32],
        username: String,
        old: Option<String>,
        signed_at_ms: u64,
        logged_at_ms: u64,
    },
}

/// Map entries a change touches, with their new value hashes.
pub type MapUpdates = Vec<(Hash, Hash)>;

impl State {
    /// Checks `entry` against the rules without changing anything.
    pub fn check(&self, entry: &Entry) -> Result<Change, Invalid> {
        match entry {
            Entry::Device { certificate, .. } => {
                let checked = certificate.check()?;
                if self
                    .accounts
                    .get(&checked.account)
                    .is_some_and(|a| a.devices.iter().any(|(_, c)| c.hash == checked.hash))
                {
                    return Err(Invalid("that device is already in the log".into()));
                }
                Ok(Change::Device {
                    certificate: certificate.clone(),
                    checked,
                })
            }
            Entry::Username {
                logged_at_ms,
                claim,
            } => self.check_claim(claim, *logged_at_ms),
        }
    }

    fn check_claim(&self, claim: &Claim, logged_at_ms: u64) -> Result<Change, Invalid> {
        // Keys in a claim are spelled exactly as clients print them, so an auditor
        // comparing them as text agrees with this check.
        let canonical = |s: &str, b: &[u8]| {
            data_encoding::BASE32_NOPAD
                .encode(b)
                .eq_ignore_ascii_case(s)
                && !s.bytes().any(|c| c.is_ascii_uppercase())
        };
        let account: [u8; 32] = base32_decode(&claim.account)
            .filter(|b| canonical(&claim.account, b))
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Invalid("account is not an account ID".into()))?;
        check_username(&claim.username)?;
        let acct = self
            .accounts
            .get(&account)
            .ok_or_else(|| Invalid("that account has no device in the log yet".into()))?;
        let device = base32_decode(&claim.device_key)
            .filter(|b| canonical(&claim.device_key, b))
            .ok_or_else(|| Invalid("deviceKey is not a lowercase base32 device key".into()))?;
        if !acct.devices.iter().any(|(_, c)| c.device_key == device) {
            return Err(Invalid(
                "the signing device isn't one of this account's devices".into(),
            ));
        }
        let sig = STANDARD
            .decode(&claim.signature)
            .ok()
            .and_then(|s| p256::ecdsa::Signature::from_der(&s).ok())
            .ok_or_else(|| Invalid("the claim's signature is malformed".into()))?;
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&device)
            .map_err(|_| Invalid("deviceKey is not a P-256 key".into()))?;
        vk.verify(
            &claim_message(&account, &claim.username, claim.signed_at_ms),
            &sig,
        )
        .map_err(|_| Invalid("the claim's signature is invalid".into()))?;
        if claim.signed_at_ms <= acct.last_claim_ms {
            return Err(Invalid(
                "this claim is older than the account's last one".into(),
            ));
        }
        if claim.signed_at_ms.abs_diff(logged_at_ms) > CLAIM_CLOCK_SKEW_MS {
            return Err(Invalid(
                "the claim's time is too far from the server's; check your clock".into(),
            ));
        }
        if acct.username.as_deref() == Some(claim.username.as_str()) {
            return Err(Invalid("that's already your username".into()));
        }
        if let Some(owner) = self.names.get(&claim.username) {
            let free = owner.account == account
                || (owner.released_at_ms != 0
                    && logged_at_ms >= owner.released_at_ms.saturating_add(USERNAME_HOLD_MS));
            if !free {
                return Err(Invalid("that username is taken".into()));
            }
        }
        Ok(Change::Username {
            account,
            username: claim.username.clone(),
            old: acct.username.clone(),
            signed_at_ms: claim.signed_at_ms,
            logged_at_ms,
        })
    }

    /// Applies a checked change and returns the map entries it changes.
    pub fn apply(&mut self, change: Change) -> MapUpdates {
        match change {
            Change::Device {
                certificate,
                checked,
            } => {
                let account = checked.account;
                let a = self.accounts.entry(account).or_default();
                a.devices.push((certificate, checked));
                vec![self.account_update(&account)]
            }
            Change::Username {
                account,
                username,
                old,
                signed_at_ms,
                logged_at_ms,
            } => {
                let mut out = Vec::new();
                if let Some(old) = old {
                    let owner = NameOwner {
                        account,
                        released_at_ms: logged_at_ms,
                    };
                    self.names.insert(old.clone(), owner);
                    out.push((map_value::name_key(&old), map_value::name_hash(&owner)));
                }
                let owner = NameOwner {
                    account,
                    released_at_ms: 0,
                };
                self.names.insert(username.clone(), owner);
                out.push((map_value::name_key(&username), map_value::name_hash(&owner)));
                let a = self.accounts.entry(account).or_default();
                a.username = Some(username);
                a.last_claim_ms = signed_at_ms;
                out.push(self.account_update(&account));
                out
            }
        }
    }

    fn account_update(&self, account: &[u8; 32]) -> (Hash, Hash) {
        let a = &self.accounts[account];
        let hashes: Vec<Hash> = a.devices.iter().map(|(_, c)| c.hash).collect();
        (
            map_value::account_key(account),
            map_value::account_hash(a.username.as_deref(), &hashes),
        )
    }
}
