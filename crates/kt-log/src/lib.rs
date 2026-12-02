//! `sotto-kt-log`: the key transparency log.
//!
//! Every device certificate and every username claim is appended to a public,
//! append-only Merkle log. After each append the server signs a tree head that commits
//! to two roots: the log's (every entry, in order) and a map's (each account's current
//! username and devices, and each username's current owner). Clients:
//!
//! - look keys and usernames up with a proof against the signed map root, so the server
//!   can't hand one person a different answer than the log says;
//! - check that every head they see extends the last one (a consistency proof), so the
//!   log can't be rewritten under them;
//! - compare heads with the people they talk to, so the server can't show two people
//!   two different logs;
//! - watch their own account, so a device or username change they didn't make is seen.
//!
//! Anyone can replay the entries with the rules in [`entry`] and check the roots: that
//! is what independent auditors do.
//!
//! The log is the one piece of server state that must outlive a restart (a log that
//! starts over looks like a rewritten history to every client), so the binary keeps it
//! in an append-only file. Signature checks only; nothing here can decrypt.

pub mod entry;
pub mod map;
pub mod merkle;
pub mod wire;

use std::io::{Read, Write};
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};

pub use entry::{check_username, Certificate, Claim, Entry, Invalid, USERNAME_HOLD_MS};
use entry::{map_value, Change, NameOwner, State};
use map::Map;
use merkle::Hash;

const HEAD_CONTEXT: &[u8] = b"sotto/kt/tree-head/v1";

/// Most entries one `entries` call returns.
pub const MAX_ENTRIES_PER_CALL: usize = 1000;

/// What the log key signs for a tree head.
pub fn head_message(
    tree_size: u64,
    log_root: &Hash,
    map_root: &Hash,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut m = HEAD_CONTEXT.to_vec();
    m.extend_from_slice(&tree_size.to_be_bytes());
    m.extend_from_slice(log_root);
    m.extend_from_slice(map_root);
    m.extend_from_slice(&timestamp_ms.to_be_bytes());
    m
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn b64(h: &[u8]) -> String {
    STANDARD.encode(h)
}

/// The log, its derived state, and the key that signs its heads.
pub struct KtLog {
    entries: Vec<Vec<u8>>,
    leaves: Vec<Hash>,
    state: State,
    map: Map,
    key: SigningKey,
    head: wire::SignedHead,
    file: Option<LogFile>,
}

/// The open log file: locked against other writers for as long as it's open.
struct LogFile {
    file: std::fs::File,
    /// Bytes known to be on disk, all whole lines.
    committed: u64,
    /// Set when a failed write couldn't be undone: the file's end is unknown, so
    /// nothing more is appended until the server restarts and replays it.
    stuck: bool,
}

impl std::fmt::Debug for KtLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KtLog")
            .field("size", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl KtLog {
    /// An empty log kept in memory only. For tests.
    pub fn in_memory(key: SigningKey) -> Self {
        let mut log = Self {
            entries: Vec::new(),
            leaves: Vec::new(),
            state: State::default(),
            map: Map::default(),
            head: wire::SignedHead {
                tree_size: 0,
                log_root: String::new(),
                map_root: String::new(),
                timestamp_ms: 0,
                signature: String::new(),
            },
            key,
            file: None,
        };
        log.sign_head();
        log
    }

    /// Opens the log file at `path` (creating it if missing), replays it and appends to
    /// it from then on. Refuses a file holding an entry that breaks the rules, and a
    /// file another process has open: two writers would sign two different histories.
    pub fn open(path: &Path, key: SigningKey) -> Result<Self, String> {
        let shown = path.display();
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)
            .map_err(|e| format!("can't open {shown}: {e}"))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(format!("{shown} is in use by another server"))
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(format!("can't lock {shown}: {e}")),
        }
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|e| format!("can't read {shown}: {e}"))?;
        let mut log = Self::in_memory(key);
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: Entry =
                serde_json::from_str(line).map_err(|e| format!("{shown} line {}: {e}", i + 1))?;
            let change = log
                .state
                .check(&entry)
                .map_err(|e| format!("{shown} line {}: {e}", i + 1))?;
            log.push(line.as_bytes().to_vec(), change);
        }
        // A last line with no newline (an entry whose write was cut short after its
        // JSON was complete) gets one, so the next entry starts on its own line.
        if !text.is_empty() && !text.ends_with('\n') {
            file.write_all(b"\n")
                .and_then(|()| file.sync_data())
                .map_err(|e| format!("can't repair {shown}: {e}"))?;
        }
        let committed = file
            .metadata()
            .map_err(|e| format!("can't read {shown}: {e}"))?
            .len();
        log.sign_head();
        log.file = Some(LogFile {
            file,
            committed,
            stuck: false,
        });
        Ok(log)
    }

    pub fn size(&self) -> u64 {
        self.entries.len() as u64
    }

    /// The Ed25519 key clients check tree heads against, standard base64.
    pub fn public_key(&self) -> String {
        b64(self.key.verifying_key().as_bytes())
    }

    pub fn head(&self) -> &wire::SignedHead {
        &self.head
    }

    fn sign_head(&mut self) {
        let log_root = merkle::root(&self.leaves);
        let map_root = self.map.root();
        let ts = now_ms().max(self.head.timestamp_ms);
        let sig = self
            .key
            .sign(&head_message(self.size(), &log_root, &map_root, ts));
        self.head = wire::SignedHead {
            tree_size: self.size(),
            log_root: b64(&log_root),
            map_root: b64(&map_root),
            timestamp_ms: ts,
            signature: b64(&sig.to_bytes()),
        };
    }

    fn push(&mut self, bytes: Vec<u8>, change: Change) {
        self.leaves.push(merkle::leaf_hash(&bytes));
        self.entries.push(bytes);
        for (k, v) in self.state.apply(change) {
            self.map.set(k, v);
        }
    }

    /// Writes the entry to the file (if any) before it takes effect, then signs a head.
    fn append(&mut self, entry: &Entry, change: Change) -> Result<(), Invalid> {
        let bytes = entry.encode();
        if let Some(f) = self.file.as_mut() {
            let unsaved = || Invalid("the key log couldn't be saved".into());
            if f.stuck {
                return Err(unsaved());
            }
            let mut line = bytes.clone();
            line.push(b'\n');
            if f.file
                .write_all(&line)
                .and_then(|()| f.file.sync_data())
                .is_err()
            {
                // Cut off whatever part of the line made it, so the file stays the
                // log as served. If even that fails, stop appending.
                f.stuck = f
                    .file
                    .set_len(f.committed)
                    .and_then(|()| f.file.sync_data())
                    .is_err();
                return Err(unsaved());
            }
            f.committed += line.len() as u64;
        }
        self.push(bytes, change);
        self.sign_head();
        Ok(())
    }

    /// Logs a device certificate. Returns false if the log already has it.
    pub fn add_device(&mut self, certificate: &Certificate) -> Result<bool, Invalid> {
        let checked = certificate.check()?;
        if self
            .state
            .accounts
            .get(&checked.account)
            .is_some_and(|a| a.devices.iter().any(|(_, c)| c.hash == checked.hash))
        {
            return Ok(false);
        }
        let entry = Entry::Device {
            logged_at_ms: now_ms(),
            certificate: certificate.clone(),
        };
        let change = self.state.check(&entry)?;
        self.append(&entry, change)?;
        Ok(true)
    }

    /// Logs a username claim if it follows the rules.
    pub fn claim(&mut self, claim: Claim) -> Result<(), Invalid> {
        let entry = Entry::Username {
            logged_at_ms: now_ms(),
            claim,
        };
        let change = self.state.check(&entry)?;
        self.append(&entry, change)
    }

    /// Appends an entry without checking the rules: what a malicious operator could do.
    /// Only for tests that play one; clients and auditors must catch the result.
    #[doc(hidden)]
    pub fn append_unchecked(&mut self, entry: Entry) {
        let change = match &entry {
            Entry::Device { certificate, .. } => match certificate.check() {
                Ok(checked) => Change::Device {
                    certificate: certificate.clone(),
                    checked,
                },
                Err(_) => return,
            },
            Entry::Username {
                logged_at_ms,
                claim,
            } => {
                let Some(account) =
                    entry::base32_decode(&claim.account).and_then(|b| b.try_into().ok())
                else {
                    return;
                };
                Change::Username {
                    account,
                    username: claim.username.clone(),
                    old: self
                        .state
                        .accounts
                        .get(&account)
                        .and_then(|a| a.username.clone()),
                    signed_at_ms: claim.signed_at_ms,
                    logged_at_ms: *logged_at_ms,
                }
            }
        };
        let _ = self.append(&entry, change);
    }

    /// The head, the log key, and a consistency proof from `since`.
    pub fn view(&self, since: u64) -> wire::View {
        let proof = usize::try_from(since)
            .map(|m| merkle::consistency(m, &self.leaves))
            .unwrap_or_default();
        wire::View {
            log_key: self.public_key(),
            head: self.head.clone(),
            consistency: proof.iter().map(|h| b64(h)).collect(),
        }
    }

    fn map_proof(&self, key: &Hash) -> wire::MapProof {
        let p = self.map.prove(key);
        wire::MapProof {
            siblings: p.siblings.iter().map(|h| b64(h)).collect(),
            leaf: p.leaf.map(|(k, v)| wire::ProofLeaf {
                key: b64(&k),
                value_hash: b64(&v),
            }),
        }
    }

    pub fn lookup_account(&self, account: &[u8; 32]) -> wire::AccountProof {
        wire::AccountProof {
            account: entry::base32(account),
            record: self
                .state
                .accounts
                .get(account)
                .map(|a| wire::AccountRecord {
                    username: a.username.clone(),
                    devices: a.devices.iter().map(|(c, _)| c.clone()).collect(),
                }),
            proof: self.map_proof(&map_value::account_key(account)),
        }
    }

    pub fn lookup_name(&self, username: &str) -> wire::NameProof {
        wire::NameProof {
            username: username.to_owned(),
            record: self
                .state
                .names
                .get(username)
                .map(|o: &NameOwner| wire::NameRecord {
                    account: entry::base32(&o.account),
                    released_at_ms: o.released_at_ms,
                }),
            proof: self.map_proof(&map_value::name_key(username)),
        }
    }

    /// Answers a lookup by username (with its owner's account, if the name is in use),
    /// by account ID, or by both (each proved at the same head, so a client can tell a
    /// rename from a name given away).
    pub fn lookup(&self, req: &wire::Lookup) -> Result<wire::LookupResult, Invalid> {
        let view = self.view(req.since);
        let account = match &req.account {
            Some(acct) => Some(
                entry::base32_decode(acct)
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .ok_or_else(|| Invalid("that isn't an account ID".into()))?,
            ),
            None => None,
        };
        if let Some(name) = &req.username {
            let name = name.trim().trim_start_matches('@').to_lowercase();
            if name.is_empty() || name.len() > entry::MAX_USERNAME {
                return Err(Invalid("that isn't a username".into()));
            }
            let np = self.lookup_name(&name);
            let account = match account {
                Some(a) => Some(self.lookup_account(&a)),
                None => self
                    .state
                    .names
                    .get(&name)
                    .filter(|o| o.released_at_ms == 0)
                    .map(|o| self.lookup_account(&o.account)),
            };
            return Ok(wire::LookupResult {
                view,
                name: Some(np),
                account,
            });
        }
        if let Some(key) = account {
            return Ok(wire::LookupResult {
                view,
                name: None,
                account: Some(self.lookup_account(&key)),
            });
        }
        Err(Invalid("give a username or an account".into()))
    }

    /// Consistency proof between two sizes this log has had.
    pub fn consistency(&self, from: u64, to: u64) -> Result<Vec<String>, Invalid> {
        let (Ok(m), Ok(n)) = (usize::try_from(from), usize::try_from(to)) else {
            return Err(Invalid("sizes out of range".into()));
        };
        if m > n || n > self.leaves.len() {
            return Err(Invalid("sizes out of range".into()));
        }
        Ok(merkle::consistency(m, &self.leaves[..n])
            .iter()
            .map(|h| b64(h))
            .collect())
    }

    /// Up to [`MAX_ENTRIES_PER_CALL`] raw entries starting at `start`.
    pub fn entries(&self, start: u64, count: u64) -> Vec<String> {
        let start = usize::try_from(start).unwrap_or(usize::MAX);
        let count = usize::try_from(count)
            .unwrap_or(usize::MAX)
            .min(MAX_ENTRIES_PER_CALL);
        self.entries
            .iter()
            .skip(start)
            .take(count)
            .map(|e| b64(e))
            .collect()
    }
}

/// Loads the log's signing key from `path`, or creates and saves one. The key file is
/// secret; losing it means clients see a new log key and warn.
pub fn load_or_create_key(path: &Path) -> Result<SigningKey, String> {
    match std::fs::read_to_string(path) {
        Ok(s) => {
            let seed: [u8; 32] = STANDARD
                .decode(s.trim())
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| format!("{} is not a key log signing key", path.display()))?;
            Ok(SigningKey::from_bytes(&seed))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = generate_key()?;
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            }
            write_private(
                path,
                format!("{}\n", STANDARD.encode(key.to_bytes())).as_bytes(),
            )
            .map_err(|e| format!("can't save {}: {e}", path.display()))?;
            Ok(key)
        }
        Err(e) => Err(format!("can't read {}: {e}", path.display())),
    }
}

pub fn generate_key() -> Result<SigningKey, String> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| e.to_string())?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Creates `path` readable by its owner only, refusing to overwrite.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(test)]
mod tests;
