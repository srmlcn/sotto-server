//! In-memory state: challenges, sessions, mailboxes, delivery-token verifiers, group
//! epochs and the key-package directory.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tokio::sync::Notify;

use crate::now_ms;

/// How long a challenge may be answered.
const CHALLENGE_TTL: Duration = Duration::from_secs(60);

/// Friend-request limits count over this window.
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// Commits remembered per group. Members more than this many epochs behind can't be
/// caught up anyway.
const EPOCHS_KEPT: usize = 256;

/// How long a group's epoch key is kept after its last commit. A group quiet for longer
/// starts over: its next commit sets a new one.
const EPOCH_KEY_TTL_MS: u64 = 400 * DAY_MS;

/// How many payloads the server accepted on each path. A friend request is the only
/// send that comes from a signed-in device; everything else arrives sealed, with
/// nothing that says who sent it. Tests read these to check that group traffic never
/// took the signed-in path.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Payloads sent as friend requests (sender signed in).
    pub requests: u64,
    /// Payloads sent sealed (sender unknown).
    pub sealed: u64,
}

/// A sealed payload, checked and ready to queue.
#[derive(Debug, Clone)]
pub struct SealedItem {
    pub to: String,
    /// SHA-256 of the recipient's delivery token, as presented by the sender.
    pub token_hash: [u8; 32],
    pub payload: Vec<u8>,
}

/// A commit in a sealed send: which group and epoch it claims, and its proof that the
/// sender is in the group at that epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitClaim {
    pub group: Vec<u8>,
    pub epoch: u64,
    /// SHA-256 of the commit.
    pub hash: [u8; 32],
    /// The epoch's key (a secret every member at `epoch` can derive from MLS and nobody
    /// else can; the server holds only its hash, from the commit before), and the
    /// SHA-256 of the next epoch's key, which this commit's members will know. Needed
    /// to claim an epoch, not to resend the commit that already won it.
    pub keys: Option<(Vec<u8>, [u8; 32])>,
}

/// What happened to a sealed send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealedOutcome {
    /// Queued for everyone except `rejected`: mailboxes whose token didn't match, that
    /// have no token, or that are full.
    Delivered {
        accepted: usize,
        rejected: Vec<String>,
        /// The send held a commit and it now holds its epoch (newly, or resent): at
        /// least one member's mailbox has it. A device can be in `rejected` even then
        /// (its Welcome didn't fit), so this is what says whether the change happened.
        committed: bool,
    },
    /// Another commit for this group's epoch got here first. Nothing was queued.
    Conflict,
    /// The commit didn't prove its sender is in the group now (a wrong epoch key, or
    /// an epoch the group hasn't reached). Nothing was queued.
    NotMember,
}

/// Why a friend request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestRefused {
    /// This device has sent its daily share.
    Sender,
    /// The recipient has had its daily share.
    Recipient,
    /// A device that isn't in the directory, or devices of more than one account: a
    /// request reaches one person.
    NotOnePerson,
    /// A recipient's mailbox is full.
    Full,
}

/// Limits for friend requests.
#[derive(Debug, Clone, Copy)]
pub struct RequestLimits {
    pub per_sender: usize,
    pub per_recipient: usize,
    pub max_queued: usize,
}

#[derive(Debug, Default)]
struct GroupEpochs {
    /// Epoch -> the commit that moved the group past it.
    committed: BTreeMap<u64, Winner>,
    /// Every epoch up to and including this one is settled, even if forgotten.
    settled_through: Option<u64>,
    last_ms: u64,
}

#[derive(Debug)]
struct EpochKey {
    epoch: u64,
    verifier: [u8; 32],
    last_ms: u64,
    /// The last few winning commits (epoch, hash), so one can still be resent to
    /// members it missed after `epochs` has forgotten the group.
    recent: VecDeque<(u64, [u8; 32])>,
}

/// Winning commits kept with a group's epoch key.
const RECENT_WINNERS: usize = 16;

#[derive(Debug)]
struct Winner {
    hash: [u8; 32],
    /// (device, SHA-256 of payload) already queued for this commit, so resending it
    /// after a lost answer doesn't deliver twice.
    queued: HashSet<(String, [u8; 32])>,
}

/// One queued ciphertext. Deliberately has no sender field.
#[derive(Debug, Clone)]
pub struct Queued {
    pub id: u64,
    pub payload: Vec<u8>,
    pub received_at_ms: u64,
}

#[derive(Debug, Default)]
struct Mailbox {
    messages: VecDeque<Queued>,
    notify: Arc<Notify>,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub device_id: String,
    expires: Instant,
}

#[derive(Debug, Default)]
struct Inner {
    challenges: HashMap<Vec<u8>, Instant>,
    sessions: HashMap<String, Session>,
    mailboxes: HashMap<String, Mailbox>,
    /// account ID -> device ID -> one-time key packages (TLS-encoded, opaque here).
    key_packages: HashMap<String, HashMap<String, VecDeque<Vec<u8>>>>,
    /// SHA-256 of every key package ever accepted, so a replayed upload can't make one
    /// claimable twice.
    seen_key_packages: HashSet<[u8; 32]>,
    next_id: u64,
    /// device ID -> SHA-256 of its delivery token. Holding the token is what lets a
    /// sealed sender reach that mailbox.
    verifiers: HashMap<String, [u8; 32]>,
    /// group ID -> the commits accepted for it, by epoch.
    epochs: HashMap<Vec<u8>, GroupEpochs>,
    /// group ID -> the epoch it's at and the hash of that epoch's key: only someone who
    /// is in the group now can commit to it. Kept longer than `epochs`.
    keys: HashMap<Vec<u8>, EpochKey>,
    /// device ID -> when it sent friend requests, oldest first.
    requests_sent: HashMap<String, VecDeque<u64>>,
    /// account ID -> when friend requests reached it, oldest first.
    requests_received: HashMap<String, VecDeque<u64>>,
    stats: Stats,
}

/// All server state. Cheap operations under one lock; nothing here does I/O.
#[derive(Debug, Default)]
pub struct Store {
    inner: Mutex<Inner>,
}

/// What `/debug` shows: everything queued, exactly as stored.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub mailboxes: Vec<(String, Vec<Queued>)>,
    pub key_packages: Vec<(String, String, Vec<Vec<u8>>)>,
}

impl Inner {
    fn enqueue(&mut self, device_id: &str, payload: Vec<u8>) {
        self.next_id += 1;
        let id = self.next_id;
        let mailbox = self.mailboxes.entry(device_id.to_owned()).or_default();
        mailbox.messages.push_back(Queued {
            id,
            payload,
            received_at_ms: now_ms(),
        });
        mailbox.notify.notify_waiters();
    }
}

impl Store {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic while holding the lock leaves plain data behind; keep serving.
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn add_challenge(&self, challenge: Vec<u8>) {
        self.lock()
            .challenges
            .insert(challenge, Instant::now() + CHALLENGE_TTL);
    }

    /// Consumes a challenge. Each one works once.
    pub fn take_challenge(&self, challenge: &[u8]) -> bool {
        self.lock()
            .challenges
            .remove(challenge)
            .is_some_and(|exp| exp > Instant::now())
    }

    pub fn add_session(&self, token: String, device_id: String, ttl: Duration) {
        self.lock().sessions.insert(
            token,
            Session {
                device_id,
                expires: Instant::now() + ttl,
            },
        );
    }

    pub fn session(&self, token: &str) -> Option<Session> {
        let mut inner = self.lock();
        match inner.sessions.get(token) {
            Some(s) if s.expires > Instant::now() => Some(s.clone()),
            Some(_) => {
                inner.sessions.remove(token);
                None
            }
            None => None,
        }
    }

    /// Queues `payload` for `device_id` and wakes any fetch waiting on that mailbox.
    pub fn enqueue(&self, device_id: &str, payload: Vec<u8>) {
        self.lock().enqueue(device_id, payload);
    }

    pub fn stats(&self) -> Stats {
        self.lock().stats
    }

    /// Sets the SHA-256 of a device's delivery token, replacing any earlier one.
    pub fn set_verifier(&self, device_id: &str, verifier: [u8; 32]) {
        self.lock().verifiers.insert(device_id.to_owned(), verifier);
    }

    /// Queues a sealed send. If it carries a commit, the commit is accepted only if it
    /// proves its sender is in the group at its epoch (once the server knows the group)
    /// and no other commit for that epoch was: all or nothing, under one lock, so every
    /// member sees the same commit win. Resending the commit that won is accepted
    /// again, so a sender whose answer got lost can retry.
    pub fn deliver_sealed(
        &self,
        commit: Option<CommitClaim>,
        items: Vec<SealedItem>,
        max_queued: usize,
    ) -> SealedOutcome {
        let mut inner = self.lock();
        let inner = &mut *inner;
        let now = now_ms();
        // The commit goes into mailboxes before anything else in the send, so if it
        // claims its epoch, it's in at least one of them.
        let hash = commit.as_ref().map(|c| c.hash);
        let is_commit = |i: &SealedItem| {
            hash.is_some_and(|h| <[u8; 32]>::from(Sha256::digest(&i.payload)) == h)
        };
        let mut items = items;
        items.sort_by_key(|i| !is_commit(i));
        let ok: Vec<bool> = items
            .iter()
            .map(|i| {
                inner.verifiers.get(&i.to) == Some(&i.token_hash)
                    && inner
                        .mailboxes
                        .get(&i.to)
                        .is_none_or(|m| m.messages.len() < max_queued)
            })
            .collect();
        let mut winner = None;
        // A commit claims its epoch only if the commit itself reaches someone. If it
        // can't, nothing in the send is queued (not even its Welcome, for a change that
        // won't happen).
        // A resend of the commit that already won holds its epoch whatever happens to
        // this send (its answer may have been lost after it filled the last mailbox).
        let already_won = commit.as_ref().is_some_and(|c| {
            inner
                .epochs
                .get(&c.group)
                .and_then(|g| g.committed.get(&c.epoch))
                .is_some_and(|w| w.hash == c.hash)
                || inner
                    .keys
                    .get(&c.group)
                    .is_some_and(|k| k.recent.contains(&(c.epoch, c.hash)))
        });
        let commit_reaches = commit.is_none()
            || already_won
            || items.iter().zip(&ok).any(|(i, ok)| *ok && is_commit(i));
        if !commit_reaches {
            let mut rejected: Vec<String> = Vec::new();
            for i in items {
                if !rejected.contains(&i.to) {
                    rejected.push(i.to);
                }
            }
            return SealedOutcome::Delivered {
                accepted: 0,
                rejected,
                committed: false,
            };
        }
        if let Some(CommitClaim {
            group,
            epoch,
            hash,
            keys,
        }) = commit
        {
            let g = inner.epochs.entry(group.clone()).or_default();
            if g.settled_through.is_some_and(|e| epoch <= e) {
                return SealedOutcome::Conflict;
            }
            match g.committed.get(&epoch) {
                Some(w) if w.hash != hash => return SealedOutcome::Conflict,
                Some(_) => {}
                // It reaches someone (checked above), so it claims the epoch.
                // A winner from before the group went quiet, resent: it already
                // holds its epoch.
                None if inner
                    .keys
                    .get(&group)
                    .is_some_and(|k| k.recent.contains(&(epoch, hash))) =>
                {
                    g.committed.insert(
                        epoch,
                        Winner {
                            hash,
                            queued: HashSet::new(),
                        },
                    );
                }
                None => {
                    // Only someone in the group at this epoch knows its key, so a
                    // former member can't claim the group's next change.
                    let Some((key, next)) = keys else {
                        return SealedOutcome::NotMember;
                    };
                    match inner.keys.get(&group) {
                        Some(k) if k.epoch > epoch => return SealedOutcome::Conflict,
                        Some(k) if k.epoch < epoch => return SealedOutcome::NotMember,
                        Some(k) if <[u8; 32]>::from(Sha256::digest(&key)) != k.verifier => {
                            return SealedOutcome::NotMember
                        }
                        // The first commit the server sees for a group sets its key.
                        _ => {}
                    }
                    let mut recent = inner
                        .keys
                        .remove(&group)
                        .map(|k| k.recent)
                        .unwrap_or_default();
                    recent.push_back((epoch, hash));
                    while recent.len() > RECENT_WINNERS {
                        recent.pop_front();
                    }
                    inner.keys.insert(
                        group.clone(),
                        EpochKey {
                            epoch: epoch.saturating_add(1),
                            verifier: next,
                            last_ms: now,
                            recent,
                        },
                    );
                    g.committed.insert(
                        epoch,
                        Winner {
                            hash,
                            queued: HashSet::new(),
                        },
                    );
                    while g.committed.len() > EPOCHS_KEPT {
                        if let Some((e, _)) = g.committed.pop_first() {
                            g.settled_through = Some(e);
                        }
                    }
                }
            }
            g.last_ms = now;
            winner = Some((group, epoch));
        }
        let mut accepted = 0;
        let mut rejected = Vec::new();
        for (item, token_ok) in items.into_iter().zip(ok) {
            let full = inner
                .mailboxes
                .get(&item.to)
                .is_some_and(|m| m.messages.len() >= max_queued);
            if !token_ok || full {
                if !rejected.contains(&item.to) {
                    rejected.push(item.to);
                }
                continue;
            }
            if let Some(w) = winner
                .as_ref()
                .and_then(|(g, e)| inner.epochs.get_mut(g).and_then(|g| g.committed.get_mut(e)))
            {
                let key = (item.to.clone(), Sha256::digest(&item.payload).into());
                if !w.queued.insert(key) {
                    // Already queued by an earlier try of this same commit.
                    accepted += 1;
                    continue;
                }
            }
            inner.enqueue(&item.to, item.payload);
            inner.stats.sealed += 1;
            accepted += 1;
        }
        SealedOutcome::Delivered {
            accepted,
            rejected,
            committed: winner.is_some(),
        }
    }

    /// The account a device belongs to, from the key-package directory (whose uploads
    /// are checked against the device certificate).
    fn account_of(inner: &Inner, device_id: &str) -> Option<String> {
        inner
            .key_packages
            .iter()
            .find(|(_, devices)| devices.contains_key(device_id))
            .map(|(account, _)| account.clone())
    }

    /// Queues a friend request from `sender` if it reaches devices of exactly one
    /// account, neither side has used up its daily share, and no mailbox is full. Each
    /// call is one request, however many devices it reaches.
    pub fn send_request(
        &self,
        sender: &str,
        items: Vec<(String, Vec<u8>)>,
        limits: RequestLimits,
    ) -> Result<usize, RequestRefused> {
        let mut inner = self.lock();
        let cutoff = now_ms().saturating_sub(DAY_MS);
        let recent = |log: Option<&VecDeque<u64>>| {
            log.map_or(0, |l| l.iter().filter(|t| **t > cutoff).count())
        };
        let mut account = None;
        for (to, _) in &items {
            let a = Self::account_of(&inner, to).ok_or(RequestRefused::NotOnePerson)?;
            if account.get_or_insert_with(|| a.clone()) != &a {
                return Err(RequestRefused::NotOnePerson);
            }
        }
        let account = account.ok_or(RequestRefused::NotOnePerson)?;
        if recent(inner.requests_sent.get(sender)) >= limits.per_sender {
            return Err(RequestRefused::Sender);
        }
        if recent(inner.requests_received.get(&account)) >= limits.per_recipient {
            return Err(RequestRefused::Recipient);
        }
        let mut per_device: HashMap<&str, usize> = HashMap::new();
        for (to, _) in &items {
            *per_device.entry(to).or_default() += 1;
        }
        if per_device.iter().any(|(to, n)| {
            inner.mailboxes.get(*to).map_or(0, |m| m.messages.len()) + n > limits.max_queued
        }) {
            return Err(RequestRefused::Full);
        }
        let now = now_ms();
        inner
            .requests_received
            .entry(account)
            .or_default()
            .push_back(now);
        inner
            .requests_sent
            .entry(sender.to_owned())
            .or_default()
            .push_back(now);
        let n = items.len();
        for (to, payload) in items {
            inner.enqueue(&to, payload);
        }
        inner.stats.requests += n as u64;
        Ok(n)
    }

    /// The oldest messages queued for a device, without removing them: at most `limit`
    /// of them and, past the first, at most `max_bytes` of payload in all.
    pub fn peek(&self, device_id: &str, limit: usize, max_bytes: usize) -> Vec<Queued> {
        let inner = self.lock();
        let Some(m) = inner.mailboxes.get(device_id) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut bytes = 0usize;
        for q in m.messages.iter().take(limit) {
            bytes = bytes.saturating_add(q.payload.len());
            if !out.is_empty() && bytes > max_bytes {
                break;
            }
            out.push(q.clone());
        }
        out
    }

    pub fn notifier(&self, device_id: &str) -> Arc<Notify> {
        self.lock()
            .mailboxes
            .entry(device_id.to_owned())
            .or_default()
            .notify
            .clone()
    }

    /// Deletes acknowledged messages: deleted on delivery.
    pub fn ack(&self, device_id: &str, ids: &[u64]) -> usize {
        let mut inner = self.lock();
        let Some(m) = inner.mailboxes.get_mut(device_id) else {
            return 0;
        };
        let ids: HashSet<u64> = ids.iter().copied().collect();
        let before = m.messages.len();
        m.messages.retain(|q| !ids.contains(&q.id));
        before - m.messages.len()
    }

    /// Adds key packages for one device, keeping at most `max`. A package this server
    /// has accepted before (still waiting, or already claimed) is ignored, so each can be
    /// handed out once. Returns how many the device now has.
    pub fn add_key_packages(
        &self,
        account: &str,
        device_id: &str,
        packages: Vec<Vec<u8>>,
        max: usize,
    ) -> usize {
        let mut inner = self.lock();
        let packages: Vec<Vec<u8>> = packages
            .into_iter()
            .filter(|p| inner.seen_key_packages.insert(Sha256::digest(p).into()))
            .collect();
        let list = inner
            .key_packages
            .entry(account.to_owned())
            .or_default()
            .entry(device_id.to_owned())
            .or_default();
        list.extend(packages);
        while list.len() > max {
            list.pop_front();
        }
        list.len()
    }

    pub fn key_package_count(&self, device_id: &str) -> usize {
        self.lock()
            .key_packages
            .values()
            .filter_map(|devices| devices.get(device_id))
            .map(VecDeque::len)
            .sum()
    }

    /// Removes and returns one key package per device of `account`. Devices with none
    /// left are skipped.
    pub fn claim_key_packages(&self, account: &str) -> Vec<(String, Vec<u8>)> {
        let mut inner = self.lock();
        let Some(devices) = inner.key_packages.get_mut(account) else {
            return Vec::new();
        };
        let mut out: Vec<_> = devices
            .iter_mut()
            .filter_map(|(dev, list)| list.pop_front().map(|kp| (dev.clone(), kp)))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    pub fn sweep(&self, message_ttl: Duration) {
        let now = Instant::now();
        let ttl_ms = u64::try_from(message_ttl.as_millis()).unwrap_or(u64::MAX);
        let cutoff = now_ms().saturating_sub(ttl_ms);
        let mut inner = self.lock();
        inner.challenges.retain(|_, exp| *exp > now);
        inner.sessions.retain(|_, s| s.expires > now);
        for m in inner.mailboxes.values_mut() {
            m.messages.retain(|q| q.received_at_ms > cutoff);
        }
        inner
            .mailboxes
            .retain(|_, m| !m.messages.is_empty() || Arc::strong_count(&m.notify) > 1);
        inner.epochs.retain(|_, g| g.last_ms > cutoff);
        let key_cutoff = now_ms().saturating_sub(EPOCH_KEY_TTL_MS);
        inner.keys.retain(|_, k| k.last_ms > key_cutoff);
        let day = now_ms().saturating_sub(DAY_MS);
        let inner = &mut *inner;
        for log in [&mut inner.requests_sent, &mut inner.requests_received] {
            for l in log.values_mut() {
                while l.front().is_some_and(|t| *t <= day) {
                    l.pop_front();
                }
            }
            log.retain(|_, l| !l.is_empty());
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        let inner = self.lock();
        let mut mailboxes: Vec<_> = inner
            .mailboxes
            .iter()
            .filter(|(_, m)| !m.messages.is_empty())
            .map(|(d, m)| (d.clone(), m.messages.iter().cloned().collect()))
            .collect();
        mailboxes.sort_by(|a, b| a.0.cmp(&b.0));
        let mut key_packages: Vec<_> = inner
            .key_packages
            .iter()
            .flat_map(|(acct, devices)| {
                devices
                    .iter()
                    .map(|(d, l)| (acct.clone(), d.clone(), l.iter().cloned().collect()))
            })
            .collect();
        key_packages
            .sort_by(|a: &(String, String, Vec<Vec<u8>>), b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        Snapshot {
            mailboxes,
            key_packages,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweep_drops_old_messages_only() {
        let s = Store::default();
        s.enqueue("dev", b"new".to_vec());
        s.lock().mailboxes.get_mut("dev").unwrap().messages[0].received_at_ms -= 31 * 86_400_000;
        s.enqueue("dev", b"newer".to_vec());
        s.sweep(Duration::from_secs(30 * 86_400));
        let left = s.peek("dev", 10, usize::MAX);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].payload, b"newer");
    }

    #[test]
    fn key_packages_are_one_time_and_capped() {
        let s = Store::default();
        assert_eq!(
            s.add_key_packages("a", "d1", vec![vec![1], vec![2], vec![3]], 2),
            2
        );
        s.add_key_packages("a", "d2", vec![vec![9]], 2);
        assert_eq!(s.key_package_count("d1"), 2);
        let first = s.claim_key_packages("a");
        assert_eq!(first, vec![("d1".into(), vec![2]), ("d2".into(), vec![9])]);
        let second = s.claim_key_packages("a");
        assert_eq!(second, vec![("d1".into(), vec![3])]);
        assert!(s.claim_key_packages("a").is_empty());
    }

    #[test]
    fn a_replayed_key_package_is_not_handed_out_twice() {
        let s = Store::default();
        s.add_key_packages("a", "d1", vec![vec![1]], 10);
        assert_eq!(s.claim_key_packages("a"), vec![("d1".into(), vec![1])]);
        assert_eq!(s.add_key_packages("a", "d1", vec![vec![1], vec![1]], 10), 0);
        assert!(s.claim_key_packages("a").is_empty());
    }

    #[test]
    fn peek_stops_at_the_byte_budget_but_returns_at_least_one() {
        let s = Store::default();
        s.enqueue("dev", vec![0; 600]);
        s.enqueue("dev", vec![0; 300]);
        s.enqueue("dev", vec![0; 300]);
        assert_eq!(s.peek("dev", 10, 100).len(), 1);
        assert_eq!(s.peek("dev", 10, 900).len(), 2);
        assert_eq!(s.peek("dev", 2, usize::MAX).len(), 2);
    }

    fn item(to: &str, token: u8, payload: &[u8]) -> SealedItem {
        SealedItem {
            to: to.into(),
            token_hash: [token; 32],
            payload: payload.to_vec(),
        }
    }

    /// `payload` as a commit for group "g" at `epoch`, whose epoch key is the epoch's
    /// bytes.
    fn claim(payload: &[u8], epoch: u64) -> Option<CommitClaim> {
        Some(CommitClaim {
            group: b"g".to_vec(),
            epoch,
            hash: Sha256::digest(payload).into(),
            keys: Some((
                epoch.to_be_bytes().to_vec(),
                Sha256::digest(epoch.saturating_add(1).to_be_bytes()).into(),
            )),
        })
    }

    #[test]
    fn sealed_sends_need_the_mailbox_token() {
        let s = Store::default();
        s.set_verifier("a", [1; 32]);
        s.set_verifier("b", [2; 32]);
        let out = s.deliver_sealed(
            None,
            vec![item("a", 1, b"x"), item("b", 9, b"x"), item("c", 0, b"x")],
            10,
        );
        assert_eq!(
            out,
            SealedOutcome::Delivered {
                accepted: 1,
                rejected: vec!["b".into(), "c".into()],
                committed: false
            }
        );
        assert_eq!(s.peek("a", 10, usize::MAX).len(), 1);
        assert!(s.peek("b", 10, usize::MAX).is_empty());
        assert_eq!(
            s.stats(),
            Stats {
                requests: 0,
                sealed: 1
            }
        );
        // A full mailbox takes no more.
        let out = s.deliver_sealed(None, vec![item("a", 1, b"y")], 1);
        assert_eq!(
            out,
            SealedOutcome::Delivered {
                accepted: 0,
                rejected: vec!["a".into()],
                committed: false
            }
        );
    }

    #[test]
    fn the_first_commit_for_an_epoch_wins() {
        let s = Store::default();
        s.set_verifier("a", [1; 32]);
        let c = claim;
        assert!(matches!(
            s.deliver_sealed(c(b"c1", 4), vec![item("a", 1, b"c1")], 10),
            SealedOutcome::Delivered { accepted: 1, .. }
        ));
        assert_eq!(
            s.deliver_sealed(c(b"c2", 4), vec![item("a", 1, b"c2")], 10),
            SealedOutcome::Conflict
        );
        // The winner may be resent (and isn't queued twice); the next epoch is open.
        assert!(matches!(
            s.deliver_sealed(c(b"c1", 4), vec![item("a", 1, b"c1")], 10),
            SealedOutcome::Delivered { accepted: 1, .. }
        ));
        assert!(matches!(
            s.deliver_sealed(c(b"c2", 5), vec![item("a", 1, b"c2")], 10),
            SealedOutcome::Delivered { accepted: 1, .. }
        ));
        assert_eq!(s.peek("a", 10, usize::MAX).len(), 2);
    }

    #[test]
    fn a_commit_nobody_can_receive_claims_nothing() {
        let s = Store::default();
        s.set_verifier("a", [1; 32]);
        let c = |payload: &[u8]| claim(payload, 7);
        assert_eq!(
            s.deliver_sealed(c(b"forged"), vec![item("a", 2, b"forged")], 10),
            SealedOutcome::Delivered {
                accepted: 0,
                rejected: vec!["a".into()],
                committed: false
            }
        );
        // Nor does one whose Welcome gets through but whose commit doesn't: nothing is
        // queued, so nobody joins a change that never happened.
        s.set_verifier("new", [3; 32]);
        assert_eq!(
            s.deliver_sealed(
                c(b"lost"),
                vec![item("a", 2, b"lost"), item("new", 3, b"welcome")],
                10
            ),
            SealedOutcome::Delivered {
                accepted: 0,
                rejected: vec!["a".into(), "new".into()],
                committed: false
            }
        );
        assert!(s.peek("new", 10, usize::MAX).is_empty());
        assert!(matches!(
            s.deliver_sealed(c(b"real"), vec![item("a", 1, b"real")], 10),
            SealedOutcome::Delivered { accepted: 1, .. }
        ));
    }

    #[test]
    fn a_commit_that_only_reaches_full_mailboxes_claims_nothing() {
        let s = Store::default();
        s.set_verifier("a", [1; 32]);
        s.enqueue("a", b"old".to_vec());
        assert_eq!(
            s.deliver_sealed(claim(b"c1", 1), vec![item("a", 1, b"c1")], 1),
            SealedOutcome::Delivered {
                accepted: 0,
                rejected: vec!["a".into()],
                committed: false
            }
        );
        // The commit goes in before its Welcome, so a Welcome that doesn't fit leaves
        // its device in `rejected` but the change still happened.
        let out = s.deliver_sealed(
            claim(b"c1", 1),
            vec![item("a", 1, b"welcome"), item("a", 1, b"c1")],
            2,
        );
        assert_eq!(
            out,
            SealedOutcome::Delivered {
                accepted: 1,
                rejected: vec!["a".into()],
                committed: true
            }
        );
        assert_eq!(s.peek("a", 10, usize::MAX)[1].payload, b"c1".to_vec());
        // The answer got lost and the sender retries: the mailbox is full now, but the
        // commit already holds its epoch, and the sender must hear that.
        let out = s.deliver_sealed(
            claim(b"c1", 1),
            vec![item("a", 1, b"c1"), item("a", 1, b"welcome")],
            2,
        );
        assert!(
            matches!(
                out,
                SealedOutcome::Delivered {
                    committed: true,
                    ..
                }
            ),
            "{out:?}"
        );
    }

    #[test]
    fn only_someone_in_the_group_now_can_commit() {
        let s = Store::default();
        s.set_verifier("a", [1; 32]);
        // The first commit sets the key for epoch 4.
        assert!(matches!(
            s.deliver_sealed(claim(b"c1", 3), vec![item("a", 1, b"c1")], 10),
            SealedOutcome::Delivered { accepted: 1, .. }
        ));
        // A former member knows epoch 3's key but not epoch 4's.
        let mut stale = claim(b"bogus", 4).unwrap();
        stale.keys.as_mut().unwrap().0 = 3u64.to_be_bytes().to_vec();
        assert_eq!(
            s.deliver_sealed(Some(stale), vec![item("a", 1, b"bogus")], 10),
            SealedOutcome::NotMember
        );
        // Nor can anyone skip ahead to an epoch the group hasn't reached.
        assert_eq!(
            s.deliver_sealed(claim(b"ahead", 9), vec![item("a", 1, b"ahead")], 10),
            SealedOutcome::NotMember
        );
        // A commit without the key claims nothing either.
        let mut keyless = claim(b"keyless", 4).unwrap();
        keyless.keys = None;
        assert_eq!(
            s.deliver_sealed(Some(keyless), vec![item("a", 1, b"keyless")], 10),
            SealedOutcome::NotMember
        );
        // None claimed anything: a member's commit for epoch 4 still goes through, and
        // can be resent without its key (to members it missed the first time).
        assert!(matches!(
            s.deliver_sealed(claim(b"c2", 4), vec![item("a", 1, b"c2")], 10),
            SealedOutcome::Delivered { accepted: 1, .. }
        ));
        let mut resend = claim(b"c2", 4).unwrap();
        resend.keys = None;
        assert!(matches!(
            s.deliver_sealed(Some(resend), vec![item("a", 1, b"c2")], 10),
            SealedOutcome::Delivered { accepted: 1, .. }
        ));
        assert_eq!(s.peek("a", 10, usize::MAX).len(), 2);
    }

    #[test]
    fn a_winner_can_be_resent_after_the_group_goes_quiet() {
        let s = Store::default();
        s.set_verifier("a", [1; 32]);
        assert!(matches!(
            s.deliver_sealed(claim(b"c1", 3), vec![item("a", 1, b"c1")], 10),
            SealedOutcome::Delivered { accepted: 1, .. }
        ));
        // 30 quiet days: the commit history goes, the epoch key stays.
        s.lock().epochs.clear();
        let mut resend = claim(b"c1", 3).unwrap();
        resend.keys = None;
        assert!(matches!(
            s.deliver_sealed(Some(resend.clone()), vec![item("a", 1, b"c1")], 10),
            SealedOutcome::Delivered { accepted: 1, .. }
        ));
        // Not queued twice once it's known again.
        assert!(matches!(
            s.deliver_sealed(Some(resend), vec![item("a", 1, b"c1")], 10),
            SealedOutcome::Delivered { accepted: 1, .. }
        ));
        assert_eq!(s.peek("a", 10, usize::MAX).len(), 2);
        // Another commit for that old epoch is still refused.
        assert_eq!(
            s.deliver_sealed(claim(b"other", 3), vec![item("a", 1, b"other")], 10),
            SealedOutcome::Conflict
        );
    }

    #[test]
    fn forgotten_epochs_stay_settled() {
        let s = Store::default();
        s.set_verifier("a", [1; 32]);
        for epoch in 0..=EPOCHS_KEPT as u64 {
            let out = s.deliver_sealed(
                claim(&epoch.to_be_bytes(), epoch),
                vec![item("a", 1, &epoch.to_be_bytes())],
                usize::MAX,
            );
            assert!(matches!(out, SealedOutcome::Delivered { accepted: 1, .. }));
        }
        // Epoch 0's commit is no longer remembered, but another one is still refused.
        assert_eq!(
            s.deliver_sealed(claim(b"late", 0), vec![item("a", 1, b"late")], usize::MAX),
            SealedOutcome::Conflict
        );
    }

    #[test]
    fn friend_requests_are_rate_limited() {
        let s = Store::default();
        for (account, device) in [("A", "a"), ("A", "a2"), ("B", "b"), ("C", "c")] {
            s.add_key_packages(account, device, vec![device.as_bytes().to_vec()], 10);
        }
        let limits = RequestLimits {
            per_sender: 2,
            per_recipient: 1,
            max_queued: 10,
        };
        let to = |ds: &[&str]| -> Vec<(String, Vec<u8>)> {
            ds.iter()
                .map(|d| ((*d).to_owned(), b"w".to_vec()))
                .collect()
        };
        // One person per request, all of whose devices the directory knows.
        assert_eq!(
            s.send_request("me", to(&["a", "b"]), limits),
            Err(RequestRefused::NotOnePerson)
        );
        assert_eq!(
            s.send_request("me", to(&["x"]), limits),
            Err(RequestRefused::NotOnePerson)
        );
        assert_eq!(s.send_request("me", to(&["a", "a2"]), limits), Ok(2));
        // The recipient limit counts the account, whichever device.
        assert_eq!(
            s.send_request("me", to(&["a2"]), limits),
            Err(RequestRefused::Recipient)
        );
        assert_eq!(s.send_request("me", to(&["b"]), limits), Ok(1));
        assert_eq!(
            s.send_request("me", to(&["c"]), limits),
            Err(RequestRefused::Sender)
        );
        assert_eq!(
            s.stats(),
            Stats {
                requests: 3,
                sealed: 0
            }
        );
        // A full mailbox takes no requests either.
        let tight = RequestLimits {
            max_queued: 1,
            ..limits
        };
        assert_eq!(
            s.send_request("other", to(&["c", "c"]), tight),
            Err(RequestRefused::Full)
        );
    }

    #[test]
    fn challenges_work_once() {
        let s = Store::default();
        s.add_challenge(vec![7; 32]);
        assert!(s.take_challenge(&[7; 32]));
        assert!(!s.take_challenge(&[7; 32]));
    }
}
