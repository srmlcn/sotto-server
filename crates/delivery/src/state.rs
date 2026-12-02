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

/// What happened to a sealed send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealedOutcome {
    /// Queued for everyone except `rejected`: mailboxes whose token didn't match, that
    /// have no token, or that are full.
    Delivered {
        accepted: usize,
        rejected: Vec<String>,
    },
    /// Another commit for this group's epoch got here first. Nothing was queued.
    Conflict,
}

/// Why a friend request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestLimit {
    /// This device has sent its daily share.
    Sender,
    /// The recipient has had its daily share.
    Recipient,
}

#[derive(Debug, Default)]
struct GroupEpochs {
    /// Epoch -> SHA-256 of the commit that moved the group past it.
    committed: BTreeMap<u64, [u8; 32]>,
    last_ms: u64,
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
    /// device ID -> when it sent friend requests, oldest first.
    requests_sent: HashMap<String, VecDeque<u64>>,
    /// device ID -> when friend requests reached it, oldest first.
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

    /// Queues a sealed send. If it carries a commit (`commit` is its group and epoch),
    /// the commit is accepted only if no other commit for that epoch was: all or
    /// nothing, under one lock, so every member sees the same commit win. Resending the
    /// commit that won is accepted again, so a sender whose answer got lost can retry.
    pub fn deliver_sealed(
        &self,
        commit: Option<(Vec<u8>, u64, [u8; 32])>,
        items: Vec<SealedItem>,
        max_queued: usize,
    ) -> SealedOutcome {
        let mut inner = self.lock();
        let now = now_ms();
        if let Some((group, epoch, hash)) = commit {
            let g = inner.epochs.entry(group).or_default();
            match g.committed.get(&epoch) {
                Some(h) if h != &hash => return SealedOutcome::Conflict,
                Some(_) => {}
                None => {
                    g.committed.insert(epoch, hash);
                    while g.committed.len() > EPOCHS_KEPT {
                        g.committed.pop_first();
                    }
                }
            }
            g.last_ms = now;
        }
        let mut accepted = 0;
        let mut rejected = Vec::new();
        for item in items {
            let token_ok = inner.verifiers.get(&item.to) == Some(&item.token_hash);
            let full = inner
                .mailboxes
                .get(&item.to)
                .is_some_and(|m| m.messages.len() >= max_queued);
            if token_ok && !full {
                inner.enqueue(&item.to, item.payload);
                inner.stats.sealed += 1;
                accepted += 1;
            } else if !rejected.contains(&item.to) {
                rejected.push(item.to);
            }
        }
        SealedOutcome::Delivered { accepted, rejected }
    }

    /// Queues a friend request from `sender` if neither it nor any recipient has used up
    /// its daily share. Each call is one request, however many devices it reaches.
    pub fn send_request(
        &self,
        sender: &str,
        items: Vec<(String, Vec<u8>)>,
        per_sender: usize,
        per_recipient: usize,
    ) -> Result<usize, RequestLimit> {
        let mut inner = self.lock();
        let cutoff = now_ms().saturating_sub(DAY_MS);
        let recent = |log: Option<&VecDeque<u64>>| {
            log.map_or(0, |l| l.iter().filter(|t| **t > cutoff).count())
        };
        if recent(inner.requests_sent.get(sender)) >= per_sender {
            return Err(RequestLimit::Sender);
        }
        let mut recipients: Vec<&String> = items.iter().map(|(to, _)| to).collect();
        recipients.sort();
        recipients.dedup();
        if recipients
            .iter()
            .any(|to| recent(inner.requests_received.get(*to)) >= per_recipient)
        {
            return Err(RequestLimit::Recipient);
        }
        let now = now_ms();
        let recipients: Vec<String> = recipients.into_iter().cloned().collect();
        for to in recipients {
            inner
                .requests_received
                .entry(to)
                .or_default()
                .push_back(now);
        }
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
                rejected: vec!["b".into(), "c".into()]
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
                rejected: vec!["a".into()]
            }
        );
    }

    #[test]
    fn the_first_commit_for_an_epoch_wins() {
        let s = Store::default();
        s.set_verifier("a", [1; 32]);
        let c = |hash: u8, epoch| Some((b"g".to_vec(), epoch, [hash; 32]));
        assert!(matches!(
            s.deliver_sealed(c(1, 4), vec![item("a", 1, b"c1")], 10),
            SealedOutcome::Delivered { accepted: 1, .. }
        ));
        assert_eq!(
            s.deliver_sealed(c(2, 4), vec![item("a", 1, b"c2")], 10),
            SealedOutcome::Conflict
        );
        // The winner may be resent; the next epoch is open.
        assert!(matches!(
            s.deliver_sealed(c(1, 4), vec![item("a", 1, b"c1")], 10),
            SealedOutcome::Delivered { accepted: 1, .. }
        ));
        assert!(matches!(
            s.deliver_sealed(c(2, 5), vec![item("a", 1, b"c2")], 10),
            SealedOutcome::Delivered { accepted: 1, .. }
        ));
        assert_eq!(s.peek("a", 10, usize::MAX).len(), 3);
    }

    #[test]
    fn friend_requests_are_rate_limited() {
        let s = Store::default();
        let to = |d: &str| vec![(d.to_owned(), b"w".to_vec())];
        assert_eq!(s.send_request("me", to("a"), 2, 1), Ok(1));
        assert_eq!(
            s.send_request("me", to("a"), 2, 1),
            Err(RequestLimit::Recipient)
        );
        assert_eq!(s.send_request("me", to("b"), 2, 1), Ok(1));
        assert_eq!(
            s.send_request("me", to("c"), 2, 1),
            Err(RequestLimit::Sender)
        );
        assert_eq!(
            s.stats(),
            Stats {
                requests: 2,
                sealed: 0
            }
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
