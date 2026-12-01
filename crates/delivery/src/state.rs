//! In-memory state: challenges, sessions, mailboxes and the key-package directory.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tokio::sync::Notify;

use crate::now_ms;

/// How long a challenge may be answered.
const CHALLENGE_TTL: Duration = Duration::from_secs(60);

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
        let mut inner = self.lock();
        inner.next_id += 1;
        let id = inner.next_id;
        let mailbox = inner.mailboxes.entry(device_id.to_owned()).or_default();
        mailbox.messages.push_back(Queued {
            id,
            payload,
            received_at_ms: now_ms(),
        });
        mailbox.notify.notify_waiters();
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

    #[test]
    fn challenges_work_once() {
        let s = Store::default();
        s.add_challenge(vec![7; 32]);
        assert!(s.take_challenge(&[7; 32]));
        assert!(!s.take_challenge(&[7; 32]));
    }
}
