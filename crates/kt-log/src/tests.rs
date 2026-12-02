use super::*;
use ed25519_dalek::Verifier as _;

struct Person {
    root: SigningKey,
    device: p256::ecdsa::SigningKey,
}

impl Person {
    fn new(seed: u8) -> Self {
        let mut d = [seed; 32];
        d[0] = 1; // a valid P-256 scalar
        Self {
            root: SigningKey::from_bytes(&[seed; 32]),
            device: p256::ecdsa::SigningKey::from_bytes(&d.into()).unwrap(),
        }
    }

    fn account(&self) -> [u8; 32] {
        self.root.verifying_key().to_bytes()
    }

    fn device_key(&self) -> Vec<u8> {
        self.device
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec()
    }

    fn cert(&self) -> Certificate {
        let dk = self.device_key();
        let mut msg = b"sotto/device-certificate/v1".to_vec();
        msg.extend_from_slice(&self.account());
        msg.push(dk.len() as u8);
        msg.extend_from_slice(&dk);
        msg.extend_from_slice(&7u64.to_be_bytes());
        Certificate {
            account_key: entry::base32(&self.account()),
            device_key: entry::base32(&dk),
            issued_at_ms: 7,
            signature: entry::base32(&self.root.sign(&msg).to_bytes()),
        }
    }

    fn claim(&self, name: &str, at: u64) -> Claim {
        let sig: p256::ecdsa::Signature =
            self.device
                .sign(&entry::claim_message(&self.account(), name, at));
        Claim {
            account: entry::base32(&self.account()),
            username: name.into(),
            device_key: entry::base32(&self.device_key()),
            signed_at_ms: at,
            signature: STANDARD.encode(sig.to_der().as_bytes()),
        }
    }
}

fn log() -> KtLog {
    KtLog::in_memory(SigningKey::from_bytes(&[9; 32]))
}

fn h(s: &str) -> Hash {
    STANDARD.decode(s).unwrap().try_into().unwrap()
}

fn proof(p: &wire::MapProof) -> map::Proof {
    map::Proof {
        siblings: p.siblings.iter().map(|s| h(s)).collect(),
        leaf: p.leaf.as_ref().map(|l| (h(&l.key), h(&l.value_hash))),
    }
}

fn head_verifies(log: &KtLog) -> bool {
    let hd = log.head();
    let key = log.key.verifying_key();
    let sig =
        ed25519_dalek::Signature::from_slice(&STANDARD.decode(&hd.signature).unwrap()).unwrap();
    key.verify(
        &head_message(
            hd.tree_size,
            &h(&hd.log_root),
            &h(&hd.map_root),
            hd.timestamp_ms,
        ),
        &sig,
    )
    .is_ok()
}

#[test]
fn a_claimed_username_is_provably_in_the_map() {
    let mut l = log();
    let bob = Person::new(2);
    assert!(l.add_device(&bob.cert()).unwrap());
    assert!(!l.add_device(&bob.cert()).unwrap(), "logged once");
    l.claim(bob.claim("bob", now_ms())).unwrap();
    assert_eq!(l.size(), 2);
    assert!(head_verifies(&l));

    let r = l
        .lookup(&wire::Lookup {
            username: Some("@Bob".into()),
            account: None,
            since: 0,
        })
        .unwrap();
    let root = h(&r.view.head.map_root);
    let name = r.name.unwrap();
    let rec = name.record.clone().unwrap();
    assert_eq!(rec.account, entry::base32(&bob.account()));
    let owner = NameOwner {
        account: bob.account(),
        released_at_ms: 0,
    };
    assert!(map::verify(
        &root,
        &map_value::name_key("bob"),
        Some(&map_value::name_hash(&owner)),
        &proof(&name.proof)
    ));
    let acct = r.account.unwrap();
    let record = acct.record.unwrap();
    assert_eq!(record.username.as_deref(), Some("bob"));
    let hashes: Vec<Hash> = record
        .devices
        .iter()
        .map(|c| c.check().unwrap().hash)
        .collect();
    assert!(map::verify(
        &root,
        &map_value::account_key(&bob.account()),
        Some(&map_value::account_hash(Some("bob"), &hashes)),
        &proof(&acct.proof)
    ));

    // Nobody has "carol": a verifiable absence.
    let r = l
        .lookup(&wire::Lookup {
            username: Some("carol".into()),
            account: None,
            since: 2,
        })
        .unwrap();
    assert!(r.account.is_none());
    let n = r.name.unwrap();
    assert!(n.record.is_none());
    assert!(map::verify(
        &root,
        &map_value::name_key("carol"),
        None,
        &proof(&n.proof)
    ));
}

#[test]
fn usernames_are_unique_and_held_after_a_rename() {
    let mut l = log();
    let (bob, eve) = (Person::new(2), Person::new(3));
    l.add_device(&bob.cert()).unwrap();
    l.add_device(&eve.cert()).unwrap();
    let t = now_ms();
    l.claim(bob.claim("bob", t)).unwrap();
    assert_eq!(
        l.claim(eve.claim("bob", t)).unwrap_err().0,
        "that username is taken"
    );
    // Bob renames; "bob" is held for him.
    l.claim(bob.claim("robert", t + 1)).unwrap();
    assert!(l.claim(eve.claim("bob", t + 2)).is_err());
    let r = l
        .lookup(&wire::Lookup {
            username: Some("bob".into()),
            account: None,
            since: 0,
        })
        .unwrap();
    assert!(r.account.is_none(), "a held name has no active owner");
    assert_ne!(r.name.unwrap().record.unwrap().released_at_ms, 0);
    // ...and he can take it back during the hold.
    l.claim(bob.claim("bob", t + 3)).unwrap();

    // 30 days after a release, someone else may claim it.
    l.claim(bob.claim("bobby", t + 4)).unwrap();
    let later = now_ms() + USERNAME_HOLD_MS + 1000;
    let early = Entry::Username {
        logged_at_ms: later - 2000,
        claim: eve.claim("bob", later - 2000),
    };
    assert!(l.state.check(&early).is_err());
    let after = Entry::Username {
        logged_at_ms: later,
        claim: eve.claim("bob", later),
    };
    assert!(l.state.check(&after).is_ok());
}

#[test]
fn bad_claims_are_refused() {
    let mut l = log();
    let (bob, eve) = (Person::new(2), Person::new(3));
    let t = now_ms();
    assert!(
        l.claim(bob.claim("bob", t)).is_err(),
        "no device logged yet"
    );
    l.add_device(&bob.cert()).unwrap();
    for bad in [
        "bo",
        "Bob",
        "b b",
        ".bob",
        "bob.",
        "b..b",
        "sotto",
        &"x".repeat(33),
    ] {
        assert!(l.claim(bob.claim(bad, t)).is_err(), "{bad}");
    }
    // Signed by someone else's device.
    let mut forged = eve.claim("bob", t);
    forged.account = entry::base32(&bob.account());
    assert!(l.claim(forged).is_err());
    // Keys spelled other than as clients print them (an auditor compares text).
    let mut upper = bob.claim("bob", t);
    upper.device_key = upper.device_key.to_ascii_uppercase();
    assert!(l.claim(upper).is_err());
    let mut padded = bob.claim("bob", t);
    padded.account = format!(" {}", padded.account);
    assert!(l.claim(padded).is_err());
    // Too far from the server's clock.
    assert!(l
        .claim(bob.claim("bob", t - 2 * entry::CLAIM_CLOCK_SKEW_MS))
        .is_err());
    l.claim(bob.claim("bob", t)).unwrap();
    l.claim(bob.claim("robert", t + 1)).unwrap();
    // Replaying the old claim can't move Bob back.
    assert!(l.claim(bob.claim("bob", t)).is_err());
    assert_eq!(l.size(), 3);
}

#[test]
fn heads_extend_each_other() {
    let mut l = log();
    let mut seen = Vec::new();
    for i in 2..8 {
        l.add_device(&Person::new(i).cert()).unwrap();
        seen.push(l.head().clone());
    }
    let now = l.head().clone();
    for old in &seen {
        let v = l.view(old.tree_size);
        let p: Vec<Hash> = v.consistency.iter().map(|s| h(s)).collect();
        assert!(merkle::verify_consistency(
            old.tree_size,
            now.tree_size,
            &h(&old.log_root),
            &h(&now.log_root),
            &p
        ));
        let p2: Vec<Hash> = l
            .consistency(old.tree_size, now.tree_size)
            .unwrap()
            .iter()
            .map(|s| h(s))
            .collect();
        assert_eq!(p, p2);
    }
    assert!(l.consistency(3, 99).is_err());
    assert_eq!(l.entries(1, 2).len(), 2);
}

#[test]
fn the_log_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kt-log.jsonl");
    let key = load_or_create_key(&dir.path().join("kt-signing.key")).unwrap();
    let again = load_or_create_key(&dir.path().join("kt-signing.key")).unwrap();
    assert_eq!(key.to_bytes(), again.to_bytes());
    let bob = Person::new(2);
    let before = {
        let mut l = KtLog::open(&path, key.clone()).unwrap();
        l.add_device(&bob.cert()).unwrap();
        l.claim(bob.claim("bob", now_ms())).unwrap();
        l.head().clone()
    };
    let l = KtLog::open(&path, key).unwrap();
    assert_eq!(l.size(), 2);
    assert_eq!(l.head().log_root, before.log_root);
    assert_eq!(l.head().map_root, before.map_root);
    assert!(l.state.names.contains_key("bob"));
}

#[test]
fn a_tampered_log_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kt-log.jsonl");
    let key = SigningKey::from_bytes(&[9; 32]);
    let (bob, eve) = (Person::new(2), Person::new(3));
    {
        let mut l = KtLog::open(&path, key.clone()).unwrap();
        l.add_device(&bob.cert()).unwrap();
        l.add_device(&eve.cert()).unwrap();
        l.claim(bob.claim("bob", now_ms())).unwrap();
        l.append_unchecked(Entry::Username {
            logged_at_ms: now_ms(),
            claim: eve.claim("bob", now_ms()),
        });
    }
    let err = KtLog::open(&path, key).unwrap_err();
    assert!(err.contains("line 4"), "{err}");
}

#[test]
fn a_second_writer_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kt-log.jsonl");
    let key = SigningKey::from_bytes(&[9; 32]);
    let first = KtLog::open(&path, key.clone()).unwrap();
    let err = KtLog::open(&path, key.clone()).unwrap_err();
    assert!(err.contains("in use"), "{err}");
    drop(first);
    KtLog::open(&path, key).unwrap();
}

#[test]
fn a_last_line_without_a_newline_is_repaired() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kt-log.jsonl");
    let key = SigningKey::from_bytes(&[9; 32]);
    let (bob, eve) = (Person::new(2), Person::new(3));
    {
        let mut l = KtLog::open(&path, key.clone()).unwrap();
        l.add_device(&bob.cert()).unwrap();
    }
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.trim_end()).unwrap();
    let before = {
        let mut l = KtLog::open(&path, key.clone()).unwrap();
        assert_eq!(l.size(), 1);
        l.add_device(&eve.cert()).unwrap();
        l.head().clone()
    };
    let l = KtLog::open(&path, key).unwrap();
    assert_eq!(l.size(), 2);
    assert_eq!(l.head().log_root, before.log_root);
}

#[test]
fn a_lookup_by_name_and_account_answers_both() {
    let mut l = log();
    let (bob, eve) = (Person::new(2), Person::new(3));
    l.add_device(&bob.cert()).unwrap();
    l.add_device(&eve.cert()).unwrap();
    l.claim(bob.claim("bob", now_ms())).unwrap();
    let r = l
        .lookup(&wire::Lookup {
            username: Some("bob".into()),
            account: Some(entry::base32(&eve.account())),
            since: 0,
        })
        .unwrap();
    assert_eq!(
        r.name.unwrap().record.unwrap().account,
        entry::base32(&bob.account())
    );
    assert_eq!(r.account.unwrap().account, entry::base32(&eve.account()));
}
