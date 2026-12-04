//! The HTTP API end to end: sign in with a device key, publish and claim key packages,
//! send, long-poll, acknowledge, and the debug view.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::Signer as _;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::Digest as _;
use tower::ServiceExt;

use sotto_delivery::{debug_router, router, Config, Service};

fn b32(b: &[u8]) -> String {
    data_encoding::BASE32_NOPAD.encode(b).to_ascii_lowercase()
}

struct Device {
    key: p256::ecdsa::SigningKey,
    account: ed25519_dalek::SigningKey,
}

impl Device {
    fn new(seed: u8) -> Self {
        Self {
            key: p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap(),
            account: ed25519_dalek::SigningKey::from_bytes(&[seed; 32]),
        }
    }
    fn public(&self) -> Vec<u8> {
        self.key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec()
    }
    fn account_id(&self) -> String {
        b32(self.account.verifying_key().as_bytes())
    }
    fn certificate(&self) -> Value {
        let dk = self.public();
        let mut m = b"sotto/device-certificate/v1".to_vec();
        m.extend_from_slice(self.account.verifying_key().as_bytes());
        m.push(dk.len() as u8);
        m.extend_from_slice(&dk);
        m.extend_from_slice(&42u64.to_be_bytes());
        json!({
            "accountKey": self.account_id(),
            "deviceKey": b32(&dk),
            "issuedAtMs": 42,
            "signature": b32(&self.account.sign(&m).to_bytes()),
        })
    }
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v = if bytes.is_empty() || !bytes.starts_with(b"{") {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, v)
}

async fn sign_in(app: &Router, d: &Device) -> (String, String) {
    let (_, c) = call(app, "POST", "/v1/auth/challenge", None, None).await;
    let challenge = STANDARD.decode(c["challenge"].as_str().unwrap()).unwrap();
    let mut msg = b"sotto/delivery-auth/v1".to_vec();
    msg.extend_from_slice(&challenge);
    let sig: p256::ecdsa::Signature = d.key.sign(&msg);
    let (status, s) = call(
        app,
        "POST",
        "/v1/auth/session",
        None,
        Some(json!({
            "deviceKey": b32(&d.public()),
            "challenge": c["challenge"],
            "signature": STANDARD.encode(sig.to_der().as_bytes()),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{s}");
    (
        s["token"].as_str().unwrap().to_owned(),
        s["deviceId"].as_str().unwrap().to_owned(),
    )
}

/// An MLS Welcome header followed by `n - 4` filler bytes: what a friend request starts with.
fn welcome(n: usize) -> Vec<u8> {
    let mut b = vec![0, 1, 0, 3];
    b.resize(n, 9);
    b
}

/// Puts `d` in the key-package directory, which is how the server knows its account.
async fn publish(app: &Router, token: &str, d: &Device, kp: &[u8]) {
    let (status, v) = call(
        app,
        "PUT",
        "/v1/key-packages",
        Some(token),
        Some(json!({"certificate": d.certificate(), "keyPackages": [STANDARD.encode(kp)]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
}

fn app(debug: bool) -> (Router, Arc<Service>) {
    let svc = Service::new(Config {
        debug_view: debug,
        ..Config::default()
    });
    (router(svc.clone()).merge(debug_router(svc.clone())), svc)
}

#[tokio::test]
async fn bad_signatures_and_reused_challenges_are_refused() {
    let (app, _) = app(false);
    let d = Device::new(3);
    let (_, c) = call(&app, "POST", "/v1/auth/challenge", None, None).await;
    let challenge = STANDARD.decode(c["challenge"].as_str().unwrap()).unwrap();
    // Signed without the domain separator.
    let sig: p256::ecdsa::Signature = d.key.sign(&challenge);
    let req = json!({
        "deviceKey": b32(&d.public()),
        "challenge": c["challenge"],
        "signature": STANDARD.encode(sig.to_der().as_bytes()),
    });
    let (status, _) = call(&app, "POST", "/v1/auth/session", None, Some(req.clone())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // The challenge is spent even though the attempt failed.
    let (status, _) = call(&app, "POST", "/v1/auth/session", None, Some(req)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(&app, "GET", "/v1/mailbox", Some("nope"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn key_packages_need_a_valid_certificate_for_the_signed_in_device() {
    let (app, _) = app(false);
    let alice = Device::new(1);
    let bob = Device::new(2);
    let (ta, _) = sign_in(&app, &alice).await;

    // Bob's certificate uploaded from Alice's session.
    let (status, _) = call(
        &app,
        "PUT",
        "/v1/key-packages",
        Some(&ta),
        Some(json!({
            "certificate": bob.certificate(), "keyPackages": [STANDARD.encode(b"kp")],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A forged certificate.
    let mut cert = alice.certificate();
    cert["issuedAtMs"] = json!(43);
    let (status, _) = call(
        &app,
        "PUT",
        "/v1/key-packages",
        Some(&ta),
        Some(json!({
            "certificate": cert, "keyPackages": [STANDARD.encode(b"kp")],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, v) = call(
        &app,
        "PUT",
        "/v1/key-packages",
        Some(&ta),
        Some(json!({
            "certificate": alice.certificate(),
            "keyPackages": [STANDARD.encode(b"kp1"), STANDARD.encode(b"kp2")],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["count"], 2);

    let (tb, _) = sign_in(&app, &bob).await;
    let (_, v) = call(
        &app,
        "POST",
        "/v1/key-packages/claim",
        Some(&tb),
        Some(json!({"account": alice.account_id()})),
    )
    .await;
    assert_eq!(v["keyPackages"][0]["keyPackage"], STANDARD.encode(b"kp1"));
    let (_, v) = call(&app, "GET", "/v1/key-packages/count", Some(&ta), None).await;
    assert_eq!(v["count"], 1);
}

#[tokio::test]
async fn messages_queue_until_acknowledged_and_long_polls_wake() {
    let (app, svc) = app(true);
    let alice = Device::new(1);
    let bob = Device::new(2);
    let (ta, _) = sign_in(&app, &alice).await;
    let (tb, bob_id) = sign_in(&app, &bob).await;
    publish(&app, &tb, &bob, b"bob kp").await;

    // Bob waits; Alice sends while he's waiting.
    let waiter = {
        let app = app.clone();
        let tb = tb.clone();
        tokio::spawn(async move { call(&app, "GET", "/v1/mailbox?wait=10", Some(&tb), None).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (status, _) = call(
        &app,
        "POST",
        "/v1/requests",
        Some(&ta),
        Some(json!({
            "messages": [{"to": bob_id, "payload": STANDARD.encode(welcome(12))}],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, got) = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .unwrap()
        .unwrap();
    let msgs = got["messages"].as_array().unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["payload"], STANDARD.encode(welcome(12)));

    // Still there (and in the debug view) until acknowledged.
    let (_, dump) = call(&app, "GET", "/debug.json", None, None).await;
    assert_eq!(dump["mailboxes"][0]["messages"][0]["size"], 12);
    let (status, html) = {
        let resp = app
            .clone()
            .oneshot(Request::get("/debug").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let s = resp.status();
        (
            s,
            String::from_utf8(
                resp.into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            )
            .unwrap(),
        )
    };
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains(&format!("Mailbox {bob_id}")));

    let id = msgs[0]["id"].as_str().unwrap();
    let (_, v) = call(
        &app,
        "POST",
        "/v1/mailbox/ack",
        Some(&tb),
        Some(json!({"ids": [id]})),
    )
    .await;
    assert_eq!(v["accepted"], 1);
    let (_, got) = call(&app, "GET", "/v1/mailbox", Some(&tb), None).await;
    assert!(got["messages"].as_array().unwrap().is_empty());
    assert!(svc.store.snapshot().mailboxes.is_empty());
}

#[tokio::test]
async fn debug_view_is_off_by_default() {
    let (app, _) = app(false);
    let (status, _) = call(&app, "GET", "/debug.json", None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn recipient_ids_are_normalised_to_the_mailbox_key() {
    let (app, _svc) = app(false);
    let alice = Device::new(1);
    let bob = Device::new(2);
    let (ta, _) = sign_in(&app, &alice).await;
    let (tb, bob_id) = sign_in(&app, &bob).await;
    publish(&app, &tb, &bob, b"bob kp").await;

    // Padding and case must not route the message to a mailbox nobody can open.
    let (status, _) = call(
        &app,
        "POST",
        "/v1/requests",
        Some(&ta),
        Some(json!({
            "messages": [{"to": format!(" {} ", bob_id.to_ascii_uppercase()), "payload": STANDARD.encode(welcome(8))}],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, got) = call(&app, "GET", "/v1/mailbox", Some(&tb), None).await;
    assert_eq!(got["messages"].as_array().unwrap().len(), 1);
}

fn claim(d: &Device, name: &str, at: u64) -> Value {
    let mut m = b"sotto/username-claim/v1".to_vec();
    m.extend_from_slice(d.account.verifying_key().as_bytes());
    m.push(name.len() as u8);
    m.extend_from_slice(name.as_bytes());
    m.extend_from_slice(&at.to_be_bytes());
    let sig: p256::ecdsa::Signature = d.key.sign(&m);
    json!({
        "account": d.account_id(),
        "username": name,
        "deviceKey": b32(&d.public()),
        "signedAtMs": at,
        "signature": STANDARD.encode(sig.to_der().as_bytes()),
    })
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[tokio::test]
async fn devices_are_logged_and_usernames_claimed_in_the_key_log() {
    let (app, _) = app(false);
    let (bob, eve) = (Device::new(5), Device::new(6));
    let (tb, _) = sign_in(&app, &bob).await;
    let (te, _) = sign_in(&app, &eve).await;

    // Claiming before the device is logged fails.
    let (s, _) = call(
        &app,
        "POST",
        "/v1/kt/username",
        Some(&tb),
        Some(json!({ "claim": claim(&bob, "bob", now_ms()) })),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    for (d, t) in [(&bob, &tb), (&eve, &te)] {
        let (s, _) = call(
            &app,
            "PUT",
            "/v1/key-packages",
            Some(t),
            Some(json!({ "certificate": d.certificate(), "keyPackages": [STANDARD.encode([d.public()[1]; 8])] })),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }
    let (_, head) = call(&app, "GET", "/v1/kt/head", Some(&tb), None).await;
    assert_eq!(head["head"]["treeSize"], 2);

    let (s, r) = call(
        &app,
        "POST",
        "/v1/kt/username",
        Some(&tb),
        Some(json!({ "claim": claim(&bob, "bob", now_ms()), "since": 2 })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["head"]["treeSize"], 3);
    assert_eq!(r["consistency"].as_array().unwrap().len(), 1);
    assert_eq!(r["account"]["record"]["username"], "bob");

    // Eve can't take it, nor sign a claim for Bob from her session.
    let (s, _) = call(
        &app,
        "POST",
        "/v1/kt/username",
        Some(&te),
        Some(json!({ "claim": claim(&eve, "bob", now_ms()) })),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = call(
        &app,
        "POST",
        "/v1/kt/username",
        Some(&te),
        Some(json!({ "claim": claim(&bob, "bobby", now_ms()) })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (_, r) = call(
        &app,
        "POST",
        "/v1/kt/lookup",
        Some(&te),
        Some(json!({ "username": "BOB" })),
    )
    .await;
    assert_eq!(r["name"]["record"]["account"], bob.account_id());
    assert_eq!(r["account"]["record"]["devices"][0], bob.certificate());

    let (_, c) = call(
        &app,
        "GET",
        "/v1/kt/consistency?from=1&to=3",
        Some(&te),
        None,
    )
    .await;
    assert_eq!(c["proof"].as_array().unwrap().len(), 2);
    let (_, e) = call(
        &app,
        "GET",
        "/v1/kt/entries?start=0&count=10",
        Some(&te),
        None,
    )
    .await;
    assert_eq!(e["entries"].as_array().unwrap().len(), 3);
    let (s, _) = call(&app, "GET", "/v1/kt/head", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

/// A `PrivateMessage` header as MLS encodes it, followed by stand-in ciphertext.
fn private_message(group: &[u8], epoch: u64, content_type: u8, filler: u8) -> Vec<u8> {
    let mut b = vec![0, 1, 0, 2, group.len() as u8];
    b.extend_from_slice(group);
    b.extend_from_slice(&epoch.to_be_bytes());
    b.push(content_type);
    b.extend_from_slice(&[filler; 40]);
    b
}

#[tokio::test]
async fn sealed_sends_need_no_session_but_the_recipients_token() {
    let (app, svc) = app(false);
    let bob = Device::new(2);
    let (tb, bob_id) = sign_in(&app, &bob).await;
    let token = [7u8; 32];
    let verifier = sha2::Sha256::digest(token);
    let (status, _) = call(
        &app,
        "PUT",
        "/v1/mailbox/token",
        Some(&tb),
        Some(json!({"verifier": STANDARD.encode(verifier)})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Stand-in epoch keys: epoch n's is [n; 32].
    let send_keyed = |token: [u8; 32], payload: Vec<u8>, epoch: u8| {
        let app = app.clone();
        let bob_id = bob_id.clone();
        async move {
            call(
                &app,
                "POST",
                "/v1/sealed",
                None,
                Some(json!({"messages": [{
                    "to": bob_id,
                    "token": STANDARD.encode(token),
                    "payload": STANDARD.encode(payload),
                }],
                "epochKey": {
                    "key": STANDARD.encode([epoch; 32]),
                    "next": STANDARD.encode(sha2::Sha256::digest([epoch + 1; 32])),
                }})),
            )
            .await
        }
    };
    let send = |token: [u8; 32], payload: Vec<u8>| {
        let epoch = payload.get(5 + 1 + 7).copied().unwrap_or(0);
        send_keyed(token, payload, epoch)
    };
    // Wrong token: not queued.
    let (status, v) = send([8; 32], private_message(b"g", 1, 1, 0)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["accepted"], 0);
    assert_eq!(v["rejected"][0], bob_id);
    // Not an MLS message: refused.
    let (status, _) = send(token, b"plain".to_vec()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Right token, no session: queued.
    let (_, v) = send(token, private_message(b"g", 1, 1, 0)).await;
    assert_eq!(v["accepted"], 1);
    // Two commits for epoch 1: the first wins, the second is told to catch up.
    let (status, _) = send(token, private_message(b"g", 1, 3, 1)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, v) = send(token, private_message(b"g", 1, 3, 2)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    // A commit that reaches nobody (wrong token) doesn't claim its epoch.
    let (_, v) = send([8; 32], private_message(b"g", 2, 3, 3)).await;
    assert_eq!(v["accepted"], 0);
    let (status, _) = send(token, private_message(b"g", 2, 3, 4)).await;
    assert_eq!(status, StatusCode::OK);
    // Resending the winner after a lost answer doesn't queue it twice.
    let (status, v) = send(token, private_message(b"g", 2, 3, 4)).await;
    assert_eq!((status, v["accepted"].clone()), (StatusCode::OK, json!(1)));
    // Someone who left at epoch 3 still has a token and epoch 2's key, not epoch 3's:
    // they can't claim the group's next change.
    let (status, v) = send_keyed(token, private_message(b"g", 3, 3, 5), 2).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    let (_, got) = call(&app, "GET", "/v1/mailbox", Some(&tb), None).await;
    assert_eq!(got["messages"].as_array().unwrap().len(), 3);
    let stats = svc.store.stats();
    assert_eq!((stats.requests, stats.sealed), (0, 3));
}

#[tokio::test]
async fn friend_requests_are_limited_per_day() {
    let svc = Service::new(Config {
        requests_per_day: 1,
        ..Config::default()
    });
    let app = router(svc.clone());
    let (ta, _) = sign_in(&app, &Device::new(1)).await;
    let bob = Device::new(2);
    let (tb, bob_id) = sign_in(&app, &bob).await;
    publish(&app, &tb, &bob, b"bob kp").await;
    let carol = Device::new(3);
    let (tc, carol_id) = sign_in(&app, &carol).await;
    publish(&app, &tc, &carol, b"carol kp").await;
    let req = |to: &str, payload: Vec<u8>| json!({"to": to, "payload": STANDARD.encode(payload)});
    let refused = |body: Value| {
        let app = app.clone();
        let ta = ta.clone();
        async move {
            let (status, v) = call(&app, "POST", "/v1/requests", Some(&ta), Some(body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        }
    };
    // Only a direct message's Welcome and messages: no commits, nothing in a group,
    // nothing that isn't MLS. Otherwise this path would get around commit ordering.
    refused(json!({"messages": [req(&bob_id, private_message(b"dm", 1, 3, 0))]})).await;
    refused(json!({"messages": [req(&bob_id, private_message(b"sotto/group/v1:0123456789abcdef", 1, 1, 0))]})).await;
    refused(json!({"messages": [req(&bob_id, b"w".to_vec())]})).await;
    // One person per request, and only devices the directory knows.
    refused(json!({"messages": [req(&bob_id, welcome(8)), req(&carol_id, welcome(8))]})).await;
    let (_, stranger) = sign_in(&app, &Device::new(4)).await;
    refused(json!({"messages": [req(&stranger, welcome(8))]})).await;

    let body = json!({"messages": [req(&bob_id, welcome(8)), req(&bob_id, private_message(b"dm", 1, 1, 0))]});
    let (status, v) = call(&app, "POST", "/v1/requests", Some(&ta), Some(body.clone())).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, _) = call(&app, "POST", "/v1/requests", Some(&ta), Some(body.clone())).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let (status, _) = call(&app, "POST", "/v1/requests", None, Some(body)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
