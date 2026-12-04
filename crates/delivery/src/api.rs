//! HTTP handlers. JSON in and out; binary fields are standard base64.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;

use sha2::{Digest, Sha256};

use crate::state::{
    CommitClaim, RequestLimits, RequestRefused, SealedItem, SealedOutcome, Session,
};
use crate::{auth, mls_header, Service};

/// Request and response bodies. Clients mirror these in `sotto-core`.
pub mod wire {
    use serde::{Deserialize, Serialize};

    /// One request on a QUIC stream (see [`crate::quic`]).
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct Request {
        pub method: String,
        pub path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub body: Option<serde_json::Value>,
    }

    /// The answer to a [`Request`]: an HTTP status code and a JSON body.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct Response {
        pub status: u16,
        pub body: serde_json::Value,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Challenge {
        pub challenge: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SessionRequest {
        /// SEC1 compressed P-256 key, lowercase base32 (as clients print it).
        pub device_key: String,
        pub challenge: String,
        /// DER ECDSA signature over `sotto/delivery-auth/v1 || challenge`.
        pub signature: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SessionResponse {
        pub token: String,
        pub device_id: String,
        pub expires_in_secs: u64,
    }

    /// Key transparency bodies.
    pub use sotto_kt_log::wire as kt;
    /// A device certificate exactly as `sotto-identity` serializes it.
    pub use sotto_kt_log::wire::Certificate;

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct UploadKeyPackages {
        pub certificate: Certificate,
        pub key_packages: Vec<String>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct KeyPackageCount {
        pub count: usize,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct ClaimKeyPackages {
        pub account: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct ClaimedKeyPackage {
        pub device_id: String,
        pub key_package: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct ClaimedKeyPackages {
        pub key_packages: Vec<ClaimedKeyPackage>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Outgoing {
        /// Recipient device ID (its mailbox).
        pub to: String,
        pub payload: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Send {
        pub messages: Vec<Outgoing>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Accepted {
        pub accepted: usize,
    }

    /// Sets the device's delivery-token verifier: SHA-256 of a random token the device
    /// shares only inside end-to-end encrypted messages.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SetToken {
        pub verifier: String,
    }

    /// A payload for one mailbox, with that mailbox's delivery token instead of a
    /// session: the server learns where it goes, not who sent it.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SealedOutgoing {
        pub to: String,
        pub token: String,
        pub payload: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SealedSend {
        pub messages: Vec<SealedOutgoing>,
        /// With a commit: proof the sender is in the group at the commit's epoch. Needed
        /// to claim the epoch, not to resend the commit that won it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub epoch_key: Option<EpochKey>,
    }

    /// A group epoch's key (derived from MLS, known only to its members), and the
    /// SHA-256 of the next epoch's, which the commit's own members will know. Both
    /// base64.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct EpochKey {
        pub key: String,
        pub next: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SealedAccepted {
        pub accepted: usize,
        /// Mailboxes that weren't reached: wrong or missing token, or full.
        #[serde(default)]
        pub rejected: Vec<String>,
        /// A send with a commit: the commit holds its epoch now (some member has it).
        /// When false, nothing in the send was queued.
        #[serde(default)]
        pub committed: bool,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Delivered {
        /// Opaque; pass back to `/v1/mailbox/ack`.
        pub id: String,
        pub payload: String,
        pub received_at_ms: u64,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Mailbox {
        pub messages: Vec<Delivered>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Ack {
        pub ids: Vec<String>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Error {
        pub error: String,
    }
}

pub struct ApiError(StatusCode, String);

impl ApiError {
    fn bad(msg: impl Into<String>) -> Self {
        Self(StatusCode::BAD_REQUEST, msg.into())
    }
    fn unauthorized() -> Self {
        Self(
            StatusCode::UNAUTHORIZED,
            "missing or expired session".into(),
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(wire::Error { error: self.1 })).into_response()
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

fn b64(s: &str, what: &str) -> Result<Vec<u8>, ApiError> {
    STANDARD
        .decode(s)
        .map_err(|_| ApiError::bad(format!("{what} is not base64")))
}

fn authed(svc: &Service, headers: &HeaderMap) -> Result<Session, ApiError> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(ApiError::unauthorized)?;
    svc.store.session(token).ok_or_else(ApiError::unauthorized)
}

fn random<const N: usize>() -> Result<[u8; N], ApiError> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "no randomness".into()))?;
    Ok(b)
}

pub async fn challenge(State(svc): State<Arc<Service>>) -> ApiResult<wire::Challenge> {
    let c = random::<32>()?;
    svc.store.add_challenge(c.to_vec());
    Ok(Json(wire::Challenge {
        challenge: STANDARD.encode(c),
    }))
}

async fn start_session(
    svc: &Service,
    req: wire::SessionRequest,
) -> Result<wire::SessionResponse, ApiError> {
    let key = auth::base32_decode(&req.device_key)
        .ok_or_else(|| ApiError::bad("deviceKey is not base32"))?;
    let challenge = b64(&req.challenge, "challenge")?;
    let signature = b64(&req.signature, "signature")?;
    if !svc.store.take_challenge(&challenge) {
        return Err(ApiError::unauthorized());
    }
    if !auth::verify_challenge(&key, &challenge, &signature) {
        return Err(ApiError::unauthorized());
    }
    let token = URL_SAFE_NO_PAD.encode(random::<32>()?);
    let device_id = auth::device_id(&key);
    svc.store
        .add_session(token.clone(), device_id.clone(), svc.config.session_ttl);
    Ok(wire::SessionResponse {
        token,
        device_id,
        expires_in_secs: svc.config.session_ttl.as_secs(),
    })
}

pub async fn session(
    State(svc): State<Arc<Service>>,
    Json(req): Json<wire::SessionRequest>,
) -> ApiResult<wire::SessionResponse> {
    start_session(&svc, req).await.map(Json)
}

pub async fn upload_key_packages(
    State(svc): State<Arc<Service>>,
    headers: HeaderMap,
    Json(req): Json<wire::UploadKeyPackages>,
) -> ApiResult<wire::KeyPackageCount> {
    let s = authed(&svc, &headers)?;
    let cert = &req.certificate;
    let checked = cert.check().map_err(|e| ApiError::bad(e.0))?;
    if auth::device_id(&checked.device_key) != s.device_id {
        return Err(ApiError::bad("certificate is for another device"));
    }
    let mut packages = Vec::with_capacity(req.key_packages.len());
    for kp in &req.key_packages {
        let kp = b64(kp, "keyPackage")?;
        if kp.len() > svc.config.max_payload {
            return Err(ApiError::bad("key package too large"));
        }
        packages.push(kp);
    }
    // Every device that can be messaged is in the key log, so contacts can check it.
    let logged = cert.clone();
    svc.with_kt(move |kt| kt.add_device(&logged))
        .await
        .map_err(|e| ApiError::bad(e.0))?;
    let count = svc.store.add_key_packages(
        &auth::account_id(&checked.account),
        &s.device_id,
        packages,
        svc.config.max_key_packages,
    );
    Ok(Json(wire::KeyPackageCount { count }))
}

pub async fn key_package_count(
    State(svc): State<Arc<Service>>,
    headers: HeaderMap,
) -> ApiResult<wire::KeyPackageCount> {
    let s = authed(&svc, &headers)?;
    Ok(Json(wire::KeyPackageCount {
        count: svc.store.key_package_count(&s.device_id),
    }))
}

pub async fn claim_key_packages(
    State(svc): State<Arc<Service>>,
    headers: HeaderMap,
    Json(req): Json<wire::ClaimKeyPackages>,
) -> ApiResult<wire::ClaimedKeyPackages> {
    authed(&svc, &headers)?;
    let account = req.account.trim().to_ascii_lowercase();
    let key_packages = svc
        .store
        .claim_key_packages(&account)
        .into_iter()
        .map(|(device_id, kp)| wire::ClaimedKeyPackage {
            device_id,
            key_package: STANDARD.encode(kp),
        })
        .collect();
    Ok(Json(wire::ClaimedKeyPackages { key_packages }))
}

fn device_id_of(to: &str) -> Result<String, ApiError> {
    if auth::base32_decode(to).is_none_or(|b| b.len() != 10) {
        return Err(ApiError::bad("`to` is not a device ID"));
    }
    Ok(to.trim().to_ascii_lowercase())
}

fn payload_of(svc: &Service, payload: &str) -> Result<Vec<u8>, ApiError> {
    let payload = b64(payload, "payload")?;
    if payload.is_empty() || payload.len() > svc.config.max_payload {
        return Err(ApiError::bad("payload is empty or too large"));
    }
    Ok(payload)
}

/// Sets this device's delivery-token verifier.
pub async fn set_token(
    State(svc): State<Arc<Service>>,
    headers: HeaderMap,
    Json(req): Json<wire::SetToken>,
) -> ApiResult<wire::Accepted> {
    let s = authed(&svc, &headers)?;
    let verifier: [u8; 32] = b64(&req.verifier, "verifier")?
        .try_into()
        .map_err(|_| ApiError::bad("verifier is not 32 bytes"))?;
    svc.store.set_verifier(&s.device_id, verifier);
    Ok(Json(wire::Accepted { accepted: 1 }))
}

/// A friend request: the one send that needs a session, so it can be rate-limited per
/// device. The sender is counted, not stored with the message.
pub async fn send_request(
    State(svc): State<Arc<Service>>,
    headers: HeaderMap,
    Json(req): Json<wire::Send>,
) -> ApiResult<wire::Accepted> {
    let s = authed(&svc, &headers)?;
    if req.messages.is_empty() || req.messages.len() > svc.config.max_request_payloads {
        return Err(ApiError::bad(
            "a friend request reaches one person's devices",
        ));
    }
    let mut items = Vec::with_capacity(req.messages.len());
    for m in &req.messages {
        let payload = payload_of(&svc, &m.payload)?;
        // A friend request is a DM's Welcome and messages inside that DM. Commits and
        // anything in a group go sealed, where the server orders commits; letting them
        // through here would get around that.
        match mls_header::parse(&payload) {
            Some(mls_header::Kind::Welcome) => {}
            Some(mls_header::Kind::Group {
                group,
                commit: false,
                ..
            }) if !group.starts_with(mls_header::GROUP_ID_PREFIX) => {}
            _ => {
                return Err(ApiError::bad(
                    "a friend request carries only a direct message's Welcome and messages",
                ))
            }
        }
        items.push((device_id_of(&m.to)?, payload));
    }
    let limits = RequestLimits {
        per_sender: svc.config.requests_per_day,
        per_recipient: svc.config.requests_per_recipient_per_day,
        max_queued: svc.config.max_queued,
    };
    let accepted = svc
        .store
        .send_request(&s.device_id, items, limits)
        .map_err(|why| match why {
            RequestRefused::Sender => ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "too many friend requests today; try again tomorrow".into(),
            ),
            RequestRefused::Recipient => ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "that person has had too many friend requests today; try again tomorrow".into(),
            ),
            RequestRefused::Full => ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "that person's mailbox is full; try again later".into(),
            ),
            RequestRefused::NotOnePerson => {
                ApiError::bad("a friend request reaches the devices of one account")
            }
        })?;
    Ok(Json(wire::Accepted { accepted }))
}

/// A sealed send: no session. Each payload carries its recipient's delivery token,
/// which only people the recipient shared it with (inside end-to-end encryption) have.
///
/// If the payloads include a commit, they must all be that one commit (to every other
/// member) or its Welcome (to the people it adds), and the first commit to reach the
/// server for that group and epoch wins. A later one gets 409 and nothing is queued:
/// its sender processes the winner and tries again. A commit carries the epoch's key,
/// which only members at that epoch can derive; without the right one it gets 403, so
/// someone who has left can't claim the group's next change.
pub async fn send_sealed(
    State(svc): State<Arc<Service>>,
    Json(req): Json<wire::SealedSend>,
) -> ApiResult<wire::SealedAccepted> {
    if req.messages.is_empty() || req.messages.len() > svc.config.max_sealed_payloads {
        return Err(ApiError::bad("too many payloads in one send"));
    }
    let mut items = Vec::with_capacity(req.messages.len());
    let mut commit: Option<(Vec<u8>, u64, [u8; 32])> = None;
    let mut others = false;
    for m in &req.messages {
        let to = device_id_of(&m.to)?;
        let token = b64(&m.token, "token")?;
        let payload = payload_of(&svc, &m.payload)?;
        match mls_header::parse(&payload) {
            Some(mls_header::Kind::Group {
                group,
                epoch,
                commit: true,
            }) => {
                let hash: [u8; 32] = Sha256::digest(&payload).into();
                match &commit {
                    None => commit = Some((group, epoch, hash)),
                    Some(c) if c.2 == hash => {}
                    Some(_) => return Err(ApiError::bad("one commit per send")),
                }
            }
            // The Welcome for people a commit adds travels with the commit, so it is
            // queued at the same moment: nobody can message them before they join.
            Some(mls_header::Kind::Welcome) => {}
            Some(mls_header::Kind::Group { .. }) => others = true,
            None => return Err(ApiError::bad("payload is not an MLS message Sotto sends")),
        }
        items.push(SealedItem {
            to,
            token_hash: Sha256::digest(&token).into(),
            payload,
        });
    }
    if commit.is_some() && others {
        return Err(ApiError::bad(
            "a commit is sent on its own (with its Welcome)",
        ));
    }
    let claim = match commit {
        None => None,
        Some((group, epoch, hash)) => {
            let keys = match &req.epoch_key {
                None => None,
                Some(k) => {
                    let key = b64(&k.key, "epoch key")?;
                    if key.len() != 32 {
                        return Err(ApiError::bad("epoch key is not 32 bytes"));
                    }
                    let next: [u8; 32] = b64(&k.next, "next epoch key")?
                        .try_into()
                        .map_err(|_| ApiError::bad("next epoch key hash is not 32 bytes"))?;
                    Some((key, next))
                }
            };
            Some(CommitClaim {
                group,
                epoch,
                hash,
                keys,
            })
        }
    };
    match svc
        .store
        .deliver_sealed(claim, items, svc.config.max_queued)
    {
        SealedOutcome::Delivered {
            accepted,
            rejected,
            committed,
        } => Ok(Json(wire::SealedAccepted {
            accepted,
            rejected,
            committed,
        })),
        SealedOutcome::Conflict => Err(ApiError(
            StatusCode::CONFLICT,
            "another change to this group came first".into(),
        )),
        SealedOutcome::NotMember => Err(ApiError(
            StatusCode::FORBIDDEN,
            "only someone in the group now can change it".into(),
        )),
    }
}

#[derive(Debug, serde::Deserialize)]
pub struct FetchParams {
    /// Seconds to wait for mail when the mailbox is empty (long poll).
    wait: Option<u64>,
}

pub async fn fetch(
    State(svc): State<Arc<Service>>,
    headers: HeaderMap,
    Query(params): Query<FetchParams>,
) -> ApiResult<wire::Mailbox> {
    const LIMIT: usize = 100;
    /// Payload bytes per fetch (one larger message still goes through on its own).
    const BYTE_BUDGET: usize = 4 * 1024 * 1024;
    let s = authed(&svc, &headers)?;
    let wait = Duration::from_secs(params.wait.unwrap_or(0)).min(svc.config.max_wait);
    let notify = svc.store.notifier(&s.device_id);
    let notified = notify.notified();
    tokio::pin!(notified);
    // Register interest before looking, so a message that lands in between still wakes us.
    notified.as_mut().enable();
    let mut messages = svc.store.peek(&s.device_id, LIMIT, BYTE_BUDGET);
    if messages.is_empty() && !wait.is_zero() {
        let _ = tokio::time::timeout(wait, notified).await;
        messages = svc.store.peek(&s.device_id, LIMIT, BYTE_BUDGET);
    }
    Ok(Json(wire::Mailbox {
        messages: messages
            .into_iter()
            .map(|q| wire::Delivered {
                id: q.id.to_string(),
                payload: STANDARD.encode(&q.payload),
                received_at_ms: q.received_at_ms,
            })
            .collect(),
    }))
}

pub async fn ack(
    State(svc): State<Arc<Service>>,
    headers: HeaderMap,
    Json(req): Json<wire::Ack>,
) -> ApiResult<wire::Accepted> {
    let s = authed(&svc, &headers)?;
    let ids: Vec<u64> = req.ids.iter().filter_map(|i| i.parse().ok()).collect();
    let accepted = svc.store.ack(&s.device_id, &ids);
    Ok(Json(wire::Accepted { accepted }))
}

// ---- Key transparency ----------------------------------------------------------------

#[derive(Debug, serde::Deserialize)]
pub struct SinceParams {
    #[serde(default)]
    since: u64,
}

pub async fn kt_head(
    State(svc): State<Arc<Service>>,
    headers: HeaderMap,
    Query(p): Query<SinceParams>,
) -> ApiResult<wire::kt::View> {
    authed(&svc, &headers)?;
    Ok(Json(svc.with_kt(move |kt| kt.view(p.since)).await))
}

pub async fn kt_lookup(
    State(svc): State<Arc<Service>>,
    headers: HeaderMap,
    Json(req): Json<wire::kt::Lookup>,
) -> ApiResult<wire::kt::LookupResult> {
    authed(&svc, &headers)?;
    svc.with_kt(move |kt| kt.lookup(&req))
        .await
        .map(Json)
        .map_err(|e| ApiError::bad(e.0))
}

/// Logs a username claim from the signed-in device, then answers like a lookup of the
/// account, so the client can check its new state in the same round trip.
pub async fn kt_claim(
    State(svc): State<Arc<Service>>,
    headers: HeaderMap,
    Json(req): Json<wire::kt::ClaimRequest>,
) -> ApiResult<wire::kt::LookupResult> {
    let s = authed(&svc, &headers)?;
    let device = auth::base32_decode(&req.claim.device_key)
        .ok_or_else(|| ApiError::bad("deviceKey is not base32"))?;
    if auth::device_id(&device) != s.device_id {
        return Err(ApiError::bad("claims must come from the signing device"));
    }
    let username = req.claim.username.clone();
    let since = req.since;
    svc.with_kt(move |kt| {
        kt.claim(req.claim)
            .map_err(|e| ApiError(StatusCode::CONFLICT, e.0))?;
        kt.lookup(&wire::kt::Lookup {
            username: Some(username),
            account: None,
            since,
        })
        .map(Json)
        .map_err(|e| ApiError::bad(e.0))
    })
    .await
}

#[derive(Debug, serde::Deserialize)]
pub struct RangeParams {
    from: u64,
    to: u64,
}

pub async fn kt_consistency(
    State(svc): State<Arc<Service>>,
    headers: HeaderMap,
    Query(p): Query<RangeParams>,
) -> ApiResult<wire::kt::Consistency> {
    authed(&svc, &headers)?;
    svc.with_kt(move |kt| kt.consistency(p.from, p.to))
        .await
        .map(|proof| Json(wire::kt::Consistency { proof }))
        .map_err(|e| ApiError::bad(e.0))
}

#[derive(Debug, serde::Deserialize)]
pub struct EntriesParams {
    start: u64,
    count: u64,
}

pub async fn kt_entries(
    State(svc): State<Arc<Service>>,
    headers: HeaderMap,
    Query(p): Query<EntriesParams>,
) -> ApiResult<wire::kt::Entries> {
    authed(&svc, &headers)?;
    Ok(Json(wire::kt::Entries {
        entries: svc.with_kt(move |kt| kt.entries(p.start, p.count)).await,
    }))
}
