//! HTTP handlers. JSON in and out; binary fields are standard base64.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;

use crate::auth;
use crate::state::Session;
use crate::Service;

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

pub async fn send(
    State(svc): State<Arc<Service>>,
    headers: HeaderMap,
    Json(req): Json<wire::Send>,
) -> ApiResult<wire::Accepted> {
    // Authenticated so the queue can't be flooded anonymously; the sender is not stored.
    authed(&svc, &headers)?;
    let mut decoded = Vec::with_capacity(req.messages.len());
    for m in &req.messages {
        let payload = b64(&m.payload, "payload")?;
        if payload.is_empty() || payload.len() > svc.config.max_payload {
            return Err(ApiError::bad("payload is empty or too large"));
        }
        if auth::base32_decode(&m.to).is_none_or(|b| b.len() != 10) {
            return Err(ApiError::bad("`to` is not a device ID"));
        }
        decoded.push((m.to.trim().to_ascii_lowercase(), payload));
    }
    let accepted = decoded.len();
    for (to, payload) in decoded {
        svc.store.enqueue(&to, payload);
    }
    Ok(Json(wire::Accepted { accepted }))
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
