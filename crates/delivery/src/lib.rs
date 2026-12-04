//! `sotto-delivery`: the delivery service.
//!
//! It does two jobs and holds no keys for either:
//!
//! - **Device mailboxes.** Clients post MLS ciphertext addressed to device IDs. The
//!   server queues each payload in that device's mailbox until the device fetches and
//!   acknowledges it, or until it is 30 days old. Queued entries record only the payload,
//!   its size and when it arrived.
//! - **Sealed sender.** Conversation traffic is posted without a session, with each
//!   recipient's delivery token (whose hash the recipient registered), so the server
//!   never learns who sent it. Friend requests are the exception: they come from a
//!   signed-in device so they can be rate-limited. The server also orders group commits:
//!   the first commit for a group's epoch wins (see `mls_header`).
//! - **Key-package directory.** Each device uploads a batch of one-time MLS key
//!   packages together with its device certificate. Anyone starting a conversation with
//!   that account claims one package per device. The server checks the certificate's
//!   signature so nobody can fill someone else's directory, but clients verify every
//!   package themselves and never trust the server's word for whose key it is.
//!
//! It also serves the **key transparency log** ([`sotto_kt_log`]): every device that
//! uploads key packages is logged, usernames are claimed there, and every lookup comes
//! with proofs against a signed tree head, so clients can check what they're told.
//!
//! Authentication is a signed challenge: the device signs a fresh random challenge with
//! its device key and gets a short-lived session token. The server learns a device key
//! and nothing else.
//!
//! Clients connect over QUIC ([`quic`]), which encrypts every connection with TLS 1.3.
//!
//! Mailboxes and key packages live in memory for now, so a restart empties them
//! (clients re-upload key packages when they reconnect). The key log is kept in an
//! append-only file by the binary, because a log that starts over looks like a
//! rewritten history to every client.

mod api;
mod auth;
mod debug;
mod mls_header;
pub mod quic;
mod state;

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::routing::{get, post, put};
use axum::Router;

pub use api::wire;
pub use ed25519_dalek::SigningKey as KtSigningKey;
pub use sotto_kt_log::{load_or_create_key as load_or_create_kt_key, KtLog};
pub use state::{Stats, Store};

/// The delivery service's settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// Serve `/debug` and `/debug.json`, which list every queued ciphertext. For local
    /// development only: the binary refuses it on a non-loopback address.
    pub debug_view: bool,
    /// Undelivered messages are deleted after this long. Spencer's decision: 30 days.
    pub message_ttl: Duration,
    /// Largest accepted payload, in bytes.
    pub max_payload: usize,
    /// Most key packages one device may have waiting.
    pub max_key_packages: usize,
    /// How long a session token is valid.
    pub session_ttl: Duration,
    /// Longest a mailbox fetch may wait for new mail.
    pub max_wait: Duration,
    /// Friend requests one device may send per day.
    pub requests_per_day: usize,
    /// Friend requests one device may receive per day.
    pub requests_per_recipient_per_day: usize,
    /// Most payloads in one friend request (one person's devices).
    pub max_request_payloads: usize,
    /// Most payloads in one sealed send.
    pub max_sealed_payloads: usize,
    /// A mailbox holding this many messages takes no more sealed mail until its device
    /// catches up.
    pub max_queued: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            debug_view: false,
            message_ttl: Duration::from_secs(30 * 24 * 60 * 60),
            max_payload: 1024 * 1024,
            max_key_packages: 100,
            session_ttl: Duration::from_secs(60 * 60),
            max_wait: Duration::from_secs(30),
            requests_per_day: 20,
            requests_per_recipient_per_day: 50,
            max_request_payloads: 20,
            max_sealed_payloads: 200,
            max_queued: 10_000,
        }
    }
}

/// Shared state behind every request.
#[derive(Debug)]
pub struct Service {
    pub config: Config,
    pub store: Store,
    /// The key transparency log. Public so tests can play a misbehaving operator.
    pub kt: Mutex<KtLog>,
}

impl Service {
    /// A service with an in-memory key log under a fresh key. For tests.
    pub fn new(config: Config) -> Arc<Self> {
        let key = sotto_kt_log::generate_key().expect("the OS has randomness");
        Self::with_log(config, KtLog::in_memory(key))
    }

    pub fn with_log(config: Config, kt: KtLog) -> Arc<Self> {
        Arc::new(Self {
            config,
            store: Store::default(),
            kt: Mutex::new(kt),
        })
    }

    pub fn kt(&self) -> MutexGuard<'_, KtLog> {
        // A panic mid-append leaves the log as the file has it; keep serving.
        self.kt.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Runs `f` on the key log from a blocking thread: an append waits for the disk,
    /// and requests queued behind it shouldn't hold up the async workers.
    pub async fn with_kt<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&mut KtLog) -> T + Send + 'static,
    ) -> T {
        let svc = self.clone();
        tokio::task::spawn_blocking(move || f(&mut svc.kt()))
            .await
            .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
    }

    /// Deletes expired messages, challenges and sessions. The binary runs this hourly.
    pub fn sweep(&self) {
        self.store.sweep(self.config.message_ttl);
    }
}

/// The API routes. Clients reach them over QUIC ([`quic::serve`]); tests can call
/// them directly.
pub fn router(service: Arc<Service>) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/v1/auth/challenge", post(api::challenge))
        .route("/v1/auth/session", post(api::session))
        .route("/v1/key-packages", put(api::upload_key_packages))
        .route("/v1/key-packages/count", get(api::key_package_count))
        .route("/v1/key-packages/claim", post(api::claim_key_packages))
        .route("/v1/requests", post(api::send_request))
        .route("/v1/sealed", post(api::send_sealed))
        .route("/v1/mailbox/tokens", put(api::set_tokens))
        .route("/v1/mailbox", get(api::fetch))
        .route("/v1/mailbox/ack", post(api::ack))
        .route("/v1/kt/head", get(api::kt_head))
        .route("/v1/kt/lookup", post(api::kt_lookup))
        .route("/v1/kt/username", post(api::kt_claim))
        .route("/v1/kt/consistency", get(api::kt_consistency))
        .route("/v1/kt/entries", get(api::kt_entries))
        .with_state(service)
}

/// The debug view (`/debug`, `/debug.json`), served over plain HTTP so a browser can
/// open it. Empty unless `debug_view` is on; the binary only allows that on loopback.
pub fn debug_router(service: Arc<Service>) -> Router {
    let mut r = Router::new();
    if service.config.debug_view {
        r = r
            .route("/debug", get(debug::html))
            .route("/debug.json", get(debug::json));
    }
    r.with_state(service)
}

/// Milliseconds since the Unix epoch.
pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
