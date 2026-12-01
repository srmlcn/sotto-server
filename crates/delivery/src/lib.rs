//! `sotto-delivery`: the delivery service.
//!
//! It does two jobs and holds no keys for either:
//!
//! - **Device mailboxes.** Clients post MLS ciphertext addressed to device IDs. The
//!   server queues each payload in that device's mailbox until the device fetches and
//!   acknowledges it, or until it is 30 days old. Queued entries record only the payload,
//!   its size and when it arrived. The sender is authenticated to stop anonymous abuse,
//!   but is not stored with the message (full sealed sender arrives in milestone 5).
//! - **Key-package directory.** Each device uploads a batch of one-time MLS key
//!   packages together with its device certificate. Anyone starting a conversation with
//!   that account claims one package per device. The server checks the certificate's
//!   signature so nobody can fill someone else's directory, but clients verify every
//!   package themselves and never trust the server's word for whose key it is.
//!
//! Authentication is a signed challenge: the device signs a fresh random challenge with
//! its device key and gets a short-lived session token. The server learns a device key
//! and nothing else.
//!
//! Clients connect over QUIC ([`quic`]), which encrypts every connection with TLS 1.3.
//!
//! Everything lives in memory for now, so a restart empties the queues and directory
//! (clients re-upload key packages when they reconnect). Persistent storage comes with
//! the offline-queue work in milestone 5.

mod api;
mod auth;
mod debug;
pub mod quic;
mod state;

use std::sync::Arc;
use std::time::Duration;

use axum::routing::{get, post, put};
use axum::Router;

pub use api::wire;
pub use state::Store;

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
        }
    }
}

/// Shared state behind every request.
#[derive(Debug)]
pub struct Service {
    pub config: Config,
    pub store: Store,
}

impl Service {
    pub fn new(config: Config) -> Arc<Self> {
        Arc::new(Self {
            config,
            store: Store::default(),
        })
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
        .route("/v1/messages", post(api::send))
        .route("/v1/mailbox", get(api::fetch))
        .route("/v1/mailbox/ack", post(api::ack))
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
