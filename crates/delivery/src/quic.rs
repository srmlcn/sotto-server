//! The delivery service over QUIC.
//!
//! QUIC has TLS 1.3 built in, so every connection is encrypted, including on
//! localhost. The server's certificate is self-signed ([`identity`]); clients check it by
//! pinning the hash of its public key (see the client in sotto-core). A server behind a
//! domain can instead use a certificate from a public CA, which clients also accept.
//!
//! Framing: each request is one bidirectional QUIC stream. The client writes one JSON
//! [`wire::Request`](crate::wire::Request) and finishes its side; the server answers with
//! one JSON [`wire::Response`](crate::wire::Response) and finishes. Requests are handed
//! to the same routes as the HTTP router, so the API and its rules are identical; only
//! the transport differs. A long-polling fetch simply keeps its stream open.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use crate::wire;

/// ALPN protocol name. Bump on an incompatible framing change.
pub const ALPN: &[u8] = b"sotto/1";

/// Largest request a client may send on one stream.
const MAX_REQUEST: usize = 4 * 1024 * 1024;

/// Connections with no traffic for this long are closed. Clients send keep-alives.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// The server's TLS key and self-signed certificate, and the pin clients use for it.
#[derive(Clone)]
pub struct Identity {
    cert: rustls::pki_types::CertificateDer<'static>,
    key: Arc<rustls::pki_types::PrivateKeyDer<'static>>,
    /// base64url (no padding) of SHA-256 over the certificate's SubjectPublicKeyInfo.
    pub pin: String,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("pin", &self.pin)
            .finish_non_exhaustive()
    }
}

const KEY_FILE: &str = "tls-key.pem";
const CERT_FILE: &str = "tls-cert.pem";

impl Identity {
    /// A fresh key and certificate, kept in memory only. For tests.
    pub fn generate() -> Result<Self, String> {
        let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
        Self::from_key(key)
    }

    /// Loads the key from `dir`, or creates and saves one on first start, so the pin
    /// stays the same across restarts.
    pub fn load_or_create(dir: &Path) -> Result<Self, String> {
        let key_path = dir.join(KEY_FILE);
        let key = match std::fs::read_to_string(&key_path) {
            Ok(pem) => rcgen::KeyPair::from_pem(&pem).map_err(|e| e.to_string())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
                write_private(&key_path, key.serialize_pem().as_bytes())
                    .map_err(|e| format!("can't save {}: {e}", key_path.display()))?;
                key
            }
            Err(e) => return Err(format!("can't read {}: {e}", key_path.display())),
        };
        let id = Self::from_key(key)?;
        // Handy for inspection; the key file is what matters.
        let _ = std::fs::write(dir.join(CERT_FILE), pem_cert(id.cert.as_ref()).as_bytes());
        Ok(id)
    }

    /// The certificate, DER-encoded.
    pub fn certificate(&self) -> &[u8] {
        self.cert.as_ref()
    }

    /// Creates a new key in `dir` and fails if one is already there. For
    /// `sotto-server keygen`: the production key and its offline backup.
    pub fn create_in(dir: &Path) -> Result<Self, String> {
        let key_path = dir.join(KEY_FILE);
        if key_path.exists() {
            return Err(format!(
                "{} already exists; not overwriting it",
                key_path.display()
            ));
        }
        Self::load_or_create(dir)
    }

    fn from_key(key: rcgen::KeyPair) -> Result<Self, String> {
        let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .map_err(|e| e.to_string())?;
        let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
        let pin = URL_SAFE_NO_PAD.encode(Sha256::digest(
            rcgen::PublicKeyData::subject_public_key_info(&key),
        ));
        Ok(Self {
            cert: cert.der().clone(),
            key: Arc::new(rustls::pki_types::PrivateKeyDer::Pkcs8(
                key.serialize_der().into(),
            )),
            pin,
        })
    }

    fn server_config(&self) -> Result<quinn::ServerConfig, String> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(vec![self.cert.clone()], self.key.clone_key())
            .map_err(|e| e.to_string())?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|e| e.to_string())?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(IDLE_TIMEOUT.try_into().expect("idle timeout fits")));
        config.transport_config(Arc::new(transport));
        Ok(config)
    }
}

fn pem_cert(der: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    let b64 = STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ascii"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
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

/// Opens a QUIC endpoint on `addr`.
pub fn endpoint(addr: std::net::SocketAddr, id: &Identity) -> Result<quinn::Endpoint, String> {
    quinn::Endpoint::server(id.server_config()?, addr).map_err(|e| e.to_string())
}

/// Serves `router`'s routes on `endpoint` until the endpoint is closed.
pub async fn serve(endpoint: quinn::Endpoint, router: Router) {
    while let Some(incoming) = endpoint.accept().await {
        let router = router.clone();
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else { return };
            while let Ok((send, recv)) = conn.accept_bi().await {
                let router = router.clone();
                let conn = conn.clone();
                tokio::spawn(async move {
                    // A long-polling fetch ends as soon as its client goes away.
                    tokio::select! {
                        _ = handle_stream(router, send, recv) => {}
                        _ = conn.closed() => {}
                    }
                });
            }
        });
    }
}

async fn handle_stream(
    router: Router,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let bytes = recv.read_to_end(MAX_REQUEST).await?;
    let resp = match serde_json::from_slice::<wire::Request>(&bytes) {
        Ok(req) => dispatch(router, req).await,
        Err(e) => wire::Response {
            status: 400,
            body: serde_json::json!({ "error": format!("malformed request: {e}") }),
        },
    };
    send.write_all(&serde_json::to_vec(&resp)?).await?;
    send.finish()?;
    // Wait for the client to read everything before the stream is dropped.
    let _ = send.stopped().await;
    Ok(())
}

/// Runs one request through the HTTP routes.
async fn dispatch(router: Router, req: wire::Request) -> wire::Response {
    let mut builder = axum::http::Request::builder()
        .method(req.method.as_str())
        .uri(req.path.as_str());
    if let Some(t) = &req.token {
        builder = builder.header("authorization", format!("Bearer {t}"));
    }
    let body = match &req.body {
        Some(b) => {
            builder = builder.header("content-type", "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    let Ok(http_req) = builder.body(body) else {
        return wire::Response {
            status: 400,
            body: serde_json::json!({ "error": "malformed request" }),
        };
    };
    let Ok(resp) = router.oneshot(http_req).await;
    let status = resp.status().as_u16();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    wire::Response { status, body }
}
