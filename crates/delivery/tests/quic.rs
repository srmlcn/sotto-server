//! The QUIC transport: a client that trusts the server's certificate reaches the same
//! routes, one request per stream.

use std::sync::Arc;

use sotto_delivery::quic::{self, Identity, ALPN};
use sotto_delivery::{router, wire, Config, Service};

async fn client_for(id: &Identity, server: std::net::SocketAddr) -> quinn::Connection {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(id.certificate().to_vec().into()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    ep.connect(server, "localhost").unwrap().await.unwrap()
}

async fn request(conn: &quinn::Connection, bytes: &[u8]) -> wire::Response {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(bytes).await.unwrap();
    send.finish().unwrap();
    serde_json::from_slice(&recv.read_to_end(1 << 20).await.unwrap()).unwrap()
}

#[tokio::test]
async fn requests_reach_the_routes_over_quic() {
    let id = Identity::generate().unwrap();
    let ep = quic::endpoint("127.0.0.1:0".parse().unwrap(), &id).unwrap();
    let addr = ep.local_addr().unwrap();
    let svc = Service::new(Config::default());
    tokio::spawn(quic::serve(ep, router(svc)));
    let conn = client_for(&id, addr).await;

    let req = wire::Request {
        method: "POST".into(),
        path: "/v1/auth/challenge".into(),
        token: None,
        body: None,
    };
    let resp = request(&conn, &serde_json::to_vec(&req).unwrap()).await;
    assert_eq!(resp.status, 200);
    assert!(resp.body["challenge"].is_string());

    // Authenticated routes still need a session.
    let req = wire::Request {
        method: "GET".into(),
        path: "/v1/mailbox".into(),
        token: Some("nope".into()),
        body: None,
    };
    assert_eq!(
        request(&conn, &serde_json::to_vec(&req).unwrap())
            .await
            .status,
        401
    );
    assert_eq!(request(&conn, b"not json").await.status, 400);
}

#[test]
fn the_key_and_pin_survive_a_restart() {
    let dir = std::env::temp_dir().join(format!("sotto-quic-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let a = Identity::load_or_create(&dir).unwrap();
    let b = Identity::load_or_create(&dir).unwrap();
    assert_eq!(a.pin, b.pin);
    assert_eq!(a.pin.len(), 43, "base64url of 32 bytes");
    assert_ne!(Identity::generate().unwrap().pin, a.pin);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("tls-key.pem"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
