//! The debug view: everything the server holds, exactly as stored. Milestone 3's exit
//! test reads it to confirm the server only ever sees ciphertext.

use std::fmt::Write as _;
use std::sync::Arc;

use axum::extract::State;
use axum::response::Html;
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Serialize;

use crate::Service;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DebugMessage {
    pub id: String,
    pub received_at_ms: u64,
    pub size: usize,
    pub payload: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DebugMailbox {
    pub device_id: String,
    pub messages: Vec<DebugMessage>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DebugKeyPackages {
    pub account: String,
    pub device_id: String,
    pub key_packages: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DebugDump {
    pub mailboxes: Vec<DebugMailbox>,
    pub key_packages: Vec<DebugKeyPackages>,
    /// The key transparency log: public by design, shown in full.
    pub key_log: DebugKeyLog,
    /// Payloads accepted from a signed-in sender (friend requests) and sealed ones.
    pub sends: DebugSends,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DebugSends {
    pub friend_requests: u64,
    pub sealed: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DebugKeyLog {
    pub log_key: String,
    pub head: crate::wire::kt::SignedHead,
    pub entries: Vec<serde_json::Value>,
}

fn key_log(svc: &Service) -> DebugKeyLog {
    let kt = svc.kt();
    let mut entries = Vec::new();
    let mut start = 0;
    loop {
        let page = kt.entries(start, sotto_kt_log::MAX_ENTRIES_PER_CALL as u64);
        if page.is_empty() {
            break;
        }
        start += page.len() as u64;
        entries.extend(page.iter().filter_map(|e| {
            let bytes = STANDARD.decode(e).ok()?;
            serde_json::from_slice(&bytes).ok()
        }));
    }
    DebugKeyLog {
        log_key: kt.public_key(),
        head: kt.head().clone(),
        entries,
    }
}

fn dump(svc: &Service) -> DebugDump {
    let snap = svc.store.snapshot();
    let stats = svc.store.stats();
    DebugDump {
        sends: DebugSends {
            friend_requests: stats.requests,
            sealed: stats.sealed,
        },
        mailboxes: snap
            .mailboxes
            .into_iter()
            .map(|(device_id, msgs)| DebugMailbox {
                device_id,
                messages: msgs
                    .into_iter()
                    .map(|q| DebugMessage {
                        id: q.id.to_string(),
                        received_at_ms: q.received_at_ms,
                        size: q.payload.len(),
                        payload: STANDARD.encode(&q.payload),
                    })
                    .collect(),
            })
            .collect(),
        key_packages: snap
            .key_packages
            .into_iter()
            .map(|(account, device_id, kps)| DebugKeyPackages {
                account,
                device_id,
                key_packages: kps.iter().map(|k| STANDARD.encode(k)).collect(),
            })
            .collect(),
        key_log: key_log(svc),
    }
}

pub async fn json(State(svc): State<Arc<Service>>) -> Json<DebugDump> {
    Json(dump(&svc))
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Hex dump of the first bytes, plus a printable-ASCII column so anyone can see at a
/// glance that there is no readable text in there.
fn hexdump(bytes: &[u8], max: usize) -> String {
    let mut out = String::new();
    for chunk in bytes[..bytes.len().min(max)].chunks(16) {
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        let _ = writeln!(out, "{:<48}  {}", hex.join(" "), esc(&ascii));
    }
    if bytes.len() > max {
        let _ = writeln!(out, "… {} more bytes", bytes.len() - max);
    }
    out
}

pub async fn html(State(svc): State<Arc<Service>>) -> Html<String> {
    let snap = svc.store.snapshot();
    let mut body = String::new();
    let queued: usize = snap.mailboxes.iter().map(|m| m.1.len()).sum();
    let _ = write!(
        body,
        "<h1>Sotto delivery service: debug view</h1>\
         <p>Everything this server holds, exactly as stored. It has no keys for any of it. \
         Messages carry no sender field. Each is deleted when its device acknowledges it, \
         or after {} days.</p>\
         <p>Payloads accepted since start: {} sealed (no sender known), {} as friend requests \
         (from a signed-in device).</p><h2>Queued messages ({queued})</h2>",
        svc.config.message_ttl.as_secs() / 86_400,
        svc.store.stats().sealed,
        svc.store.stats().requests,
    );
    if queued == 0 {
        body.push_str("<p class=muted>Nothing queued. Messages disappear here as soon as the recipient's device fetches them; quit the recipient's app to watch them wait.</p>");
    }
    for (device, msgs) in &snap.mailboxes {
        let _ = write!(body, "<h3>Mailbox {}</h3>", esc(device));
        for q in msgs {
            let _ = write!(
                body,
                "<div class=msg><div class=meta>#{} · {} bytes · received {} ms since epoch</div><pre>{}</pre></div>",
                q.id,
                q.payload.len(),
                q.received_at_ms,
                hexdump(&q.payload, 256)
            );
        }
    }
    let _ = write!(
        body,
        "<h2>Key packages</h2><table><tr><th>Account</th><th>Device</th><th>Waiting</th></tr>"
    );
    for (acct, dev, kps) in &snap.key_packages {
        let _ = write!(
            body,
            "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>",
            esc(acct),
            esc(dev),
            kps.len()
        );
    }
    let log = key_log(&svc);
    let _ = write!(
        body,
        "</table><h2>Key log ({} entries)</h2><p>Public by design: every device and username, \
         append-only. Tree head signed by <code>{}</code>: log root <code>{}</code>, map root <code>{}</code>.</p>\
         <table><tr><th>#</th><th>Entry</th></tr>",
        log.head.tree_size,
        esc(&log.log_key),
        esc(&log.head.log_root),
        esc(&log.head.map_root)
    );
    for (i, e) in log.entries.iter().enumerate() {
        let text = match e["type"].as_str() {
            Some("username") => format!(
                "username <b>@{}</b> claimed by account <code>{}</code>",
                esc(e["claim"]["username"].as_str().unwrap_or("?")),
                esc(e["claim"]["account"].as_str().unwrap_or("?"))
            ),
            Some("device") => format!(
                "device <code>{}</code> added to account <code>{}</code>",
                esc(e["certificate"]["deviceKey"].as_str().unwrap_or("?")),
                esc(e["certificate"]["accountKey"].as_str().unwrap_or("?"))
            ),
            _ => esc(&e.to_string()),
        };
        let _ = write!(body, "<tr><td>{i}</td><td>{text}</td></tr>");
    }
    body.push_str("</table><p class=muted>Raw data: <a href=\"/debug.json\">/debug.json</a>. Reload to refresh.</p>");
    Html(format!(
        "<!doctype html><html><head><meta charset=utf-8><title>Sotto debug view</title><style>\
         body{{font:14px system-ui,sans-serif;max-width:960px;margin:24px auto;padding:0 16px;color:#1d2321;background:#f6f8f7}}\
         pre{{background:#101413;color:#b9f6ca;padding:10px;border-radius:6px;overflow-x:auto;font-size:12px}}\
         .meta,.muted{{color:#5d6b66}} table{{border-collapse:collapse}} td,th{{padding:4px 10px;border-bottom:1px solid #d5ddd9;text-align:left}}\
         </style></head><body>{body}</body></html>"
    ))
}
