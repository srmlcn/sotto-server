//! `sotto-server`: runs Sotto's server-side services in one binary.
//!
//! ```text
//! sotto-server [--listen 127.0.0.1:8787] [--data-dir DIR] [--debug-view]
//! sotto-server keygen --out DIR
//! ```
//!
//! The delivery service is served over QUIC (UDP) on `--listen`. QUIC always encrypts:
//! on first start the server creates a TLS key and self-signed certificate in
//! `--data-dir` and prints its pin, the hash clients check the server's key against.
//! Request logging is off: the server prints its address and pin at startup and nothing
//! else.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use sotto_delivery::quic::{self, Identity};
use sotto_delivery::{debug_router, router, Config, Service};

const USAGE: &str = "usage: sotto-server [--listen ADDR:PORT] [--data-dir DIR] [--debug-view]
       sotto-server keygen --out DIR

  --listen ADDR:PORT   where to listen, QUIC over UDP (default 127.0.0.1:8787)
  --data-dir DIR       where the server's TLS key lives (default ./sotto-server-data).
                       Keep it: clients pin this key, and a new one looks like an
                       impostor to them.
  --debug-view         serve http://ADDR:PORT/debug (plain HTTP on the same port
                       number, TCP), which lists every queued ciphertext.
                       Only allowed on a loopback address.

  keygen --out DIR     create a new server key in DIR (refuses to overwrite) and
                       print its pin. Run it on your own machine, twice: once for
                       the live key, once for the offline backup. See RELEASING.md.";

/// `sotto-server keygen --out DIR`.
fn keygen(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut out = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--out" => out = Some(PathBuf::from(args.next().ok_or("--out needs a folder")?)),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let out = out.ok_or("keygen needs --out DIR")?;
    let id = Identity::create_in(&out)?;
    println!("new server key: {}", out.join("tls-key.pem").display());
    println!("pin: {}", id.pin);
    println!("The key file is secret. The pin is public: it goes in the app's pin list.");
    Ok(())
}

struct Args {
    listen: SocketAddr,
    data_dir: PathBuf,
    config: Config,
}

fn parse_args() -> Result<Args, String> {
    let mut listen: SocketAddr = "127.0.0.1:8787".parse().expect("valid default");
    let mut data_dir = PathBuf::from("sotto-server-data");
    let mut config = Config::default();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--listen" => {
                let v = args.next().ok_or("--listen needs an address")?;
                listen = v.parse().map_err(|e| format!("bad --listen {v}: {e}"))?;
            }
            "--data-dir" => {
                data_dir = args.next().ok_or("--data-dir needs a folder")?.into();
            }
            "--debug-view" => config.debug_view = true,
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if config.debug_view && !listen.ip().is_loopback() {
        return Err("--debug-view is only allowed on a loopback address".into());
    }
    Ok(Args {
        listen,
        data_dir,
        config,
    })
}

fn fail(msg: String) -> ! {
    eprintln!("{msg}");
    std::process::exit(1);
}

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("keygen") {
        if let Err(e) = keygen(std::env::args().skip(2)) {
            eprintln!("{e}\n\n{USAGE}");
            std::process::exit(2);
        }
        return;
    }
    let Args {
        listen,
        data_dir,
        config,
    } = match parse_args() {
        Ok(v) => v,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("{e}\n");
            }
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    let debug_view = config.debug_view;
    let service = Service::new(config);

    let sweeper = service.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60 * 60));
        loop {
            tick.tick().await;
            sweeper.sweep();
        }
    });

    let id = Identity::load_or_create(&data_dir)
        .unwrap_or_else(|e| fail(format!("can't set up the TLS key: {e}")));
    let endpoint = quic::endpoint(listen, &id)
        .unwrap_or_else(|e| fail(format!("can't listen on {listen}: {e}")));
    println!(
        "sotto-server {} listening on sotto://{listen} (QUIC)",
        env!("CARGO_PKG_VERSION")
    );
    println!("server key pin: {}", id.pin);
    println!("  clients on this machine trust it on first connect; elsewhere use");
    println!("  sotto://HOST:PORT#{}", id.pin);

    if debug_view {
        let listener = tokio::net::TcpListener::bind(listen)
            .await
            .unwrap_or_else(|e| fail(format!("can't serve the debug view on {listen}: {e}")));
        println!("debug view: http://{listen}/debug");
        let app = debug_router(service.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
    }

    let served = endpoint.clone();
    tokio::select! {
        () = quic::serve(served, router(service)) => {}
        () = shutdown_signal() => {}
    }
    endpoint.close(0u32.into(), b"shutting down");
    endpoint.wait_idle().await;
}

/// Ctrl-C, or SIGTERM (what service managers and `kill` send). Closing the endpoint
/// tells clients right away instead of letting them time out.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("can listen for SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
