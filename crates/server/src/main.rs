//! `sotto-server`: runs Sotto's server-side services in one binary.
//!
//! ```text
//! sotto-server [--listen 127.0.0.1:8787] [--debug-view]
//! ```
//!
//! Milestone 3 serves the delivery service over plain HTTP for local development.
//! Request logging is off: the server prints its address at startup and nothing else.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::time::Duration;

use sotto_delivery::{router, Config, Service};

const USAGE: &str = "usage: sotto-server [--listen ADDR:PORT] [--debug-view]

  --listen ADDR:PORT   where to listen (default 127.0.0.1:8787)
  --debug-view         serve /debug, which lists every queued ciphertext.
                       Only allowed on a loopback address.";

fn parse_args() -> Result<(SocketAddr, Config), String> {
    let mut listen: SocketAddr = "127.0.0.1:8787".parse().expect("valid default");
    let mut config = Config::default();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--listen" => {
                let v = args.next().ok_or("--listen needs an address")?;
                listen = v.parse().map_err(|e| format!("bad --listen {v}: {e}"))?;
            }
            "--debug-view" => config.debug_view = true,
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if config.debug_view && !listen.ip().is_loopback() {
        return Err("--debug-view is only allowed on a loopback address".into());
    }
    Ok((listen, config))
}

#[tokio::main]
async fn main() {
    let (listen, config) = match parse_args() {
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

    let listener = match tokio::net::TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("can't listen on {listen}: {e}");
            std::process::exit(1);
        }
    };
    println!(
        "sotto-server {} listening on http://{listen}",
        env!("CARGO_PKG_VERSION")
    );
    if debug_view {
        println!("debug view: http://{listen}/debug");
    }
    let app = router(service);
    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
    {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}
