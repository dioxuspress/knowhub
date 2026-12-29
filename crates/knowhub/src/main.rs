//! `knowhub` v1.0.0 unified production entrypoint: runs the full-stack app role by default, or the Pingora 0.9 edge gateway role when `KNOWHUB_ROLE=gateway`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use knowhub_app::config::{AppConfig, Environment};
use knowhub_app::telemetry::init_tracing_subscriber;
use knowhub_app::tls::load_tls_acceptor;
use knowhub_app::{AppState, build_router};
use knowhub_gateway::{GatewayConfig, KnowhubEdgeGateway, spawn_gateway_on_listener};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> ExitCode {
  let role = std::env::var("KNOWHUB_ROLE").unwrap_or_else(|_| "app".to_string());
  if role.eq_ignore_ascii_case("gateway") {
    return run_gateway_role().await;
  }
  run_app_role().await
}

async fn run_gateway_role() -> ExitCode {
  init_tracing_subscriber(Environment::Prod);

  let bind_raw =
    std::env::var("KNOWHUB_GATEWAY_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
  let bind_addr: SocketAddr = match bind_raw.parse() {
    Ok(addr) => addr,
    Err(err) => {
      tracing::error!(raw = %bind_raw, error = %err, "failed to parse KNOWHUB_GATEWAY_BIND");
      return ExitCode::from(2);
    }
  };

  let stable_upstreams = split_csv_env("KNOWHUB_STABLE_UPSTREAMS", "127.0.0.1:8081");
  let canary_upstreams = split_csv_env("KNOWHUB_CANARY_UPSTREAMS", "");
  let canary_weight_percent = std::env::var("KNOWHUB_CANARY_WEIGHT")
    .ok()
    .and_then(|v| v.trim().parse::<u8>().ok())
    .unwrap_or(0);

  let gw = match KnowhubEdgeGateway::new(GatewayConfig {
    stable_upstreams,
    canary_upstreams,
    canary_weight_percent,
    downstream_keepalive_secs: 65,
    upstream_connect_timeout: Duration::from_millis(800),
    upstream_read_timeout: Duration::from_secs(10),
    host_redirects: HashMap::new(),
  }) {
    Ok(g) => g,
    Err(err) => {
      tracing::error!(error = %err, "failed to initialize Pingora edge gateway");
      return ExitCode::from(3);
    }
  };

  gw.run_health_checks_once().await;

  let listener = match TcpListener::bind(bind_addr).await {
    Ok(l) => l,
    Err(err) => {
      tracing::error!(addr = %bind_addr, error = %err, "failed to bind gateway listener");
      return ExitCode::from(4);
    }
  };

  let (bound, shutdown_tx) = match spawn_gateway_on_listener(listener, gw.clone()) {
    Ok(pair) => pair,
    Err(err) => {
      tracing::error!(error = %err, "failed to spawn Pingora listener");
      return ExitCode::from(5);
    }
  };

  tracing::info!(addr = %bound, "knowhub v1.0.0 Pingora edge gateway started");

  let gw_probe = gw.clone();
  let mut shutdown_rx = shutdown_tx.subscribe();
  let probe_handle = tokio::spawn(async move {
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    loop {
      tokio::select! {
        _ = ticker.tick() => {
          gw_probe.run_health_checks_once().await;
        }
        _ = shutdown_rx.changed() => break,
      }
    }
  });

  if let Err(err) = tokio::signal::ctrl_c().await {
    tracing::warn!(error = %err, "failed to listen for ctrl-c signal");
  }
  let _ = shutdown_tx.send(true);
  let _ = probe_handle.await;
  tracing::info!("Pingora edge gateway exited gracefully");
  ExitCode::SUCCESS
}

fn split_csv_env(key: &str, default_val: &str) -> Vec<String> {
  let raw = std::env::var(key).unwrap_or_else(|_| default_val.to_string());
  raw.split(',').map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned).collect()
}

async fn run_app_role() -> ExitCode {
  let config = match AppConfig::from_env() {
    Ok(cfg) => cfg,
    Err(err) => {
      init_tracing_subscriber(Environment::Dev);
      tracing::error!(error = %err, "startup config validation failed");
      return ExitCode::from(2);
    }
  };

  init_tracing_subscriber(config.environment);

  if let Some(tls_paths) = &config.tls
    && let Err(err) = load_tls_acceptor(tls_paths).await
  {
    tracing::error!(error = ?err, "failed to load Rustls TLS/mTLS material");
    return ExitCode::from(3);
  }

  let bind_addr = config.bind_addr;
  let state = match AppState::bootstrap(config).await {
    Ok(s) => s,
    Err(err) => {
      tracing::error!(error = ?err, "failed to bootstrap core subsystems");
      return ExitCode::from(4);
    }
  };

  let listener = match TcpListener::bind(bind_addr).await {
    Ok(l) => l,
    Err(err) => {
      tracing::error!(addr = %bind_addr, error = %err, "failed to bind app listener");
      return ExitCode::from(5);
    }
  };

  tracing::info!(addr = %bind_addr, "knowhub v1.0.0 full-stack app instance ready");

  let state_for_signal = state.clone();
  let app = build_router(state.clone());

  let serve_res =
    axum::serve(listener, app).with_graceful_shutdown(shutdown_signal(state_for_signal)).await;

  state.graceful_close().await;

  if let Err(err) = serve_res {
    tracing::error!(error = %err, "HTTP server exited with error");
    return ExitCode::from(6);
  }
  tracing::info!("background search worker and database pool closed cleanly");
  ExitCode::SUCCESS
}

async fn shutdown_signal(state: AppState) {
  if let Err(err) = tokio::signal::ctrl_c().await {
    tracing::warn!(error = %err, "failed to listen for ctrl-c signal");
  }
  state.set_ready(false);
  tracing::info!(
    in_flight = state.current_in_flight(),
    "shutdown signal received: /readyz set to draining, waiting for in-flight requests"
  );
}
