//! `knowhub` v1.0.0 black-box cluster harness and lock-free mixed-workload SLO benchmark suite:
//! 1. `IsolatedCluster`: ephemeral ports (`127.0.0.1:0`) + isolated in-memory SQLite & Tantivy + real Pingora 0.9 edge gateway, enabling zero-interference concurrent tests;
//! 2. `run_mixed_load_benchmark`: each virtual worker writes into a pre-allocated `Vec::with_capacity` sample buffer (zero lock contention on the hot path) and merges after completion to compute exact P50 / P95 / P99 latencies and enforce SLO gates.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use knowhub_app::config::AppConfig;
use knowhub_app::error::AppError;
use knowhub_app::{AppState, build_router};
use knowhub_gateway::{GatewayConfig, KnowhubEdgeGateway, spawn_gateway_on_listener};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

pub struct IsolatedCluster {
  pub state: AppState,
  pub app_addr: SocketAddr,
  pub gateway_addr: SocketAddr,
  pub client: Client,
  shutdown_gateway: watch::Sender<bool>,
}

impl IsolatedCluster {
  pub async fn spawn_with_admin(admin_username: impl Into<String>) -> Result<Self, AppError> {
    let admin_owned = admin_username.into();
    let client = Client::builder()
      .no_proxy()
      .pool_max_idle_per_host(32)
      .build()
      .map_err(|e| AppError::Internal(format!("failed to build benchmark HTTP client: {e}")))?;

    let cfg = AppConfig::from_pairs([
      ("KNOWHUB_DATABASE_URL", "sqlite::memory:"),
      ("KNOWHUB_SEARCH_WRITER_HEAP_MB", "16"),
      ("KNOWHUB_ARGON2_M_KIB", "1024"),
      ("KNOWHUB_ARGON2_T_COST", "1"),
      ("KNOWHUB_RATE_PER_SEC", "10000"),
      ("KNOWHUB_BURST_CAPACITY", "5000"),
      ("KNOWHUB_MAX_IN_FLIGHT", "512"),
      ("KNOWHUB_BOOTSTRAP_ADMIN", admin_owned.as_str()),
    ])
    .map_err(|e| AppError::Internal(format!("failed to build cluster config: {e}")))?;

    let state = AppState::bootstrap_with_upstream_client(cfg, client.clone()).await?;
    let app = build_router(state.clone());

    let app_listener = TcpListener::bind("127.0.0.1:0")
      .await
      .map_err(|e| AppError::Internal(format!("failed to bind app ephemeral port: {e}")))?;
    let app_addr = app_listener
      .local_addr()
      .map_err(|e| AppError::Internal(format!("failed to read app ephemeral port: {e}")))?;
    tokio::spawn(async move {
      let _ = axum::serve(app_listener, app).await;
    });

    let gw = KnowhubEdgeGateway::new(GatewayConfig {
      stable_upstreams: vec![app_addr.to_string()],
      canary_upstreams: Vec::new(),
      canary_weight_percent: 0,
      downstream_keepalive_secs: 60,
      upstream_connect_timeout: Duration::from_millis(500),
      upstream_read_timeout: Duration::from_secs(5),
      host_redirects: HashMap::new(),
    })
    .map_err(|e| AppError::Internal(e.to_string()))?;
    gw.run_health_checks_once().await;

    let gw_listener = TcpListener::bind("127.0.0.1:0")
      .await
      .map_err(|e| AppError::Internal(format!("failed to bind Pingora ephemeral port: {e}")))?;
    let (gateway_addr, shutdown_gateway) =
      spawn_gateway_on_listener(gw_listener, gw).map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(Self { state, app_addr, gateway_addr, client, shutdown_gateway })
  }

  pub fn gateway_base_url(&self) -> String {
    format!("http://{}", self.gateway_addr)
  }

  pub fn app_base_url(&self) -> String {
    format!("http://{}", self.app_addr)
  }

  pub async fn shutdown(self) {
    let _ = self.shutdown_gateway.send(true);
    self.state.graceful_close().await;
  }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct WorkloadSpec {
  pub concurrency: usize,
  pub requests_per_worker: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkReport {
  pub total_requests: usize,
  pub failed_requests: usize,
  pub elapsed_ms: f64,
  pub throughput_rps: f64,
  pub p50_us: u64,
  pub p95_us: u64,
  pub p99_us: u64,
  pub max_us: u64,
}

impl BenchmarkReport {
  pub fn verify_slo(&self, max_p99: Duration) -> Result<(), String> {
    if self.failed_requests > 0 {
      return Err(format!(
        "SLO violation: {} failed requests during benchmark",
        self.failed_requests
      ));
    }
    let limit_us = max_p99.as_micros().min(u128::from(u64::MAX)) as u64;
    if self.p99_us > limit_us {
      return Err(format!(
        "SLO violation: P99 latency {}us exceeded threshold {}us",
        self.p99_us, limit_us
      ));
    }
    Ok(())
  }
}

/// Drives concurrent mixed traffic (60% JSON API read + 25% Tantivy full-text search + 15% Dioxus 0.7 SSR portal render).
pub async fn run_mixed_load_benchmark(
  base_url: &str,
  article_slug: &str,
  search_term: &str,
  client: &Client,
  spec: WorkloadSpec,
) -> Result<BenchmarkReport, AppError> {
  let concurrency = spec.concurrency.max(1);
  let reqs_per_worker = spec.requests_per_worker.max(1);
  let total_expected = concurrency.saturating_mul(reqs_per_worker);

  let url_article = format!("{base_url}/api/v1/articles/{article_slug}");
  let url_search = format!("{base_url}/api/v1/search?q={search_term}");
  let url_portal = format!("{base_url}/portal?q={search_term}");

  let wall_start = Instant::now();
  let mut join_set = JoinSet::new();

  for worker_id in 0..concurrency {
    let cli = client.clone();
    let u_art = url_article.clone();
    let u_srch = url_search.clone();
    let u_port = url_portal.clone();

    join_set.spawn(async move {
      let mut samples_us = Vec::with_capacity(reqs_per_worker);
      let mut failures = 0_usize;

      for step in 0..reqs_per_worker {
        let selector = (worker_id.wrapping_mul(31).wrapping_add(step)) % 20;
        let target_url = if selector < 12 {
          &u_art
        } else if selector < 17 {
          &u_srch
        } else {
          &u_port
        };

        let t0 = Instant::now();
        match cli.get(target_url).send().await {
          Ok(resp) => {
            let ok_status = resp.status().is_success();
            let body_ok = resp.bytes().await.is_ok();
            let cost_us = t0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
            samples_us.push(cost_us);
            if !ok_status || !body_ok {
              failures = failures.saturating_add(1);
            }
          }
          Err(_) => {
            let cost_us = t0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
            samples_us.push(cost_us);
            failures = failures.saturating_add(1);
          }
        }
      }
      (samples_us, failures)
    });
  }

  let mut all_samples = Vec::with_capacity(total_expected);
  let mut total_failures = 0_usize;
  while let Some(joined) = join_set.join_next().await {
    let (mut worker_samples, worker_failures) =
      joined.map_err(|e| AppError::Internal(format!("benchmark worker panicked: {e}")))?;
    all_samples.append(&mut worker_samples);
    total_failures = total_failures.saturating_add(worker_failures);
  }

  let elapsed = wall_start.elapsed();
  all_samples.sort_unstable();

  let total_requests = all_samples.len();
  let throughput_rps = if elapsed.as_secs_f64() > 0.0 {
    (total_requests as f64) / elapsed.as_secs_f64()
  } else {
    total_requests as f64
  };

  Ok(BenchmarkReport {
    total_requests,
    failed_requests: total_failures,
    elapsed_ms: elapsed.as_secs_f64() * 1_000.0,
    throughput_rps,
    p50_us: percentile_sorted(&all_samples, 50.0),
    p95_us: percentile_sorted(&all_samples, 95.0),
    p99_us: percentile_sorted(&all_samples, 99.0),
    max_us: all_samples.last().copied().unwrap_or(0),
  })
}

fn percentile_sorted(sorted: &[u64], pct: f64) -> u64 {
  if sorted.is_empty() {
    return 0;
  }
  let clamped = pct.clamp(0.0, 100.0) / 100.0;
  let rank = ((sorted.len() as f64) * clamped).ceil() as usize;
  let idx = rank.saturating_sub(1).min(sorted.len() - 1);
  sorted[idx]
}
