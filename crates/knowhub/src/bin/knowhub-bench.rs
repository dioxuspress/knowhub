//! `knowhub-bench`: zero-external-dependency offline SLO benchmark and end-to-end verification CLI.
//! Spawns an isolated `knowhub` cluster (Axum + SQLite + Tantivy/Jieba + Dioxus 0.7 SSR + Pingora 0.9),
//! seeds a realistic corpus, measures direct-app vs Pingora-gateway mixed-workload latency (60% API /
//! 25% Tantivy search / 15% Dioxus SSR), verifies Pingora active `/readyz` canary failover and strict
//! CSP headers, and emits structured JSON or human-readable output.

use std::collections::HashMap;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use knowhub::app::auth::TokenPairResponse;
use knowhub::app::config::AppConfig;
use knowhub::app::{AppState, SearchResponse, ServiceMetaResponse, build_router};
use knowhub::bench_harness::{
  BenchmarkReport, IsolatedCluster, WorkloadSpec, run_mixed_load_benchmark,
};
use knowhub::gateway::{GatewayConfig, KnowhubEdgeGateway, spawn_gateway_on_listener};
use reqwest::Client;
use serde::Serialize;
use tokio::net::TcpListener;

#[derive(Debug, Clone, Copy)]
struct CliOptions {
  concurrency: usize,
  requests_per_worker: usize,
  max_p99_ms: u64,
  json_output: bool,
}

#[derive(Debug, Serialize)]
struct CanaryFailoverReport {
  stable_lane_ok: bool,
  canary_lane_ok: bool,
  fallback_lane_ok: bool,
  failover_probe_ms: f64,
}

#[derive(Debug, Serialize)]
struct SecurityAndTelemetryCheck {
  portal_csp_wasm_only: bool,
  portal_csp_no_unsafe_eval: bool,
  hydration_markers_present: bool,
  search_cjk_and_code_hits: usize,
  metrics_route_cardinality_bounded: bool,
  tokio_tasks_instrumented: u64,
  tokio_slow_polls: u64,
}

#[derive(Debug, Serialize)]
struct FullBenchmarkLedger {
  version: String,
  workload: WorkloadSpec,
  seed_articles: usize,
  seed_elapsed_ms: f64,
  direct_app: BenchmarkReport,
  through_pingora: BenchmarkReport,
  pingora_p50_overhead_us: i64,
  pingora_p99_overhead_us: i64,
  slo_max_p99_ms: u64,
  slo_passed: bool,
  canary_failover: CanaryFailoverReport,
  security_and_telemetry: SecurityAndTelemetryCheck,
}

fn parse_args() -> Result<CliOptions, String> {
  let mut verify_only = false;
  let mut json_output = false;
  let mut concurrency: Option<usize> = None;
  let mut requests_per_worker: Option<usize> = None;
  let mut max_p99_ms: Option<u64> = None;

  let mut args = std::env::args().skip(1);
  while let Some(arg) = args.next() {
    match arg.as_str() {
      "--verify-only" => verify_only = true,
      "--json" => json_output = true,
      "--concurrency" => {
        let raw =
          args.next().ok_or_else(|| "--concurrency requires a positive integer".to_string())?;
        concurrency =
          Some(raw.parse::<usize>().map_err(|e| format!("invalid --concurrency '{raw}': {e}"))?);
      }
      "--requests-per-worker" => {
        let raw = args
          .next()
          .ok_or_else(|| "--requests-per-worker requires a positive integer".to_string())?;
        requests_per_worker = Some(
          raw
            .parse::<usize>()
            .map_err(|e| format!("invalid --requests-per-worker '{raw}': {e}"))?,
        );
      }
      "--max-p99-ms" => {
        let raw =
          args.next().ok_or_else(|| "--max-p99-ms requires a positive integer".to_string())?;
        max_p99_ms =
          Some(raw.parse::<u64>().map_err(|e| format!("invalid --max-p99-ms '{raw}': {e}"))?);
      }
      "--help" | "-h" => {
        return Err(
          "Usage: knowhub-bench [--verify-only] [--json] [--concurrency N] [--requests-per-worker M] [--max-p99-ms K]"
            .to_string(),
        );
      }
      other => return Err(format!("unknown argument: {other}")),
    }
  }

  let default_c = if verify_only { 8 } else { 16 };
  let default_r = if verify_only { 25 } else { 125 };
  let default_p99 = if verify_only { 500 } else { 100 };

  Ok(CliOptions {
    concurrency: concurrency.unwrap_or(default_c).max(1),
    requests_per_worker: requests_per_worker.unwrap_or(default_r).max(1),
    max_p99_ms: max_p99_ms.unwrap_or(default_p99).max(1),
    json_output,
  })
}

fn corpus_seeds() -> Vec<(&'static str, &'static str, &'static str, &'static str, Vec<&'static str>)>
{
  vec![
    (
      "knowhub-v1-architecture",
      "KnowHub v1.0 生产级 Rust 全栈与 Pingora 边缘网关架构",
      "零 unwrap 的 Axum 0.8 + Tower 0.5 + SQLx/SeaORM + Tantivy + Dioxus 0.7 SSR + Pingora 0.9 工程参考实现。",
      "## 核心链路\n\n通过 `FromRequestParts`、`AtomicTokenBucket` 与 `KnowhubEdgeGateway` 压低 P99 尾延迟。",
      vec!["pingora", "axum", "architecture"],
    ),
    (
      "tower-lockfree-token-bucket",
      "手写无锁 AtomicTokenBucket 与 Tower 过载丢弃层",
      "用单次 64-bit CAS 合并时间戳与令牌余额，彻底消除热路径互斥锁争用。",
      "通过 `AtomicU64::compare_exchange_weak` 与 `InFlightGuard` 在过载时微秒级快速失败 503/429。",
      vec!["tower", "performance"],
    ),
    (
      "sqlx-seaorm-hybrid-pool",
      "SQLx 与 SeaORM 共享单连接池的事务与动态筛选实践",
      "热路径幂等写入与 CAS 乐观锁走 SQLx，多维游标分页走 SeaORM，杜绝双池竞争。",
      "开启 SQLite WAL 模式并强制 `db_acquire_timeout < request_timeout` 跨层预算。",
      vec!["sqlx", "seaorm", "sqlite"],
    ),
    (
      "argon2-refresh-family-rotation",
      "Argon2id 并发栅栏与 Refresh Token 家族重放吊销机制",
      "通过 `Semaphore` 限制密码哈希阻塞线程池并发，重放旧令牌即刻连坐吊销整个会话家族。",
      "结合 `AuthenticatedUser` 与 `AdminUser` 类型状态提取器把 RBAC 边界前移到编译期。",
      vec!["security", "auth"],
    ),
    (
      "tantivy-jieba-nrt-group-commit",
      "Tantivy + Jieba 专属后台写线程与微批 Group-Commit",
      "独占 OS 线程吸收最多 64 条变更合并单次 fsync，以 `ReloadPolicy::Manual` 提供近实时召回。",
      "采用 `STRING` 字段保证连字符 slug 精确删除，保留代码块内 `FromRequestParts` 标识符。",
      vec!["tantivy", "search", "pingora"],
    ),
    (
      "sse-last-event-id-and-ws-lagged",
      "SSE 断点续传与 WebSocket 滞后消费者自愈设计",
      "有界 `mpsc` 通道让慢客户端反向背压生成器，断连立即终止 Token 生成并清理空讨论室。",
      "捕获 `RecvError::Lagged` 下发重同步事件，避免慢消费者拖垮全房间广播。",
      vec!["tokio", "streaming"],
    ),
    (
      "reqwest-three-state-circuit-breaker",
      "幂等门控重试与三态熔断器防级联雪崩",
      "仅对携带 `Idempotency-Key` 的写请求启用 Full-Jitter 退避重试，熔断开启期本地短路 503。",
      "冷却期满后进入 `HalfOpen` 单探针放行，恢复即刻闭合。",
      vec!["reqwest", "resilience"],
    ),
    (
      "w3c-traceparent-low-cardinality-metrics",
      "W3C TraceContext 跨服务透传与低基数 Prometheus 指标",
      "利用 `MatchedPath` 收敛随机 404 探测至 `route=\"unmatched\"`，并挂载 `tokio-metrics` 监测慢轮询。",
      "严格使用 `Instrument::instrument` 避免跨越 `.await` 持有 `Span::enter()` 守卫。",
      vec!["observability", "metrics"],
    ),
    (
      "dioxus-ssr-strict-csp-hydration",
      "Dioxus 0.7 服务端预渲染与无 unsafe-eval 严格 CSP",
      "仅开放 `'wasm-unsafe-eval'`，并对水合 JSON 执行 `<`/`>`/`&`/U+2028/U+2029 转义封死 `</script>` 注入。",
      "Markdown 原始 HTML 事件降级为纯文本节点，保障渐进增强检索零 XSS。",
      vec!["dioxus", "wasm", "security"],
    ),
    (
      "pingora-canary-active-failover",
      "Pingora 0.9 主动 /readyz 探针与灰度金丝雀无损回退",
      "封顶 HTTP/1.1 Keep-Alive、显式设置上游连接与读超时，金丝雀排空即刻无损切回 stable 泳道。",
      "覆盖伪造 `X-Forwarded-For` 并按 RFC 9113 合并 HTTP/2 多段 `cookie` 头。",
      vec!["pingora", "gateway"],
    ),
    (
      "rustls-aws-lc-mtls-acceptor",
      "Rustls 0.23 与 aws-lc-rs 后量子加密套件服务端配置",
      "显式注入 `aws_lc_rs::default_provider()` 与 `WebPkiClientVerifier`，告别 OpenSSL 历史包袱。",
      "启动期一次性校验 PEM 证书链与私钥完整性，拒绝带病监听。",
      vec!["rustls", "tls"],
    ),
    (
      "isolated-cluster-zero-lock-slo",
      "IsolatedCluster 随机端口并发验收与零锁直方图压测",
      "每协程独占预分配 `Vec::with_capacity` 采样切片，压测完毕统一归并计算精确 P50/P95/P99。",
      "多套集群并行零端口碰撞、零脏数据串扰，作为 CI 发布阻断门禁。",
      vec!["testing", "pingora", "slo"],
    ),
  ]
}

async fn run_canary_failover_check() -> Result<CanaryFailoverReport, String> {
  let client = Client::builder()
    .no_proxy()
    .redirect(reqwest::redirect::Policy::none())
    .build()
    .map_err(|e| format!("failed to build canary check client: {e}"))?;

  let spawn_node = |retries: &str, cli: Client| {
    let retries_owned = retries.to_string();
    async move {
      let cfg = AppConfig::from_pairs([
        ("KNOWHUB_DATABASE_URL", "sqlite::memory:"),
        ("KNOWHUB_SEARCH_WRITER_HEAP_MB", "16"),
        ("KNOWHUB_ARGON2_M_KIB", "1024"),
        ("KNOWHUB_ARGON2_T_COST", "1"),
        ("KNOWHUB_UPSTREAM_MAX_RETRIES", retries_owned.as_str()),
      ])
      .map_err(|e| e.to_string())?;
      let state =
        AppState::bootstrap_with_upstream_client(cfg, cli).await.map_err(|e| format!("{e:?}"))?;
      let app = build_router(state.clone());
      let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
      let addr = listener.local_addr().map_err(|e| e.to_string())?;
      tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
      });
      Ok::<(AppState, String), String>((state, addr.to_string()))
    }
  };

  let (stable_state, stable_addr) = spawn_node("1", client.clone()).await?;
  let (canary_state, canary_addr) = spawn_node("4", client.clone()).await?;

  let gw = KnowhubEdgeGateway::new(GatewayConfig {
    stable_upstreams: vec![stable_addr],
    canary_upstreams: vec![canary_addr],
    canary_weight_percent: 0,
    downstream_keepalive_secs: 30,
    upstream_connect_timeout: Duration::from_millis(500),
    upstream_read_timeout: Duration::from_secs(3),
    host_redirects: HashMap::new(),
  })
  .map_err(|e| e.to_string())?;
  gw.run_health_checks_once().await;

  let gw_listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
  let (gw_addr, shutdown_gw) =
    spawn_gateway_on_listener(gw_listener, gw.clone()).map_err(|e| e.to_string())?;
  let gw_base = format!("http://{gw_addr}");

  let stable_resp =
    client.get(format!("{gw_base}/api/v1/meta")).send().await.map_err(|e| e.to_string())?;
  let stable_lane = stable_resp
    .headers()
    .get("x-knowhub-lane")
    .and_then(|v| v.to_str().ok())
    .unwrap_or("")
    .to_string();
  let stable_meta: ServiceMetaResponse = stable_resp.json().await.map_err(|e| e.to_string())?;
  let stable_lane_ok = stable_lane == "stable" && stable_meta.upstream_max_retries == 1;

  let canary_resp = client
    .get(format!("{gw_base}/api/v1/meta"))
    .header("x-knowhub-canary", "always")
    .send()
    .await
    .map_err(|e| e.to_string())?;
  let canary_lane = canary_resp
    .headers()
    .get("x-knowhub-lane")
    .and_then(|v| v.to_str().ok())
    .unwrap_or("")
    .to_string();
  let canary_meta: ServiceMetaResponse = canary_resp.json().await.map_err(|e| e.to_string())?;
  let canary_lane_ok = canary_lane == "canary" && canary_meta.upstream_max_retries == 4;

  let t_failover = Instant::now();
  canary_state.set_ready(false);
  gw.run_health_checks_once().await;
  let failover_probe_ms = t_failover.elapsed().as_secs_f64() * 1_000.0;

  let fallback_resp = client
    .get(format!("{gw_base}/api/v1/meta"))
    .header("x-knowhub-canary", "always")
    .send()
    .await
    .map_err(|e| e.to_string())?;
  let fallback_lane = fallback_resp
    .headers()
    .get("x-knowhub-lane")
    .and_then(|v| v.to_str().ok())
    .unwrap_or("")
    .to_string();
  let fallback_meta: ServiceMetaResponse = fallback_resp.json().await.map_err(|e| e.to_string())?;
  let fallback_lane_ok =
    fallback_lane == "canary_fallback_stable" && fallback_meta.upstream_max_retries == 1;

  let _ = shutdown_gw.send(true);
  stable_state.graceful_close().await;
  canary_state.graceful_close().await;

  Ok(CanaryFailoverReport { stable_lane_ok, canary_lane_ok, fallback_lane_ok, failover_probe_ms })
}

fn parse_prom_u64(prom_text: &str, metric_name: &str) -> u64 {
  prom_text
    .lines()
    .find_map(|line| {
      let rest = line.strip_prefix(metric_name)?;
      let val_str = rest.trim();
      val_str.parse::<u64>().ok()
    })
    .unwrap_or(0)
}

async fn run_all(opts: CliOptions) -> Result<FullBenchmarkLedger, String> {
  let cluster = IsolatedCluster::spawn_with_admin("bench_admin")
    .await
    .map_err(|e| format!("failed to spawn isolated cluster: {e:?}"))?;
  let gw_base = cluster.gateway_base_url();
  let app_base = cluster.app_base_url();

  let t_seed = Instant::now();
  let reg_resp = cluster
    .client
    .post(format!("{gw_base}/api/v1/auth/register"))
    .json(&serde_json::json!({
      "username": "bench_admin",
      "password": "bench-offline-strong-password"
    }))
    .send()
    .await
    .map_err(|e| format!("register failed: {e}"))?;
  if reg_resp.status().as_u16() != 201 {
    return Err(format!("register returned HTTP {}", reg_resp.status()));
  }
  let token: TokenPairResponse =
    reg_resp.json().await.map_err(|e| format!("decode token failed: {e}"))?;

  let seeds = corpus_seeds();
  let seed_count = seeds.len();
  for (idx, (slug, title, summary, body_md, tags)) in seeds.into_iter().enumerate() {
    let resp = cluster
      .client
      .post(format!("{gw_base}/api/v1/articles"))
      .bearer_auth(&token.access_token)
      .header("idempotency-key", format!("bench-seed-{idx:04}"))
      .json(&serde_json::json!({
        "slug": slug,
        "title": title,
        "summary": summary,
        "body_md": body_md,
        "tags": tags
      }))
      .send()
      .await
      .map_err(|e| format!("seed article '{slug}' failed: {e}"))?;
    if resp.status().as_u16() != 201 {
      return Err(format!("seed article '{slug}' returned HTTP {}", resp.status()));
    }
  }
  let seed_elapsed_ms = t_seed.elapsed().as_secs_f64() * 1_000.0;

  // Warmup pass so connection pools and Tantivy search caches are steady before measurement.
  let warmup_spec = WorkloadSpec { concurrency: opts.concurrency.min(4), requests_per_worker: 5 };
  let _ = run_mixed_load_benchmark(
    &gw_base,
    "knowhub-v1-architecture",
    "Pingora",
    &cluster.client,
    warmup_spec,
  )
  .await
  .map_err(|e| format!("warmup failed: {e:?}"))?;

  let workload =
    WorkloadSpec { concurrency: opts.concurrency, requests_per_worker: opts.requests_per_worker };

  let direct_app = run_mixed_load_benchmark(
    &app_base,
    "knowhub-v1-architecture",
    "Pingora",
    &cluster.client,
    workload,
  )
  .await
  .map_err(|e| format!("direct app benchmark failed: {e:?}"))?;

  let through_pingora = run_mixed_load_benchmark(
    &gw_base,
    "knowhub-v1-architecture",
    "Pingora",
    &cluster.client,
    workload,
  )
  .await
  .map_err(|e| format!("Pingora gateway benchmark failed: {e:?}"))?;

  let slo_passed = through_pingora.verify_slo(Duration::from_millis(opts.max_p99_ms)).is_ok()
    && direct_app.failed_requests == 0;

  // Security, CSP, NRT search, and low-cardinality Prometheus verification.
  let portal_resp = cluster
    .client
    .get(format!("{gw_base}/portal?q=Pingora"))
    .send()
    .await
    .map_err(|e| format!("portal check failed: {e}"))?;
  let csp = portal_resp
    .headers()
    .get("content-security-policy")
    .and_then(|v| v.to_str().ok())
    .unwrap_or("")
    .to_string();
  let portal_html = portal_resp.text().await.map_err(|e| format!("portal body failed: {e}"))?;

  let search_res: SearchResponse = cluster
    .client
    .get(format!("{gw_base}/api/v1/search?q=FromRequestParts"))
    .send()
    .await
    .map_err(|e| format!("search check failed: {e}"))?
    .json()
    .await
    .map_err(|e| format!("search json failed: {e}"))?;

  for i in 0..3 {
    let _ = cluster.client.get(format!("{gw_base}/random-404-cardinality-probe-{i}")).send().await;
  }

  let prom_text = cluster
    .client
    .get(format!("{gw_base}/metrics"))
    .send()
    .await
    .map_err(|e| format!("metrics check failed: {e}"))?
    .text()
    .await
    .map_err(|e| format!("metrics body failed: {e}"))?;

  let security_and_telemetry = SecurityAndTelemetryCheck {
    portal_csp_wasm_only: csp.contains("'wasm-unsafe-eval'"),
    portal_csp_no_unsafe_eval: !csp.contains("'unsafe-eval'"),
    hydration_markers_present: portal_html.contains("data-node-hydration="),
    search_cjk_and_code_hits: search_res.hits.len(),
    metrics_route_cardinality_bounded: !prom_text.contains("random-404-cardinality-probe")
      && prom_text.contains("route=\"unmatched\""),
    tokio_tasks_instrumented: parse_prom_u64(&prom_text, "knowhub_tokio_tasks_instrumented_total "),
    tokio_slow_polls: parse_prom_u64(&prom_text, "knowhub_tokio_task_slow_polls_total "),
  };

  cluster.shutdown().await;

  let canary_failover = run_canary_failover_check().await?;

  let pingora_p50_overhead_us = (through_pingora.p50_us as i64) - (direct_app.p50_us as i64);
  let pingora_p99_overhead_us = (through_pingora.p99_us as i64) - (direct_app.p99_us as i64);

  Ok(FullBenchmarkLedger {
    version: env!("CARGO_PKG_VERSION").to_string(),
    workload,
    seed_articles: seed_count,
    seed_elapsed_ms,
    direct_app,
    through_pingora,
    pingora_p50_overhead_us,
    pingora_p99_overhead_us,
    slo_max_p99_ms: opts.max_p99_ms,
    slo_passed,
    canary_failover,
    security_and_telemetry,
  })
}

#[tokio::main]
async fn main() -> ExitCode {
  let opts = match parse_args() {
    Ok(o) => o,
    Err(msg) => {
      eprintln!("{msg}");
      return ExitCode::from(2);
    }
  };

  let ledger = match run_all(opts).await {
    Ok(l) => l,
    Err(err) => {
      eprintln!("knowhub-bench error: {err}");
      return ExitCode::from(1);
    }
  };

  let all_ok = ledger.slo_passed
    && ledger.canary_failover.stable_lane_ok
    && ledger.canary_failover.canary_lane_ok
    && ledger.canary_failover.fallback_lane_ok
    && ledger.security_and_telemetry.portal_csp_wasm_only
    && ledger.security_and_telemetry.portal_csp_no_unsafe_eval
    && ledger.security_and_telemetry.hydration_markers_present
    && ledger.security_and_telemetry.search_cjk_and_code_hits >= 1
    && ledger.security_and_telemetry.metrics_route_cardinality_bounded;

  if opts.json_output {
    match serde_json::to_string_pretty(&ledger) {
      Ok(s) => println!("{s}"),
      Err(err) => {
        eprintln!("failed to serialize benchmark ledger: {err}");
        return ExitCode::from(1);
      }
    }
  } else {
    println!(
      "knowhub v{} offline SLO benchmark ({} workers x {} reqs = {} reqs/pass)",
      ledger.version,
      ledger.workload.concurrency,
      ledger.workload.requests_per_worker,
      ledger.through_pingora.total_requests
    );
    println!(
      "  Direct Axum app : {:>8.1} req/s | P50 {:>5} us | P95 {:>5} us | P99 {:>5} us | fail {}",
      ledger.direct_app.throughput_rps,
      ledger.direct_app.p50_us,
      ledger.direct_app.p95_us,
      ledger.direct_app.p99_us,
      ledger.direct_app.failed_requests
    );
    println!(
      "  Via Pingora 0.9 : {:>8.1} req/s | P50 {:>5} us | P95 {:>5} us | P99 {:>5} us | fail {}",
      ledger.through_pingora.throughput_rps,
      ledger.through_pingora.p50_us,
      ledger.through_pingora.p95_us,
      ledger.through_pingora.p99_us,
      ledger.through_pingora.failed_requests
    );
    println!(
      "  Canary failover : stable={} canary={} fallback={} ({:.2} ms)",
      ledger.canary_failover.stable_lane_ok,
      ledger.canary_failover.canary_lane_ok,
      ledger.canary_failover.fallback_lane_ok,
      ledger.canary_failover.failover_probe_ms
    );
  }

  if all_ok {
    ExitCode::SUCCESS
  } else {
    eprintln!("knowhub-bench: one or more SLO or security gates failed");
    ExitCode::from(3)
  }
}
