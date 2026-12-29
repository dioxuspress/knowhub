//! Full 12-chapter black-box integration test suite for `knowhub` v1.0.0.
//! Covers RFC 9457 errors, Axum extractors, Tower edge governance (load shedding, rate limiting,
//! deadline timeout, graceful draining), SQLx/SeaORM WAL idempotency & CAS & keyset pagination,
//! Argon2id/JWT refresh family rotation & replay revocation, RBAC ownership, Tantivy/Jieba NRT
//! CJK+code search, SSE Last-Event-ID resume & early-disconnect cancellation, WebSocket room
//! Lagged self-healing & empty-room GC, resilient Reqwest retries & 3-state circuit breaker,
//! W3C TraceContext & low-cardinality Prometheus / `tokio-metrics`, Dioxus 0.7 SSR XSS/CSP,
//! Pingora 0.9 301/canary/readiness failover, parallel `IsolatedCluster` isolation, and mixed SLO.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use knowhub::app::auth::{Role, TokenPairResponse};
use knowhub::app::config::AppConfig;
use knowhub::app::error::ProblemDetails;
use knowhub::app::store::{Article, ArticleListFilter, CreateArticleRequest};
use knowhub::app::stream_hub::{SseChunkPayload, WsRoomEvent};
use knowhub::app::telemetry::init_tracing_subscriber;
use knowhub::app::upstream::{BreakerStateSnapshot, UpstreamSummarizeResponse};
use knowhub::app::{AppState, SearchResponse, ServiceMetaResponse, build_router};
use knowhub::bench_harness::{IsolatedCluster, WorkloadSpec, run_mixed_load_benchmark};
use knowhub::gateway::{GatewayConfig, KnowhubEdgeGateway, spawn_gateway_on_listener};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::Message as TungMessage;

fn test_http_client() -> reqwest::Client {
  reqwest::Client::builder().no_proxy().build().expect("no_proxy client")
}

fn test_no_redirect_client() -> reqwest::Client {
  reqwest::Client::builder()
    .no_proxy()
    .redirect(reqwest::redirect::Policy::none())
    .build()
    .expect("no_redirect no_proxy client")
}

async fn spawn_app_with_pairs<'a, I>(pairs: I) -> (String, AppState)
where
  I: IntoIterator<Item = (&'a str, &'a str)>,
{
  let mut base_pairs: Vec<(String, String)> = vec![
    ("KNOWHUB_DATABASE_URL".to_string(), "sqlite::memory:".to_string()),
    ("KNOWHUB_SEARCH_WRITER_HEAP_MB".to_string(), "16".to_string()),
    ("KNOWHUB_ARGON2_M_KIB".to_string(), "1024".to_string()),
    ("KNOWHUB_ARGON2_T_COST".to_string(), "1".to_string()),
  ];
  for (k, v) in pairs {
    base_pairs.push((k.to_string(), v.to_string()));
  }
  let cfg = AppConfig::from_pairs(base_pairs).expect("valid test config");
  let state =
    AppState::bootstrap_with_upstream_client(cfg, test_http_client()).await.expect("bootstrap");
  let app = build_router(state.clone());
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let addr = listener.local_addr().expect("addr");
  tokio::spawn(async move {
    let _ = axum::serve(listener, app).await;
  });
  (format!("http://{addr}"), state)
}

async fn register_user(
  client: &reqwest::Client,
  base: &str,
  username: &str,
  password: &str,
) -> TokenPairResponse {
  let resp = client
    .post(format!("{base}/api/v1/auth/register"))
    .json(&serde_json::json!({
      "username": username,
      "password": password
    }))
    .send()
    .await
    .expect("register request");
  assert_eq!(resp.status(), 201);
  resp.json().await.expect("token pair")
}

fn parse_sse_data_frames(raw_body: &str) -> Vec<SseChunkPayload> {
  raw_body
    .lines()
    .filter_map(|line| line.strip_prefix("data:"))
    .filter_map(|json_part| serde_json::from_str::<SseChunkPayload>(json_part.trim()).ok())
    .collect()
}

// ============================================================================
// Ch01 + Ch02: Health/Readiness, RFC 9457 Errors, Axum Extractors & Validation
// ============================================================================

#[tokio::test]
async fn health_readiness_transition_and_missing_article_return_rfc9457_problem_json() {
  let (base, state) = spawn_app_with_pairs([]).await;
  let client = test_http_client();

  let ready = client.get(format!("{base}/readyz")).send().await.expect("readyz");
  assert_eq!(ready.status(), 200);

  state.set_ready(false);
  let draining = client.get(format!("{base}/readyz")).send().await.expect("draining");
  assert_eq!(draining.status(), 503);
  assert_eq!(
    draining.headers().get("content-type").and_then(|v| v.to_str().ok()),
    Some("application/problem+json")
  );
  let problem: ProblemDetails = draining.json().await.expect("problem 503");
  assert_eq!(problem.status, 503);

  let miss = client
    .get(format!("{base}/api/v1/articles/non-existent"))
    .send()
    .await
    .expect("missing article");
  assert_eq!(miss.status(), 404);
  let miss_prob: ProblemDetails = miss.json().await.expect("problem 404");
  assert_eq!(miss_prob.title, "Resource Not Found");
  assert!(miss_prob.detail.contains("non-existent"));

  state.graceful_close().await;
}

#[tokio::test]
async fn rejects_wrong_media_type_validation_and_oversized_body_as_problem_json() {
  let (base, state) = spawn_app_with_pairs([("KNOWHUB_MAX_BODY_BYTES", "256")]).await;
  let client = test_http_client();
  let user = register_user(&client, &base, "alice_val", "strong-valid-password").await;

  // 1. Non-JSON Content-Type -> 415 Unsupported Media Type
  let wrong_ct = client
    .post(format!("{base}/api/v1/articles"))
    .bearer_auth(&user.access_token)
    .header("Idempotency-Key", "req-ct-check-01")
    .header("Content-Type", "text/plain")
    .body("hello")
    .send()
    .await
    .expect("wrong ct");
  assert_eq!(wrong_ct.status(), 415);

  // 2. Invalid uppercase slug -> 422 Unprocessable Entity
  let invalid = client
    .post(format!("{base}/api/v1/articles"))
    .bearer_auth(&user.access_token)
    .header("Idempotency-Key", "req-val-check-01")
    .json(&serde_json::json!({
      "slug": "INVALID_SLUG",
      "title": "Valid Title Length",
      "summary": "Valid summary"
    }))
    .send()
    .await
    .expect("invalid slug");
  assert_eq!(invalid.status(), 422);
  let prob: ProblemDetails = invalid.json().await.expect("problem 422");
  assert_eq!(prob.status, 422);

  // 3. Exceeding 256-byte max body -> 413 Payload Too Large
  let huge = client
    .post(format!("{base}/api/v1/articles"))
    .bearer_auth(&user.access_token)
    .header("Idempotency-Key", "req-size-check-01")
    .json(&serde_json::json!({
      "slug": "too-large-doc",
      "title": "Oversized Payload Test Title",
      "summary": "x".repeat(400)
    }))
    .send()
    .await
    .expect("oversized");
  assert_eq!(huge.status(), 413);

  state.graceful_close().await;
}

// ============================================================================
// Ch03: Tower Edge Governance (Rate Limit, Load Shedding, Timeout & Drain)
// ============================================================================

#[tokio::test]
async fn rate_limiter_triggers_429_while_healthz_stays_exempt() {
  let (base, state) = spawn_app_with_pairs([
    ("KNOWHUB_RATE_PER_SEC", "1"),
    ("KNOWHUB_BURST_CAPACITY", "2"),
    ("KNOWHUB_REQUEST_TIMEOUT_MS", "3000"),
  ])
  .await;
  let client = test_http_client();

  let r1 = client
    .get(format!("{base}/api/v1/meta"))
    .header("x-request-id", "trace-custom-01")
    .send()
    .await
    .expect("r1");
  assert_eq!(r1.status(), 200);
  assert_eq!(
    r1.headers().get("x-request-id").and_then(|v| v.to_str().ok()),
    Some("trace-custom-01")
  );

  let r2 = client.get(format!("{base}/api/v1/meta")).send().await.expect("r2");
  assert_eq!(r2.status(), 200);

  let r3 = client.get(format!("{base}/api/v1/meta")).send().await.expect("r3");
  assert_eq!(r3.status(), 429);
  assert!(r3.headers().contains_key("retry-after"));
  let prob: ProblemDetails = r3.json().await.expect("prob 429");
  assert!(prob.request_id.is_some());

  let health = client.get(format!("{base}/healthz")).send().await.expect("healthz");
  assert_eq!(health.status(), 200);

  state.graceful_close().await;
}

#[tokio::test]
async fn enforces_deadline_timeout_and_graceful_shutdown_drains_inflight() {
  let cfg = AppConfig::from_pairs([
    ("KNOWHUB_DATABASE_URL", "sqlite::memory:"),
    ("KNOWHUB_SEARCH_WRITER_HEAP_MB", "16"),
    ("KNOWHUB_ARGON2_M_KIB", "1024"),
    ("KNOWHUB_ARGON2_T_COST", "1"),
    ("KNOWHUB_DB_ACQUIRE_TIMEOUT_MS", "50"),
    ("KNOWHUB_UPSTREAM_CONNECT_TIMEOUT_MS", "30"),
    ("KNOWHUB_UPSTREAM_CALL_TIMEOUT_MS", "80"),
    ("KNOWHUB_REQUEST_TIMEOUT_MS", "150"),
    ("KNOWHUB_MAX_IN_FLIGHT", "8"),
    ("KNOWHUB_BURST_CAPACITY", "50"),
  ])
  .expect("cfg");
  let state =
    AppState::bootstrap_with_upstream_client(cfg, test_http_client()).await.expect("bootstrap");
  let app = build_router(state.clone());

  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let addr = listener.local_addr().expect("addr");
  let (stop_tx, stop_rx) = oneshot::channel::<()>();
  let state_for_shutdown = state.clone();

  let server_task = tokio::spawn(async move {
    axum::serve(listener, app)
      .with_graceful_shutdown(async move {
        let _ = stop_rx.await;
        state_for_shutdown.set_ready(false);
      })
      .await
  });

  let base = format!("http://{addr}");
  let client = test_http_client();

  // 1. Slow request exceeding 150ms deadline -> 504 Gateway Timeout
  let slow =
    client.get(format!("{base}/api/v1/articles?simulate_delay_ms=350")).send().await.expect("slow");
  assert_eq!(slow.status(), 504);

  // 2. Spawn in-flight request, trigger graceful shutdown while active -> drains cleanly with 200
  let req_url = format!("{base}/api/v1/articles?simulate_delay_ms=80");
  let client_for_task = client.clone();
  let in_flight_task = tokio::spawn(async move { client_for_task.get(req_url).send().await });

  while state.current_in_flight() == 0 && !in_flight_task.is_finished() {
    tokio::task::yield_now().await;
  }
  let _ = stop_tx.send(());

  let drained = in_flight_task.await.expect("join client").expect("inflight completed cleanly");
  assert_eq!(drained.status(), 200);
  server_task.await.expect("join server").expect("clean server exit");
  assert_eq!(state.current_in_flight(), 0);

  state.graceful_close().await;
}

#[tokio::test]
async fn load_shedding_returns_503_when_max_in_flight_exceeded() {
  let (base, state) = spawn_app_with_pairs([
    ("KNOWHUB_MAX_IN_FLIGHT", "1"),
    ("KNOWHUB_BURST_CAPACITY", "50"),
    ("KNOWHUB_REQUEST_TIMEOUT_MS", "3000"),
  ])
  .await;
  let client = test_http_client();

  let c1 = client.clone();
  let slow_url = format!("{base}/api/v1/articles?simulate_delay_ms=120");
  let first_task = tokio::spawn(async move { c1.get(slow_url).send().await });

  while state.current_in_flight() == 0 && !first_task.is_finished() {
    tokio::task::yield_now().await;
  }

  let shed = client.get(format!("{base}/api/v1/meta")).send().await.expect("shed");
  assert_eq!(shed.status(), 503);

  let first_resp = first_task.await.expect("join first").expect("first ok");
  assert_eq!(first_resp.status(), 200);
  assert_eq!(state.current_in_flight(), 0);

  state.graceful_close().await;
}

// ============================================================================
// Ch04: SQLx + SeaORM Hybrid Store (WAL, Idempotency, CAS, Cursor & LIKE Escape)
// ============================================================================

#[tokio::test]
async fn sqlite_wal_transactional_idempotency_and_optimistic_cas() {
  let dir = tempfile::tempdir().expect("tempdir");
  let db_path = dir.path().join("knowhub-wal.db");
  let db_url = format!("sqlite://{}", db_path.display());

  let (base, state) = spawn_app_with_pairs([
    ("KNOWHUB_DATABASE_URL", db_url.as_str()),
    ("KNOWHUB_DB_MAX_CONNECTIONS", "4"),
    ("KNOWHUB_DB_ACQUIRE_TIMEOUT_MS", "800"),
    ("KNOWHUB_REQUEST_TIMEOUT_MS", "4000"),
  ])
  .await;
  let client = test_http_client();
  let author = register_user(&client, &base, "author_wal", "wal-strong-password").await;

  let body = serde_json::json!({
    "slug": "sqlx-seaorm-hybrid",
    "title": "SQLx 与 SeaORM 混合架构实战",
    "summary": "热点事务用 SQLx，多维筛选用 SeaORM，零额外连接池开销（含 100% 真实指标）。",
    "body_md": "## 混合架构\n共享同一个 SqlitePool。",
    "tags": ["Rust", "SQLx", "SeaORM"]
  });

  // 1. First idempotent create -> 201 Created + ETag: "v1"
  let r1 = client
    .post(format!("{base}/api/v1/articles"))
    .bearer_auth(&author.access_token)
    .header("idempotency-key", "idem-ch04-0001")
    .json(&body)
    .send()
    .await
    .expect("r1");
  assert_eq!(r1.status(), 201);
  assert_eq!(r1.headers().get("etag").and_then(|v| v.to_str().ok()), Some("\"v1\""));
  let created: Article = r1.json().await.expect("json r1");
  assert_eq!(created.version, 1);
  assert_eq!(created.tags, vec!["rust", "seaorm", "sqlx"]);

  // 2. Identical Idempotency-Key replay -> 200 OK without duplicate insert
  let r2 = client
    .post(format!("{base}/api/v1/articles"))
    .bearer_auth(&author.access_token)
    .header("idempotency-key", "idem-ch04-0001")
    .json(&body)
    .send()
    .await
    .expect("r2");
  assert_eq!(r2.status(), 200);
  let replayed: Article = r2.json().await.expect("json r2");
  assert_eq!(replayed.id, created.id);

  // 3. Same Idempotency-Key with tampered payload -> 409 Conflict
  let mut tampered = body.clone();
  tampered["title"] = serde_json::json!("Tampered Title Payload");
  let r3 = client
    .post(format!("{base}/api/v1/articles"))
    .bearer_auth(&author.access_token)
    .header("idempotency-key", "idem-ch04-0001")
    .json(&tampered)
    .send()
    .await
    .expect("r3");
  assert_eq!(r3.status(), 409);

  // 4. PATCH without If-Match -> 428 Precondition Required
  let patch_body = serde_json::json!({
    "title": "SQLx 与 SeaORM 混合架构实战（第二版）",
    "summary": "补充乐观锁 CAS 版本递增验证。",
    "tags": ["rust", "sqlx"]
  });
  let missing_if_match = client
    .patch(format!("{base}/api/v1/articles/sqlx-seaorm-hybrid"))
    .bearer_auth(&author.access_token)
    .json(&patch_body)
    .send()
    .await
    .expect("patch no if-match");
  assert_eq!(missing_if_match.status(), 428);

  // 5. PATCH with matching If-Match: "v1" -> 200 OK, ETag: "v2"
  let cas_ok = client
    .patch(format!("{base}/api/v1/articles/sqlx-seaorm-hybrid"))
    .bearer_auth(&author.access_token)
    .header("if-match", "\"v1\"")
    .json(&patch_body)
    .send()
    .await
    .expect("cas ok");
  assert_eq!(cas_ok.status(), 200);
  assert_eq!(cas_ok.headers().get("etag").and_then(|v| v.to_str().ok()), Some("\"v2\""));
  let updated: Article = cas_ok.json().await.expect("updated json");
  assert_eq!(updated.version, 2);
  assert_eq!(updated.tags, vec!["rust", "sqlx"]);

  // 6. Stale If-Match: "v1" -> 409 Conflict
  let cas_stale = client
    .patch(format!("{base}/api/v1/articles/sqlx-seaorm-hybrid"))
    .bearer_auth(&author.access_token)
    .header("if-match", "\"v1\"")
    .json(&patch_body)
    .send()
    .await
    .expect("cas stale");
  assert_eq!(cas_stale.status(), 409);

  state.graceful_close().await;
}

#[tokio::test]
async fn seaorm_dynamic_filter_cursor_pagination_and_like_escape() {
  let cfg = AppConfig::from_pairs([
    ("KNOWHUB_DATABASE_URL", "sqlite::memory:"),
    ("KNOWHUB_SEARCH_WRITER_HEAP_MB", "16"),
    ("KNOWHUB_ARGON2_M_KIB", "1024"),
    ("KNOWHUB_ARGON2_T_COST", "1"),
  ])
  .expect("memory cfg");
  let state =
    AppState::bootstrap_with_upstream_client(cfg, test_http_client()).await.expect("bootstrap");

  let (user, _rt) = state
    .store()
    .register_user_with_session("cursor_user", "phc-placeholder", Role::Member, 60_000)
    .await
    .expect("register user");
  let actor = knowhub::app::auth::AuthenticatedUser {
    user_id: user.id,
    username: user.username,
    role: user.role,
  };

  for (idx, slug, summary, tag) in [
    (1, "cursor-post-1", "深入连接池队列数学模型", "sqlx"),
    (2, "cursor-post-2", "100% 命中覆盖索引优化实录", "seaorm"),
    (3, "cursor-post-3", "游标分页彻底消除深翻页退化", "sqlx"),
    (4, "cursor-post-4", "批处理标签加载杜绝 N+1 查询", "axum"),
  ] {
    state
      .store()
      .create_idempotent(
        &actor,
        &format!("idem-seed-0{idx}"),
        CreateArticleRequest {
          slug: slug.to_string(),
          title: format!("存储实战第 {idx} 篇"),
          summary: summary.to_string(),
          body_md: String::new(),
          status: "published".to_string(),
          tags: vec!["rust".to_string(), tag.to_string()],
        },
      )
      .await
      .expect("seed create");
  }

  let page1 = state
    .store()
    .list_filtered(&ArticleListFilter { limit: 2, ..Default::default() })
    .await
    .expect("page1");
  assert_eq!(page1.items.len(), 2);
  assert!(page1.has_more);
  assert!(page1.next_cursor.is_some());

  let page2 = state
    .store()
    .list_filtered(&ArticleListFilter {
      after_id: page1.next_cursor,
      limit: 2,
      ..Default::default()
    })
    .await
    .expect("page2");
  assert_eq!(page2.items.len(), 2);
  assert!(!page2.has_more);
  assert_eq!(page2.next_cursor, None);

  let sqlx_only = state
    .store()
    .list_filtered(&ArticleListFilter {
      tag: Some("sqlx".to_string()),
      limit: 10,
      ..Default::default()
    })
    .await
    .expect("tag filter");
  let slugs: Vec<&str> = sqlx_only.items.iter().map(|a| a.slug.as_str()).collect();
  assert_eq!(slugs, vec!["cursor-post-1", "cursor-post-3"]);

  let literal_percent = state
    .store()
    .list_filtered(&ArticleListFilter {
      q: Some("100%".to_string()),
      limit: 10,
      ..Default::default()
    })
    .await
    .expect("escaped like");
  assert_eq!(literal_percent.items.len(), 1);
  assert_eq!(literal_percent.items[0].slug, "cursor-post-2");

  state.graceful_close().await;
}

// ============================================================================
// Ch05: Argon2id Login, Refresh Token Rotation & Replay Revocation, RBAC
// ============================================================================

#[tokio::test]
async fn refresh_token_family_rotation_login_and_replay_breach_revocation() {
  let (base, state) = spawn_app_with_pairs([("KNOWHUB_BOOTSTRAP_ADMIN", "ops_root")]).await;
  let client = test_http_client();

  // 1. Register member alice_dev
  let pair1 = register_user(&client, &base, "alice_dev", "correct-horse-battery-staple").await;
  assert_eq!(pair1.role, Role::Member);

  // 2. Login rejects wrong password (401) and accepts valid password (200)
  let bad_login = client
    .post(format!("{base}/api/v1/auth/login"))
    .json(&serde_json::json!({
      "username": "alice_dev",
      "password": "wrong-password-attempt"
    }))
    .send()
    .await
    .expect("bad login");
  assert_eq!(bad_login.status(), 401);

  let good_login = client
    .post(format!("{base}/api/v1/auth/login"))
    .json(&serde_json::json!({
      "username": "alice_dev",
      "password": "correct-horse-battery-staple"
    }))
    .send()
    .await
    .expect("good login");
  assert_eq!(good_login.status(), 200);

  // 3. Normal rotation: refresh_1 -> refresh_2
  let rotated = client
    .post(format!("{base}/api/v1/auth/refresh"))
    .json(&serde_json::json!({ "refresh_token": pair1.refresh_token }))
    .send()
    .await
    .expect("rotate 1");
  assert_eq!(rotated.status(), 200);
  let pair2: TokenPairResponse = rotated.json().await.expect("pair2");
  assert_ne!(pair2.refresh_token, pair1.refresh_token);

  // 4. Replay already-consumed refresh_1 -> 401 + entire family revoked
  let replay = client
    .post(format!("{base}/api/v1/auth/refresh"))
    .json(&serde_json::json!({ "refresh_token": pair1.refresh_token }))
    .send()
    .await
    .expect("replay");
  assert_eq!(replay.status(), 401);
  assert!(replay.headers().contains_key("www-authenticate"));

  // 5. Verify family-wide revocation invalidated even the newer refresh_2
  let victim_retry = client
    .post(format!("{base}/api/v1/auth/refresh"))
    .json(&serde_json::json!({ "refresh_token": pair2.refresh_token }))
    .send()
    .await
    .expect("victim retry");
  assert_eq!(victim_retry.status(), 401);

  state.graceful_close().await;
}

#[tokio::test]
async fn enforces_typestate_rbac_ownership_and_admin_delete() {
  let (base, state) = spawn_app_with_pairs([("KNOWHUB_BOOTSTRAP_ADMIN", "ops_root")]).await;
  let client = test_http_client();

  // Unauthenticated create -> 401 Unauthorized
  let unauth = client
    .post(format!("{base}/api/v1/articles"))
    .header("idempotency-key", "idem-unauth-01")
    .json(&serde_json::json!({
      "slug": "rustls-mtls-guide",
      "title": "Rustls 双向认证生产实践",
      "summary": "告别 OpenSSL CVE 泥潭。"
    }))
    .send()
    .await
    .expect("unauth create");
  assert_eq!(unauth.status(), 401);

  let alice = register_user(&client, &base, "alice", "alice-strong-password").await;
  let bob = register_user(&client, &base, "bob", "bob-strong-password").await;
  let admin = register_user(&client, &base, "ops_root", "admin-strong-password").await;
  assert_eq!(admin.role, Role::Admin);

  let create_ok = client
    .post(format!("{base}/api/v1/articles"))
    .bearer_auth(&alice.access_token)
    .header("idempotency-key", "idem-alice-0001")
    .json(&serde_json::json!({
      "slug": "rustls-mtls-guide",
      "title": "Rustls 双向认证生产实践",
      "summary": "告别 OpenSSL CVE 泥潭。",
      "tags": ["rustls", "security"]
    }))
    .send()
    .await
    .expect("alice create");
  assert_eq!(create_ok.status(), 201);

  let bob_patch = client
    .patch(format!("{base}/api/v1/articles/rustls-mtls-guide"))
    .bearer_auth(&bob.access_token)
    .header("if-match", "\"v1\"")
    .json(&serde_json::json!({
      "title": "Bob 越权修改标题",
      "summary": "应当被 RBAC 拦截。"
    }))
    .send()
    .await
    .expect("bob patch");
  assert_eq!(bob_patch.status(), 403);

  let alice_del = client
    .delete(format!("{base}/api/v1/articles/rustls-mtls-guide"))
    .bearer_auth(&alice.access_token)
    .send()
    .await
    .expect("alice del");
  assert_eq!(alice_del.status(), 403);

  let admin_del = client
    .delete(format!("{base}/api/v1/articles/rustls-mtls-guide"))
    .bearer_auth(&admin.access_token)
    .send()
    .await
    .expect("admin del");
  assert_eq!(admin_del.status(), 204);

  state.graceful_close().await;
}

// ============================================================================
// Ch06: Tantivy + Jieba NRT Full-Text Search (CJK + Code Identifiers + Delete)
// ============================================================================

#[tokio::test]
async fn end_to_end_cjk_and_code_bm25_search_with_snippets_and_delete() {
  let dir = tempfile::tempdir().expect("tempdir");
  let index_dir = dir.path().join("tantivy-idx");
  let (base, state) = spawn_app_with_pairs([
    ("KNOWHUB_SEARCH_INDEX_DIR", index_dir.to_str().expect("utf8")),
    ("KNOWHUB_BOOTSTRAP_ADMIN", "ops_root"),
  ])
  .await;
  let client = test_http_client();
  let admin = register_user(&client, &base, "ops_root", "admin-search-password").await;

  for (idx, slug, title, md, tags) in [
    (
      1,
      "axum-extractor-deep-dive",
      "深入剖析 Axum 提取器编译期约束",
      "通过实现 `FromRequestParts` 可以在不消费请求体的前提下完成鉴权。",
      vec!["axum", "rust"],
    ),
    (
      2,
      "tantivy-segment-architecture",
      "Tantivy 倒排索引与不可变段合并原理",
      "单实例 `IndexWriter` 借助后台微批提交与 `IndexReader` 近实时刷新消除锁争用。",
      vec!["tantivy", "search"],
    ),
  ] {
    let resp = client
      .post(format!("{base}/api/v1/articles"))
      .bearer_auth(&admin.access_token)
      .header("idempotency-key", format!("idem-search-000{idx}"))
      .json(&serde_json::json!({
        "slug": slug,
        "title": title,
        "summary": title,
        "body_md": md,
        "tags": tags
      }))
      .send()
      .await
      .expect("create article");
    assert_eq!(resp.status(), 201);
  }

  let code_res: SearchResponse = client
    .get(format!("{base}/api/v1/search?q=FromRequestParts"))
    .send()
    .await
    .expect("search code")
    .json()
    .await
    .expect("search code json");
  assert_eq!(code_res.hits.len(), 1);
  assert_eq!(code_res.hits[0].slug, "axum-extractor-deep-dive");
  assert!(code_res.hits[0].snippet_html.contains("<b>"));

  let cjk_res: SearchResponse = client
    .get(format!("{base}/api/v1/search?q=倒排索引&tag=tantivy"))
    .send()
    .await
    .expect("search cjk")
    .json()
    .await
    .expect("search cjk json");
  assert_eq!(cjk_res.hits.len(), 1);
  assert_eq!(cjk_res.hits[0].slug, "tantivy-segment-architecture");

  let del_resp = client
    .delete(format!("{base}/api/v1/articles/tantivy-segment-architecture"))
    .bearer_auth(&admin.access_token)
    .send()
    .await
    .expect("delete");
  assert_eq!(del_resp.status(), 204);

  let after_del: SearchResponse = client
    .get(format!("{base}/api/v1/search?q=倒排索引"))
    .send()
    .await
    .expect("search after del")
    .json()
    .await
    .expect("json after del");
  assert!(after_del.hits.is_empty());

  state.graceful_close().await;
}

// ============================================================================
// Ch07: SSE Last-Event-ID Resume, Early Cancel & WebSocket Lagged Recovery
// ============================================================================

async fn spawn_stream_seeded_server(room_bcast_cap: &str) -> (String, AppState) {
  let (base, state) = spawn_app_with_pairs([
    ("KNOWHUB_BOOTSTRAP_ADMIN", "ops_root"),
    ("KNOWHUB_STREAM_CHANNEL_CAPACITY", "2"),
    ("KNOWHUB_ROOM_BROADCAST_CAPACITY", room_bcast_cap),
  ])
  .await;
  let client = test_http_client();
  let admin = register_user(&client, &base, "ops_root", "admin-stream-password").await;

  let created = client
    .post(format!("{base}/api/v1/articles"))
    .bearer_auth(&admin.access_token)
    .header("idempotency-key", "idem-stream-article-01")
    .json(&serde_json::json!({
      "slug": "tokio-backpressure-guide",
      "title": "Tokio 有界通道与流控设计",
      "summary": "剖析慢消费者如何撑爆内存以及如何用有界通道传导背压",
      "body_md": "使用 `mpsc::channel` 与 `broadcast` 构建高可靠流式网关。",
      "tags": ["tokio", "streaming"]
    }))
    .send()
    .await
    .expect("seed article");
  assert_eq!(created.status(), 201);

  (base, state)
}

#[tokio::test]
async fn sse_supports_last_event_id_resume_and_404_before_stream() {
  let (base, state) = spawn_stream_seeded_server("16").await;
  let client = test_http_client();

  let missing = client
    .get(format!("{base}/api/v1/articles/non-existent/ask-stream?q=背压"))
    .send()
    .await
    .expect("missing req");
  assert_eq!(missing.status(), 404);

  let first_body = client
    .get(format!(
      "{base}/api/v1/articles/tokio-backpressure-guide/ask-stream?q=如何治理慢消费者&session_id=s-resume-01"
    ))
    .send()
    .await
    .expect("sse req 1")
    .text()
    .await
    .expect("sse text 1");
  let frames_1 = parse_sse_data_frames(&first_body);
  assert_eq!(frames_1.len(), 4);
  assert_eq!(frames_1[0].seq, 1);
  assert!(frames_1[3].done);

  let resumed_body = client
    .get(format!(
      "{base}/api/v1/articles/tokio-backpressure-guide/ask-stream?q=如何治理慢消费者&session_id=s-resume-01"
    ))
    .header("last-event-id", "2")
    .send()
    .await
    .expect("sse resume")
    .text()
    .await
    .expect("sse resume text");
  let frames_2 = parse_sse_data_frames(&resumed_body);
  assert_eq!(frames_2.len(), 2);
  assert_eq!(frames_2[0].seq, 3);
  assert_eq!(frames_2[1].seq, 4);

  state.graceful_close().await;
}

#[tokio::test]
async fn sse_client_early_disconnect_cancels_producer_immediately() {
  let (base, state) = spawn_stream_seeded_server("16").await;
  let client = test_http_client();

  let resp = client
    .get(format!(
      "{base}/api/v1/articles/tokio-backpressure-guide/ask-stream?q=断连测试&delay_ms=40"
    ))
    .send()
    .await
    .expect("slow sse");
  assert_eq!(resp.status(), 200);

  let mut byte_stream = resp.bytes_stream();
  let first_chunk = byte_stream.next().await;
  assert!(first_chunk.is_some());
  drop(byte_stream);

  for _ in 0..25 {
    if state.streams().aborted_generations() >= 1 && state.streams().active_generations() == 0 {
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert_eq!(state.streams().active_generations(), 0);
  assert_eq!(state.streams().aborted_generations(), 1);

  state.graceful_close().await;
}

#[tokio::test]
async fn websocket_room_broadcasts_and_recovers_from_lagged_receiver() {
  let (base, state) = spawn_stream_seeded_server("4").await;
  let ws_base = base.replacen("http://", "ws://", 1);

  let (mut ws_alice, _) = tokio_tungstenite::connect_async(format!(
    "{ws_base}/api/v1/ws/articles/tokio-backpressure-guide?user=alice"
  ))
  .await
  .expect("alice connect");

  let (mut ws_bob, _) = tokio_tungstenite::connect_async(format!(
    "{ws_base}/api/v1/ws/articles/tokio-backpressure-guide?user=bob"
  ))
  .await
  .expect("bob connect");

  assert_eq!(state.streams().active_room_count(), 1);

  let _ = ws_alice.next().await.expect("alice welcome");
  let bob_welcome_raw =
    ws_bob.next().await.expect("bob welcome").expect("bob frame").into_text().expect("utf8");
  let bob_welcome: WsRoomEvent = serde_json::from_str(&bob_welcome_raw).expect("welcome json");
  assert!(matches!(bob_welcome, WsRoomEvent::Welcome { online: 2, .. }));

  ws_alice
    .send(TungMessage::Text(serde_json::json!({ "body": "hello-from-alice" }).to_string().into()))
    .await
    .expect("alice send");
  let _ = ws_alice.next().await.expect("alice self echo");
  let bob_chat_raw =
    ws_bob.next().await.expect("bob chat").expect("bob chat ok").into_text().expect("utf8");
  let bob_chat: WsRoomEvent = serde_json::from_str(&bob_chat_raw).expect("chat json");
  assert!(matches!(
    bob_chat,
    WsRoomEvent::Chat { ref sender, ref body, .. }
    if sender == "alice" && body == "hello-from-alice"
  ));

  for i in 1..=8 {
    state.streams().broadcast_room_message(
      "tokio-backpressure-guide",
      "system",
      &format!("burst-{i}"),
    );
  }

  let mut saw_lagged = false;
  let mut latest_bodies = Vec::new();
  for _ in 0..6 {
    if let Ok(Some(Ok(TungMessage::Text(txt)))) =
      tokio::time::timeout(Duration::from_millis(200), ws_bob.next()).await
    {
      let ev: WsRoomEvent = serde_json::from_str(txt.as_str()).expect("ws event json");
      match ev {
        WsRoomEvent::Lagged { skipped, .. } if skipped >= 1 => saw_lagged = true,
        WsRoomEvent::Chat { body, .. } => latest_bodies.push(body),
        _ => {}
      }
    }
  }
  assert!(saw_lagged, "expected explicit Lagged recovery event");
  assert!(latest_bodies.iter().any(|b| b == "burst-8"));

  let _ = ws_alice.close(None).await;
  let _ = ws_bob.close(None).await;
  for _ in 0..25 {
    if state.streams().active_room_count() == 0 {
      break;
    }
    tokio::time::sleep(Duration::from_millis(15)).await;
  }
  assert_eq!(state.streams().active_room_count(), 0);

  state.graceful_close().await;
}

// ============================================================================
// Ch08: Resilient Reqwest Retries & 3-State Circuit Breaker
// ============================================================================

#[tokio::test]
async fn idempotent_post_retries_transient_5xx_while_non_idempotent_post_never_retries() {
  let upstream_hits = Arc::new(AtomicU32::new(0));
  let hits_for_stub = Arc::clone(&upstream_hits);
  let stub_router = Router::new().route(
    "/v1/summarize",
    post(move || {
      let h = Arc::clone(&hits_for_stub);
      async move {
        let n = h.fetch_add(1, Ordering::AcqRel) + 1;
        if n <= 2 {
          (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "transient overload" })),
          )
            .into_response()
        } else {
          (StatusCode::OK, Json(serde_json::json!({ "tl_dr": format!("AI summary hit #{n}") })))
            .into_response()
        }
      }
    }),
  );

  let stub_listener = TcpListener::bind("127.0.0.1:0").await.expect("stub bind");
  let stub_addr = stub_listener.local_addr().expect("stub addr");
  tokio::spawn(async move {
    let _ = axum::serve(stub_listener, stub_router).await;
  });

  let stub_url = format!("http://{stub_addr}");
  let (base, state) = spawn_app_with_pairs([
    ("KNOWHUB_BOOTSTRAP_ADMIN", "ops_root"),
    ("KNOWHUB_UPSTREAM_URL", stub_url.as_str()),
    ("KNOWHUB_UPSTREAM_MAX_RETRIES", "2"),
    ("KNOWHUB_UPSTREAM_BASE_BACKOFF_MS", "10"),
    ("KNOWHUB_UPSTREAM_MAX_BACKOFF_MS", "30"),
    ("KNOWHUB_BREAKER_FAILURE_THRESHOLD", "10"),
  ])
  .await;
  let client = test_http_client();
  let admin = register_user(&client, &base, "ops_root", "admin-upstream-password").await;

  client
    .post(format!("{base}/api/v1/articles"))
    .bearer_auth(&admin.access_token)
    .header("idempotency-key", "idem-create-01")
    .json(&serde_json::json!({
      "slug": "reqwest-resilience",
      "title": "Reqwest 连接池与重试设计",
      "summary": "拒绝无脑重试非幂等 POST 请求",
      "body_md": "使用 `.no_proxy()` 隔离本地回环代理黑洞。",
      "tags": ["reqwest"]
    }))
    .send()
    .await
    .expect("create");

  let no_idem_resp = client
    .post(format!("{base}/api/v1/articles/reqwest-resilience/summarize"))
    .send()
    .await
    .expect("no idem summarize");
  assert_eq!(no_idem_resp.status(), 503);
  assert_eq!(upstream_hits.load(Ordering::Acquire), 1);

  upstream_hits.store(0, Ordering::Release);
  let idem_resp: UpstreamSummarizeResponse = client
    .post(format!("{base}/api/v1/articles/reqwest-resilience/summarize"))
    .header("idempotency-key", "sum-idem-key-01")
    .send()
    .await
    .expect("idem summarize")
    .json()
    .await
    .expect("idem json");
  assert_eq!(idem_resp.attempts, 3);
  assert_eq!(idem_resp.source, "upstream_ai");
  assert_eq!(upstream_hits.load(Ordering::Acquire), 3);

  state.graceful_close().await;
}

#[tokio::test]
async fn three_state_circuit_breaker_opens_fast_fails_and_recovers_on_half_open_probe() {
  let should_fail = Arc::new(AtomicBool::new(true));
  let upstream_hits = Arc::new(AtomicU32::new(0));
  let fail_flag = Arc::clone(&should_fail);
  let hits_flag = Arc::clone(&upstream_hits);

  let stub_router = Router::new().route(
    "/v1/summarize",
    post(move || {
      let f = Arc::clone(&fail_flag);
      let h = Arc::clone(&hits_flag);
      async move {
        h.fetch_add(1, Ordering::AcqRel);
        if f.load(Ordering::Acquire) {
          StatusCode::BAD_GATEWAY.into_response()
        } else {
          Json(serde_json::json!({ "tl_dr": "recovered half-open probe summary" })).into_response()
        }
      }
    }),
  );

  let stub_listener = TcpListener::bind("127.0.0.1:0").await.expect("stub bind");
  let stub_addr = stub_listener.local_addr().expect("stub addr");
  tokio::spawn(async move {
    let _ = axum::serve(stub_listener, stub_router).await;
  });

  let stub_url = format!("http://{stub_addr}");
  let (base, state) = spawn_app_with_pairs([
    ("KNOWHUB_BOOTSTRAP_ADMIN", "ops_root"),
    ("KNOWHUB_UPSTREAM_URL", stub_url.as_str()),
    ("KNOWHUB_UPSTREAM_MAX_RETRIES", "1"),
    ("KNOWHUB_UPSTREAM_BASE_BACKOFF_MS", "5"),
    ("KNOWHUB_UPSTREAM_MAX_BACKOFF_MS", "10"),
    ("KNOWHUB_BREAKER_FAILURE_THRESHOLD", "2"),
    ("KNOWHUB_BREAKER_OPEN_COOLDOWN_MS", "80"),
  ])
  .await;
  let client = test_http_client();
  let admin = register_user(&client, &base, "ops_root", "admin-breaker-password").await;

  client
    .post(format!("{base}/api/v1/articles"))
    .bearer_auth(&admin.access_token)
    .header("idempotency-key", "idem-breaker-art-01")
    .json(&serde_json::json!({
      "slug": "circuit-breaker-demo",
      "title": "三态熔断器防级联雪崩",
      "summary": "Closed -> Open -> HalfOpen 完整状态机",
      "body_md": "当上游连续报错达到阈值时立即短路保护。",
      "tags": ["resilience"]
    }))
    .send()
    .await
    .expect("create");

  let r1 = client
    .post(format!("{base}/api/v1/articles/circuit-breaker-demo/summarize"))
    .header("idempotency-key", "cb-idem-1")
    .send()
    .await
    .expect("r1");
  assert_eq!(r1.status(), 503);
  assert_eq!(state.upstream().breaker_state(), BreakerStateSnapshot::Open);
  assert_eq!(upstream_hits.load(Ordering::Acquire), 2);

  let r2 = client
    .post(format!("{base}/api/v1/articles/circuit-breaker-demo/summarize"))
    .header("idempotency-key", "cb-idem-2")
    .send()
    .await
    .expect("r2");
  assert_eq!(r2.status(), 503);
  assert_eq!(upstream_hits.load(Ordering::Acquire), 2);

  tokio::time::sleep(Duration::from_millis(95)).await;
  should_fail.store(false, Ordering::Release);
  assert_eq!(state.upstream().breaker_state(), BreakerStateSnapshot::HalfOpen);

  let r3: UpstreamSummarizeResponse = client
    .post(format!("{base}/api/v1/articles/circuit-breaker-demo/summarize"))
    .header("idempotency-key", "cb-idem-3")
    .send()
    .await
    .expect("r3")
    .json()
    .await
    .expect("r3 json");
  assert_eq!(r3.tl_dr, "recovered half-open probe summary");
  assert_eq!(state.upstream().breaker_state(), BreakerStateSnapshot::Closed);
  assert_eq!(upstream_hits.load(Ordering::Acquire), 3);

  state.graceful_close().await;
}

// ============================================================================
// Ch09: W3C TraceContext, Low-Cardinality Prometheus RED & tokio-metrics
// ============================================================================

#[tokio::test]
async fn propagates_w3c_traceparent_to_upstream_and_exports_prometheus_red_and_tokio_metrics() {
  init_tracing_subscriber(knowhub::app::config::Environment::Dev);

  let captured_upstream_tp = Arc::new(Mutex::new(String::new()));
  let tp_sink = Arc::clone(&captured_upstream_tp);

  let stub_router = Router::new().route(
    "/v1/summarize",
    post(move |headers: HeaderMap| {
      let sink = Arc::clone(&tp_sink);
      async move {
        if let Some(tp) = headers.get("traceparent").and_then(|v| v.to_str().ok())
          && let Ok(mut guard) = sink.lock()
        {
          *guard = tp.to_string();
        }
        Json(serde_json::json!({ "tl_dr": "traced summary" }))
      }
    }),
  );

  let stub_listener = TcpListener::bind("127.0.0.1:0").await.expect("stub bind");
  let stub_addr = stub_listener.local_addr().expect("stub addr");
  tokio::spawn(async move {
    let _ = axum::serve(stub_listener, stub_router).await;
  });

  let stub_url = format!("http://{stub_addr}");
  let (base, state) = spawn_app_with_pairs([
    ("KNOWHUB_BOOTSTRAP_ADMIN", "ops_root"),
    ("KNOWHUB_UPSTREAM_URL", stub_url.as_str()),
  ])
  .await;
  let client = test_http_client();
  let admin = register_user(&client, &base, "ops_root", "admin-telemetry-password").await;

  client
    .post(format!("{base}/api/v1/articles"))
    .bearer_auth(&admin.access_token)
    .header("idempotency-key", "idem-tel-01")
    .json(&serde_json::json!({
      "slug": "distributed-tracing-rust",
      "title": "W3C TraceContext 与 Tokio-Metrics 实战",
      "summary": "拒绝跨 await 持有 Entered 守卫",
      "body_md": "使用 `Instrument` Trait 安全挂载异步 Span。",
      "tags": ["tracing", "metrics"]
    }))
    .send()
    .await
    .expect("create");

  let incoming_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
  let incoming_parent_span = "00f067aa0ba902b7";
  let sum_resp = client
    .post(format!("{base}/api/v1/articles/distributed-tracing-rust/summarize"))
    .header("traceparent", format!("00-{incoming_trace_id}-{incoming_parent_span}-01"))
    .header("idempotency-key", "sum-trace-01")
    .send()
    .await
    .expect("summarize");
  assert_eq!(sum_resp.status(), 200);

  let echoed_tp = sum_resp
    .headers()
    .get("traceparent")
    .and_then(|v| v.to_str().ok())
    .expect("response traceparent")
    .to_string();
  let sum_json: UpstreamSummarizeResponse = sum_resp.json().await.expect("sum json");
  assert_eq!(sum_json.trace_id, incoming_trace_id);

  let upstream_received_tp = captured_upstream_tp.lock().expect("lock").clone();
  assert_eq!(upstream_received_tp, echoed_tp);
  assert!(upstream_received_tp.starts_with(&format!("00-{incoming_trace_id}-")));
  assert!(!upstream_received_tp.contains(incoming_parent_span));

  for i in 1..=3 {
    let r404 =
      client.get(format!("{base}/evil-random-probe-{i}-xyz")).send().await.expect("probe 404");
    assert_eq!(r404.status(), 404);
  }

  let prom_text = client
    .get(format!("{base}/metrics"))
    .send()
    .await
    .expect("scrape metrics")
    .text()
    .await
    .expect("metrics text");

  assert!(prom_text.contains(
    "knowhub_http_requests_total{method=\"POST\",route=\"/api/v1/articles/{slug}/summarize\",status_class=\"2xx\"} 1"
  ));
  assert!(prom_text.contains(
    "knowhub_http_requests_total{method=\"GET\",route=\"unmatched\",status_class=\"4xx\"} 3"
  ));
  assert!(!prom_text.contains("evil-random-probe"));
  assert!(prom_text.contains("knowhub_http_request_duration_seconds_bucket{le=\"+Inf\"}"));
  assert!(prom_text.contains("knowhub_tokio_tasks_instrumented_total "));
  assert!(prom_text.contains("knowhub_tokio_task_polls_total "));

  state.graceful_close().await;
}

// ============================================================================
// Ch10: Dioxus 0.7 SSR Portal, Strict CSP & XSS Breakout Prevention
// ============================================================================

#[tokio::test]
async fn dioxus_ssr_portal_renders_articles_enforces_wasm_csp_and_returns_real_404() {
  let (base, state) = spawn_app_with_pairs([("KNOWHUB_BOOTSTRAP_ADMIN", "portal_admin")]).await;
  let client = test_http_client();
  let admin = register_user(&client, &base, "portal_admin", "portal-strong-password").await;

  client
    .post(format!("{base}/api/v1/articles"))
    .bearer_auth(&admin.access_token)
    .header("idempotency-key", "idem-portal-1")
    .json(&serde_json::json!({
      "slug": "dioxus-ssr-hydration",
      "title": "Dioxus 0.7 同构渲染与严格 CSP 架构",
      "summary": "拒绝 </script><script>evil()</script> 闭合攻击",
      "body_md": "## 水合一致性\n\n不能在渲染期直接注入 `<script>evil()</script>` 原始脚本。",
      "tags": ["dioxus", "wasm"]
    }))
    .send()
    .await
    .expect("create");

  let home_resp = client.get(format!("{base}/portal?q=Dioxus")).send().await.expect("get portal");
  assert_eq!(home_resp.status(), 200);
  let csp = home_resp
    .headers()
    .get("content-security-policy")
    .and_then(|v| v.to_str().ok())
    .expect("csp header")
    .to_string();
  assert!(csp.contains("'wasm-unsafe-eval'"));
  assert!(!csp.contains("'unsafe-eval'"));

  let home_html = home_resp.text().await.expect("portal html");
  assert!(home_html.contains("data-node-hydration="));
  assert!(home_html.contains("Dioxus 0.7 同构渲染与严格 CSP 架构"));
  assert!(!home_html.contains("</script><script>evil()</script>"));

  let detail_resp = client
    .get(format!("{base}/portal/articles/dioxus-ssr-hydration"))
    .send()
    .await
    .expect("get detail");
  assert_eq!(detail_resp.status(), 200);
  let detail_html = detail_resp.text().await.expect("detail html");
  assert!(
    detail_html.contains("data-sse-endpoint=\"/api/v1/articles/dioxus-ssr-hydration/ask-stream\"")
  );
  assert!(!detail_html.contains("<script>evil()</script>"));

  let missing_resp =
    client.get(format!("{base}/portal/articles/non-existent-slug")).send().await.expect("get 404");
  assert_eq!(missing_resp.status(), 404);

  state.graceful_close().await;
}

// ============================================================================
// Ch11: Pingora 0.9 Edge Gateway (301 Redirect, Canary Routing, Active Failover)
// ============================================================================

#[tokio::test]
async fn pingora_edge_gateway_routes_canary_and_fails_over_on_readiness_drain() {
  let (stable_base, stable_state) =
    spawn_app_with_pairs([("KNOWHUB_UPSTREAM_MAX_RETRIES", "1")]).await;
  let (canary_base, canary_state) =
    spawn_app_with_pairs([("KNOWHUB_UPSTREAM_MAX_RETRIES", "4")]).await;

  let stable_addr = stable_base.trim_start_matches("http://").to_string();
  let canary_addr = canary_base.trim_start_matches("http://").to_string();

  let mut redirects = HashMap::new();
  redirects.insert("legacy.knowhub.local".to_string(), "https://knowhub.dev".to_string());

  let gw = KnowhubEdgeGateway::new(GatewayConfig {
    stable_upstreams: vec![stable_addr],
    canary_upstreams: vec![canary_addr],
    canary_weight_percent: 0,
    downstream_keepalive_secs: 30,
    upstream_connect_timeout: Duration::from_millis(500),
    upstream_read_timeout: Duration::from_secs(3),
    host_redirects: redirects,
  })
  .expect("gateway");

  gw.run_health_checks_once().await;

  let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("gw bind");
  let (gw_addr, shutdown_gw) =
    spawn_gateway_on_listener(gw_listener, gw.clone()).expect("spawn gw");
  let gw_base = format!("http://{gw_addr}");
  let client = test_no_redirect_client();

  // 1. Legacy host 301 redirect short-circuit
  let redir_resp = client
    .get(format!("{gw_base}/portal?q=rust"))
    .header("Host", "legacy.knowhub.local")
    .send()
    .await
    .expect("redirect");
  assert_eq!(redir_resp.status(), 301);
  assert_eq!(
    redir_resp.headers().get("location").and_then(|v| v.to_str().ok()),
    Some("https://knowhub.dev/portal?q=rust")
  );

  // 2. Default traffic routes to stable lane (retries = 1)
  let normal_resp = client.get(format!("{gw_base}/api/v1/meta")).send().await.expect("normal");
  assert_eq!(normal_resp.status(), 200);
  assert_eq!(
    normal_resp.headers().get("x-knowhub-lane").and_then(|v| v.to_str().ok()),
    Some("stable")
  );
  let normal_meta: ServiceMetaResponse = normal_resp.json().await.expect("meta");
  assert_eq!(normal_meta.upstream_max_retries, 1);

  // 3. Explicit canary header routes to canary lane (retries = 4)
  let canary_resp = client
    .get(format!("{gw_base}/api/v1/meta"))
    .header("x-knowhub-canary", "always")
    .send()
    .await
    .expect("canary");
  assert_eq!(canary_resp.status(), 200);
  assert_eq!(
    canary_resp.headers().get("x-knowhub-lane").and_then(|v| v.to_str().ok()),
    Some("canary")
  );
  let canary_meta: ServiceMetaResponse = canary_resp.json().await.expect("canary meta");
  assert_eq!(canary_meta.upstream_max_retries, 4);

  // 4. Drain canary instance (/readyz -> 503): active probe evicts canary -> lossless fallback to stable
  canary_state.set_ready(false);
  gw.run_health_checks_once().await;

  let fallback_resp = client
    .get(format!("{gw_base}/api/v1/meta"))
    .header("x-knowhub-canary", "always")
    .send()
    .await
    .expect("fallback");
  assert_eq!(fallback_resp.status(), 200);
  assert_eq!(
    fallback_resp.headers().get("x-knowhub-lane").and_then(|v| v.to_str().ok()),
    Some("canary_fallback_stable")
  );
  let fallback_meta: ServiceMetaResponse = fallback_resp.json().await.expect("fallback meta");
  assert_eq!(fallback_meta.upstream_max_retries, 1);

  let _ = shutdown_gw.send(true);
  stable_state.graceful_close().await;
  canary_state.graceful_close().await;
}

// ============================================================================
// Ch12: Parallel IsolatedCluster & Lock-Free Mixed-Workload SLO Benchmark
// ============================================================================

#[tokio::test]
async fn parallel_isolated_clusters_never_collide_on_ports_or_storage() {
  let clusters = futures_util::future::try_join_all(
    (0..4_usize).map(|idx| IsolatedCluster::spawn_with_admin(format!("cluster_admin_{idx}"))),
  )
  .await
  .expect("spawn 4 isolated clusters concurrently");

  let mut set = JoinSet::new();
  for (idx, cluster) in clusters.into_iter().enumerate() {
    set.spawn(async move {
      let admin_name = format!("cluster_admin_{idx}");
      let base = cluster.gateway_base_url();

      let token =
        register_user(&cluster.client, &base, &admin_name, "isolated-cluster-password").await;

      let expected_title = format!("Cluster #{idx} 独立内存库与随机端口验收");
      let create_resp = cluster
        .client
        .post(format!("{base}/api/v1/articles"))
        .bearer_auth(&token.access_token)
        .header("idempotency-key", format!("idem-v1-{idx}"))
        .json(&serde_json::json!({
          "slug": "v1-release-architecture",
          "title": expected_title,
          "summary": "零端口冲突与零脏数据串扰",
          "body_md": "## 并发黑盒验收\n\n每个实例拥有独立 `sqlite::memory:` 与内存 Tantivy 段。",
          "tags": ["testing", "pingora"]
        }))
        .send()
        .await
        .expect("create");
      assert_eq!(create_resp.status(), 201);

      let fetched: Article = cluster
        .client
        .get(format!("{base}/api/v1/articles/v1-release-architecture"))
        .send()
        .await
        .expect("get article")
        .json()
        .await
        .expect("article json");
      assert_eq!(fetched.title, expected_title);

      let portal_html = cluster
        .client
        .get(format!("{base}/portal/articles/v1-release-architecture"))
        .send()
        .await
        .expect("get portal")
        .text()
        .await
        .expect("portal text");
      assert!(portal_html.contains(&expected_title));

      cluster.shutdown().await;
    });
  }

  while let Some(res) = set.join_next().await {
    res.expect("isolated cluster task succeeded");
  }
}

#[tokio::test]
async fn mixed_workload_load_benchmark_through_pingora_meets_v1_slo() {
  let cluster =
    IsolatedCluster::spawn_with_admin("bench_admin").await.expect("spawn bench cluster");
  let base = cluster.gateway_base_url();

  let token = register_user(&cluster.client, &base, "bench_admin", "bench-strong-password").await;

  for i in 1..=3 {
    let slug = if i == 1 {
      "knowhub-v1-architecture".to_string()
    } else {
      format!("pingora-canary-note-{i}")
    };
    let resp = cluster
      .client
      .post(format!("{base}/api/v1/articles"))
      .bearer_auth(&token.access_token)
      .header("idempotency-key", format!("bench-seed-{i}"))
      .json(&serde_json::json!({
        "slug": slug,
        "title": format!("Pingora 边缘网关与全链路性能调优 #{i}"),
        "summary": "预分配本地采样向量消除跨线程锁争用",
        "body_md": "通过 `Vec::with_capacity` 与无锁原子直方图压低 P99 尾延迟。",
        "tags": ["pingora", "performance"]
      }))
      .send()
      .await
      .expect("seed article");
    assert_eq!(resp.status(), 201);
  }

  let report = run_mixed_load_benchmark(
    &base,
    "knowhub-v1-architecture",
    "Pingora",
    &cluster.client,
    WorkloadSpec { concurrency: 10, requests_per_worker: 20 },
  )
  .await
  .expect("benchmark run");

  assert_eq!(report.total_requests, 200);
  assert_eq!(report.failed_requests, 0);
  assert!(report.p99_us >= report.p50_us);
  report.verify_slo(Duration::from_millis(500)).expect("meet v1 P99 SLO");

  let prom_text = cluster
    .client
    .get(format!("{base}/metrics"))
    .send()
    .await
    .expect("metrics")
    .text()
    .await
    .expect("metrics body");
  assert!(prom_text.contains(
    "knowhub_http_requests_total{method=\"GET\",route=\"/api/v1/articles/{slug}\",status_class=\"2xx\"}"
  ));
  assert!(prom_text.contains(
    "knowhub_http_requests_total{method=\"GET\",route=\"/api/v1/search\",status_class=\"2xx\"}"
  ));
  assert!(prom_text.contains(
    "knowhub_http_requests_total{method=\"GET\",route=\"/portal\",status_class=\"2xx\"}"
  ));

  cluster.shutdown().await;
}
