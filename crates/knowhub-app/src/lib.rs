//! `knowhub-app` v1.0.0 pure-Rust full-stack knowledge community & AI streaming backend:
//! Axum 0.8 + Tower 0.5 edge governance + SQLx/SeaORM hybrid store + Argon2id/JWT rotation +
//! Rustls TLS/mTLS + Tantivy/Jieba NRT search + SSE/WebSocket streaming hub + resilient Reqwest
//! upstream circuit breaker + W3C TraceContext / Prometheus / `tokio-metrics` + Dioxus 0.7 SSR.

pub mod auth;
pub mod config;
pub mod error;
pub mod extract;
pub mod middleware;
pub mod portal;
pub mod search;
pub mod store;
pub mod stream_hub;
pub mod telemetry;
pub mod tls;
pub mod upstream;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{DefaultBodyLimit, FromRef, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::auth::{
  AdminUser, AuthEngine, AuthenticatedUser, CredentialsRequest, RefreshRequest, Role,
  TokenPairResponse,
};
use crate::config::{AppConfig, Environment};
use crate::error::AppError;
use crate::extract::{IdempotencyKey, IfMatchVersion, RequestId, ValidatedJson};
use crate::middleware::{EdgeGovernanceLayer, propagate_matched_route};
use crate::portal::{
  PortalInitialProps, into_portal_html_response, render_markdown_safe, render_portal_document,
};
use crate::search::{SearchHit, SearchQuery, SearchService};
use crate::store::{
  Article, ArticleListFilter, CreateArticleRequest, CursorPage, StorageRepo, UpdateArticleRequest,
  UpsertOutcome,
};
use crate::stream_hub::{AskStreamQuery, StreamHub, WsRoomQuery};
use crate::telemetry::{TelemetryRegistry, TraceContext};
use crate::upstream::{
  BreakerStateSnapshot, UpstreamConfig, UpstreamConnector, UpstreamSummarizeResponse,
};

#[derive(Clone)]
pub struct AppState {
  inner: Arc<AppStateInner>,
  store: Arc<StorageRepo>,
  auth: Arc<AuthEngine>,
  search: Arc<SearchService>,
  streams: Arc<StreamHub>,
  upstream: Arc<UpstreamConnector>,
  telemetry: Arc<TelemetryRegistry>,
}

struct AppStateInner {
  config: AppConfig,
  ready: AtomicBool,
  governance: EdgeGovernanceLayer,
}

impl AppState {
  pub async fn bootstrap(config: AppConfig) -> Result<Self, AppError> {
    let upstream_cfg = build_upstream_config(&config);
    let connector = UpstreamConnector::new(upstream_cfg)?;
    Self::bootstrap_with_connector(config, connector).await
  }

  pub async fn bootstrap_with_upstream_client(
    config: AppConfig,
    http_client: reqwest::Client,
  ) -> Result<Self, AppError> {
    let upstream_cfg = build_upstream_config(&config);
    let connector = UpstreamConnector::with_client(http_client, upstream_cfg);
    Self::bootstrap_with_connector(config, connector).await
  }

  async fn bootstrap_with_connector(
    config: AppConfig,
    connector: UpstreamConnector,
  ) -> Result<Self, AppError> {
    let store = StorageRepo::connect_and_migrate(
      &config.database_url,
      config.db_max_connections.get(),
      Duration::from_millis(config.db_acquire_timeout_ms.get()),
    )
    .await?;

    let existing_published = store.list_all_published().await?;
    let search = SearchService::open(
      config.search_index_dir.as_deref(),
      config.search_writer_heap_mb.get(),
      config.search_queue_capacity.get(),
      &existing_published,
    )?;

    let auth = AuthEngine::new(
      config.jwt_secret.expose_secret(),
      config.access_ttl_secs.get(),
      config.refresh_ttl_secs.get(),
      config.argon2_m_cost_kib.get(),
      config.argon2_t_cost.get(),
    )?;

    let streams = StreamHub::new(
      config.stream_channel_capacity.get(),
      config.room_broadcast_capacity.get(),
      Duration::from_millis(config.ws_send_timeout_ms.get()),
    );

    let telemetry = Arc::new(TelemetryRegistry::new());
    let governance = EdgeGovernanceLayer::new(
      config.max_in_flight.get(),
      config.rate_per_sec.get(),
      config.burst_capacity.get(),
      Duration::from_millis(config.request_timeout_ms.get()),
      Arc::clone(&telemetry),
    );

    Ok(Self {
      inner: Arc::new(AppStateInner { config, ready: AtomicBool::new(true), governance }),
      store: Arc::new(store),
      auth: Arc::new(auth),
      search: Arc::new(search),
      streams: Arc::new(streams),
      upstream: Arc::new(connector),
      telemetry,
    })
  }

  pub fn set_ready(&self, is_ready: bool) {
    self.inner.ready.store(is_ready, Ordering::Release);
  }

  pub fn is_ready(&self) -> bool {
    self.inner.ready.load(Ordering::Acquire)
  }

  pub fn current_in_flight(&self) -> usize {
    self.inner.governance.current_in_flight()
  }

  pub fn store(&self) -> &Arc<StorageRepo> {
    &self.store
  }

  pub fn search(&self) -> &Arc<SearchService> {
    &self.search
  }

  pub fn streams(&self) -> &Arc<StreamHub> {
    &self.streams
  }

  pub fn upstream(&self) -> &Arc<UpstreamConnector> {
    &self.upstream
  }

  pub fn telemetry(&self) -> &Arc<TelemetryRegistry> {
    &self.telemetry
  }

  pub fn config(&self) -> &AppConfig {
    &self.inner.config
  }

  pub async fn graceful_close(&self) {
    self.search.shutdown().await;
    self.store.pool().close().await;
  }
}

fn build_upstream_config(config: &AppConfig) -> UpstreamConfig {
  UpstreamConfig {
    base_url: config.upstream_base_url.clone(),
    connect_timeout: Duration::from_millis(config.upstream_connect_timeout_ms.get()),
    read_timeout: Duration::from_millis(config.upstream_read_timeout_ms.get()),
    call_timeout: Duration::from_millis(config.upstream_call_timeout_ms.get()),
    max_retries: config.upstream_max_retries,
    base_backoff: Duration::from_millis(config.upstream_base_backoff_ms.get()),
    max_backoff: Duration::from_millis(config.upstream_max_backoff_ms.get()),
    failure_threshold: config.breaker_failure_threshold.get(),
    open_cooldown: Duration::from_millis(config.breaker_open_cooldown_ms.get()),
  }
}

impl FromRef<AppState> for Arc<StorageRepo> {
  fn from_ref(input: &AppState) -> Self {
    Arc::clone(&input.store)
  }
}

impl FromRef<AppState> for Arc<AuthEngine> {
  fn from_ref(input: &AppState) -> Self {
    Arc::clone(&input.auth)
  }
}

impl FromRef<AppState> for Arc<SearchService> {
  fn from_ref(input: &AppState) -> Self {
    Arc::clone(&input.search)
  }
}

impl FromRef<AppState> for Arc<StreamHub> {
  fn from_ref(input: &AppState) -> Self {
    Arc::clone(&input.streams)
  }
}

impl FromRef<AppState> for Arc<UpstreamConnector> {
  fn from_ref(input: &AppState) -> Self {
    Arc::clone(&input.upstream)
  }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthResponse {
  pub status: String,
  pub service: String,
  pub version: String,
  pub request_id: String,
  pub trace_id: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceMetaResponse {
  pub environment: String,
  pub upstream_breaker: BreakerStateSnapshot,
  pub upstream_max_retries: u32,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct SearchResponse {
  pub query: String,
  pub hits: Vec<SearchHit>,
}

#[derive(Debug, Default, Deserialize)]
pub struct PortalQuery {
  #[serde(default)]
  pub q: String,
}

pub fn build_router(state: AppState) -> Router {
  let body_limit = state.config().max_body_bytes.get();
  let governance = state.inner.governance.clone();

  Router::new()
    .route("/healthz", get(liveness_handler))
    .route("/readyz", get(readiness_handler))
    .route("/metrics", get(metrics_handler))
    .route("/portal", get(portal_index_handler))
    .route("/portal/articles/{slug}", get(portal_article_handler))
    .route("/api/v1/meta", get(meta_handler))
    .route("/api/v1/auth/register", post(register_handler))
    .route("/api/v1/auth/login", post(login_handler))
    .route("/api/v1/auth/refresh", post(refresh_handler))
    .route("/api/v1/articles", get(list_articles).post(create_article))
    .route("/api/v1/articles/{slug}", get(get_article).patch(update_article).delete(delete_article))
    .route("/api/v1/articles/{slug}/ask-stream", get(ask_article_stream))
    .route("/api/v1/articles/{slug}/summarize", post(summarize_article_handler))
    .route("/api/v1/ws/articles/{slug}", get(ws_article_room))
    .route("/api/v1/search", get(search_articles))
    .route_layer(axum::middleware::from_fn(propagate_matched_route))
    .layer(DefaultBodyLimit::max(body_limit))
    .layer(governance)
    .with_state(state)
}

async fn portal_index_handler(
  State(state): State<AppState>,
  trace: TraceContext,
  Query(query): Query<PortalQuery>,
) -> Result<Response, AppError> {
  let articles = state.store.list_all_published().await?;
  let trimmed_q = query.q.trim().to_string();
  let search_hits = if trimmed_q.is_empty() {
    Vec::new()
  } else {
    state.search.search(&SearchQuery { q: trimmed_q.clone(), tag: None, limit: 10 })?
  };

  let props = PortalInitialProps {
    active_query: trimmed_q,
    articles,
    search_hits,
    selected_article: None,
    rendered_body_html: None,
    trace_id: trace.trace_id,
  };
  let html_doc = render_portal_document("KnowHub · Rust 全栈知识社区", props)?;
  Ok(into_portal_html_response(StatusCode::OK, html_doc))
}

async fn portal_article_handler(
  State(state): State<AppState>,
  trace: TraceContext,
  Path(slug): Path<String>,
) -> Result<Response, AppError> {
  let Some(article) = state.store.get_by_slug(&slug).await? else {
    let not_found_doc = render_portal_document(
      "404 未找到文章 · KnowHub",
      PortalInitialProps {
        active_query: String::new(),
        articles: Vec::new(),
        search_hits: Vec::new(),
        selected_article: None,
        rendered_body_html: None,
        trace_id: trace.trace_id,
      },
    )?;
    return Ok(into_portal_html_response(StatusCode::NOT_FOUND, not_found_doc));
  };

  let safe_body = render_markdown_safe(&article.body_md);
  let title = format!("{} · KnowHub", article.title);
  let props = PortalInitialProps {
    active_query: String::new(),
    articles: Vec::new(),
    search_hits: Vec::new(),
    selected_article: Some(article),
    rendered_body_html: Some(safe_body),
    trace_id: trace.trace_id,
  };
  let html_doc = render_portal_document(&title, props)?;
  Ok(into_portal_html_response(StatusCode::OK, html_doc))
}

fn with_etag(status: StatusCode, article: Article) -> Response {
  let etag = format!("\"v{}\"", article.version);
  let mut resp = (status, Json(article)).into_response();
  if let Ok(hv) = HeaderValue::from_str(&etag) {
    resp.headers_mut().insert(header::ETAG, hv);
  }
  resp
}

async fn liveness_handler(
  RequestId(req_id): RequestId,
  trace: TraceContext,
) -> Json<HealthResponse> {
  Json(HealthResponse {
    status: "ok".to_string(),
    service: "knowhub".to_string(),
    version: env!("CARGO_PKG_VERSION").to_string(),
    request_id: req_id.into_string(),
    trace_id: trace.trace_id,
  })
}

async fn readiness_handler(
  State(state): State<AppState>,
  RequestId(req_id): RequestId,
  trace: TraceContext,
) -> Result<Json<HealthResponse>, AppError> {
  if !state.is_ready() {
    return Err(AppError::ServiceUnavailable("节点正在排空存量连接，暂停接收新流量".to_string()));
  }
  state.store.ping().await?;
  Ok(Json(HealthResponse {
    status: "ready".to_string(),
    service: "knowhub".to_string(),
    version: env!("CARGO_PKG_VERSION").to_string(),
    request_id: req_id.into_string(),
    trace_id: trace.trace_id,
  }))
}

async fn metrics_handler(State(state): State<AppState>) -> Response {
  let body =
    state.telemetry.render_prometheus(state.current_in_flight(), state.upstream.breaker_state());
  let mut resp = (StatusCode::OK, body).into_response();
  resp.headers_mut().insert(
    header::CONTENT_TYPE,
    HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
  );
  resp
}

async fn meta_handler(State(state): State<AppState>) -> Json<ServiceMetaResponse> {
  let cfg = state.config();
  let env_name = match cfg.environment {
    Environment::Dev => "dev",
    Environment::Prod => "prod",
  };
  Json(ServiceMetaResponse {
    environment: env_name.to_string(),
    upstream_breaker: state.upstream.breaker_state(),
    upstream_max_retries: cfg.upstream_max_retries,
  })
}

async fn register_handler(
  State(state): State<AppState>,
  ValidatedJson(req): ValidatedJson<CredentialsRequest>,
) -> Result<(StatusCode, Json<TokenPairResponse>), AppError> {
  let normalized = req.username.trim().to_lowercase();
  let role =
    if state.config().bootstrap_admin_user.as_deref().is_some_and(|admin| admin == normalized) {
      Role::Admin
    } else {
      Role::Member
    };

  let phc = state.auth.hash_password(req.password).await?;
  let (user, refresh_token) = state
    .store
    .register_user_with_session(&normalized, &phc, role, state.auth.refresh_ttl_ms())
    .await?;
  let access_token = state.auth.sign_access_token(user.id, &user.username, user.role)?;

  Ok((
    StatusCode::CREATED,
    Json(TokenPairResponse {
      access_token,
      refresh_token,
      token_type: "Bearer".to_string(),
      expires_in_secs: state.auth.access_ttl_secs(),
      role: user.role,
    }),
  ))
}

async fn login_handler(
  State(state): State<AppState>,
  ValidatedJson(req): ValidatedJson<CredentialsRequest>,
) -> Result<Json<TokenPairResponse>, AppError> {
  let Some(user) = state.store.find_user_by_username(&req.username).await? else {
    return Err(AppError::Unauthorized("用户名或密码错误".to_string()));
  };
  let valid = state.auth.verify_password(req.password, user.password_phc).await?;
  if !valid {
    return Err(AppError::Unauthorized("用户名或密码错误".to_string()));
  };
  let refresh_token =
    state.store.start_refresh_family(user.id, state.auth.refresh_ttl_ms()).await?;
  let access_token = state.auth.sign_access_token(user.id, &user.username, user.role)?;

  Ok(Json(TokenPairResponse {
    access_token,
    refresh_token,
    token_type: "Bearer".to_string(),
    expires_in_secs: state.auth.access_ttl_secs(),
    role: user.role,
  }))
}

async fn refresh_handler(
  State(state): State<AppState>,
  ValidatedJson(req): ValidatedJson<RefreshRequest>,
) -> Result<Json<TokenPairResponse>, AppError> {
  let (user, next_refresh) =
    state.store.rotate_refresh_token(&req.refresh_token, state.auth.refresh_ttl_ms()).await?;
  let access_token = state.auth.sign_access_token(user.user_id, &user.username, user.role)?;

  Ok(Json(TokenPairResponse {
    access_token,
    refresh_token: next_refresh,
    token_type: "Bearer".to_string(),
    expires_in_secs: state.auth.access_ttl_secs(),
    role: user.role,
  }))
}

async fn list_articles(
  State(store): State<Arc<StorageRepo>>,
  Query(filter): Query<ArticleListFilter>,
) -> Result<Json<CursorPage<Article>>, AppError> {
  if filter.simulate_delay_ms > 0 {
    tokio::time::sleep(Duration::from_millis(filter.simulate_delay_ms.min(10_000))).await;
  }
  Ok(Json(store.list_filtered(&filter).await?))
}

async fn get_article(
  State(store): State<Arc<StorageRepo>>,
  Path(slug): Path<String>,
) -> Result<Response, AppError> {
  let article =
    store.get_by_slug(&slug).await?.ok_or(AppError::NotFound { resource: "article", id: slug })?;
  Ok(with_etag(StatusCode::OK, article))
}

async fn create_article(
  State(state): State<AppState>,
  actor: AuthenticatedUser,
  idem_key: IdempotencyKey,
  ValidatedJson(payload): ValidatedJson<CreateArticleRequest>,
) -> Result<Response, AppError> {
  let (outcome, article) =
    state.store.create_idempotent(&actor, idem_key.as_str(), payload).await?;
  if outcome == UpsertOutcome::Created {
    state.search.upsert_article(article.clone()).await?;
  }
  let status = match outcome {
    UpsertOutcome::Created => StatusCode::CREATED,
    UpsertOutcome::IdempotentReplay => StatusCode::OK,
  };
  Ok(with_etag(status, article))
}

async fn update_article(
  State(state): State<AppState>,
  actor: AuthenticatedUser,
  Path(slug): Path<String>,
  IfMatchVersion(expected_version): IfMatchVersion,
  ValidatedJson(payload): ValidatedJson<UpdateArticleRequest>,
) -> Result<Response, AppError> {
  let updated = state.store.update_with_cas(&actor, &slug, expected_version, payload).await?;
  state.search.upsert_article(updated.clone()).await?;
  Ok(with_etag(StatusCode::OK, updated))
}

async fn delete_article(
  State(state): State<AppState>,
  _admin: AdminUser,
  Path(slug): Path<String>,
) -> Result<StatusCode, AppError> {
  state.store.delete_by_slug(&slug).await?;
  state.search.delete_article(slug).await?;
  Ok(StatusCode::NO_CONTENT)
}

async fn search_articles(
  State(search): State<Arc<SearchService>>,
  Query(query): Query<SearchQuery>,
) -> Result<Json<SearchResponse>, AppError> {
  let q_echo = query.q.trim().to_string();
  let hits = search.search(&query)?;
  Ok(Json(SearchResponse { query: q_echo, hits }))
}

async fn ask_article_stream(
  State(state): State<AppState>,
  Path(slug): Path<String>,
  headers: HeaderMap,
  Query(query): Query<AskStreamQuery>,
) -> Result<Response, AppError> {
  let trimmed_q = query.q.trim();
  if trimmed_q.is_empty() || trimmed_q.chars().count() > 256 {
    return Err(AppError::BadRequest("查询参数 q 长度需在 1..=256 个字符之间".to_string()));
  }
  let article = state
    .store
    .get_by_slug(&slug)
    .await?
    .ok_or(AppError::NotFound { resource: "article", id: slug })?;
  let last_event_id = match headers.get("last-event-id") {
    Some(hv) => {
      let s = hv
        .to_str()
        .map_err(|_| AppError::BadRequest("Last-Event-ID 需为合法 ASCII 数字".to_string()))?;
      Some(
        s.trim()
          .parse::<u64>()
          .map_err(|_| AppError::BadRequest("Last-Event-ID 需为非负整数序号".to_string()))?,
      )
    }
    None => None,
  };
  Ok(
    state
      .streams
      .build_ai_sse_stream(
        article,
        trimmed_q.to_string(),
        query.session_id,
        last_event_id,
        query.delay_ms,
      )
      .into_response(),
  )
}

async fn summarize_article_handler(
  State(state): State<AppState>,
  RequestId(req_id): RequestId,
  trace: TraceContext,
  Path(slug): Path<String>,
  headers: HeaderMap,
) -> Result<Json<UpstreamSummarizeResponse>, AppError> {
  let article = state
    .store
    .get_by_slug(&slug)
    .await?
    .ok_or(AppError::NotFound { resource: "article", id: slug })?;

  let idem_opt = headers
    .get("idempotency-key")
    .and_then(|v| v.to_str().ok())
    .map(str::trim)
    .filter(|s| !s.is_empty());

  let summary = state.upstream.summarize_article(&article, &req_id, &trace, idem_opt).await?;
  Ok(Json(summary))
}

async fn ws_article_room(
  State(state): State<AppState>,
  Path(slug): Path<String>,
  Query(query): Query<WsRoomQuery>,
  ws: WebSocketUpgrade,
) -> Result<Response, AppError> {
  let exists = state.store.get_by_slug(&slug).await?.is_some();
  if !exists {
    return Err(AppError::NotFound { resource: "article", id: slug });
  }
  let streams = Arc::clone(&state.streams);
  let user = query.user;
  Ok(
    ws.max_message_size(8 * 1024)
      .on_upgrade(move |socket| streams.handle_ws_session(slug, user, socket)),
  )
}
