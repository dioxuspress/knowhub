//! v0.6 存储引擎（延续 v0.5 并新增 `list_all_published` 供 Tantivy 冷启动自愈建索引）。

use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sea_orm::sea_query::{Alias, Expr, LikeExpr, Query};
use sea_orm::{
  ColumnTrait, Condition, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
  SqlxSqliteConnector,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool};

use crate::auth::{AuthenticatedUser, Role, generate_refresh_token_pair, hash_refresh_token};
use crate::error::AppError;
use crate::extract::ValidatePayload;

mod article_entity {
  use sea_orm::entity::prelude::*;

  #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
  #[sea_orm(table_name = "articles")]
  pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub slug: String,
    pub author_id: i64,
    pub title: String,
    pub summary: String,
    pub body_md: String,
    pub status: String,
    pub version: i64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
  }

  #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
  pub enum Relation {}

  impl ActiveModelBehavior for ActiveModel {}
}

const SCHEMA_MIGRATIONS: &[(i64, &str, &str)] = &[
  (
    1,
    "create_users_and_refresh_families",
    r#"
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password_phc TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'member',
      created_at_ms INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS refresh_tokens (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      family_id TEXT NOT NULL,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_sha256 TEXT NOT NULL UNIQUE,
      expires_at_ms INTEGER NOT NULL,
      consumed_at_ms INTEGER,
      revoked_at_ms INTEGER,
      created_at_ms INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_refresh_family ON refresh_tokens(family_id);
    "#,
  ),
  (
    2,
    "create_articles_and_tags",
    r#"
    CREATE TABLE IF NOT EXISTS articles (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      slug TEXT NOT NULL UNIQUE,
      author_id INTEGER NOT NULL REFERENCES users(id),
      title TEXT NOT NULL,
      summary TEXT NOT NULL,
      body_md TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'published',
      version INTEGER NOT NULL DEFAULT 1,
      created_at_ms INTEGER NOT NULL,
      updated_at_ms INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS article_tags (
      article_id INTEGER NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
      tag TEXT NOT NULL,
      PRIMARY KEY (article_id, tag)
    );
    CREATE INDEX IF NOT EXISTS idx_article_tags_lookup ON article_tags(tag, article_id);
    "#,
  ),
  (
    3,
    "create_idempotency_records",
    r#"
    CREATE TABLE IF NOT EXISTS idempotency_records (
      idem_key TEXT PRIMARY KEY,
      payload_sha256 TEXT NOT NULL,
      article_id INTEGER NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
      created_at_ms INTEGER NOT NULL
    );
    "#,
  ),
];

#[derive(Debug, Clone)]
pub struct UserRecord {
  pub id: i64,
  pub username: String,
  pub password_phc: String,
  pub role: Role,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Article {
  pub id: i64,
  pub slug: String,
  pub author_id: i64,
  pub title: String,
  pub summary: String,
  pub body_md: String,
  pub status: String,
  pub version: i64,
  pub tags: Vec<String>,
  pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateArticleRequest {
  pub slug: String,
  pub title: String,
  pub summary: String,
  #[serde(default)]
  pub body_md: String,
  #[serde(default = "default_status")]
  pub status: String,
  #[serde(default)]
  pub tags: Vec<String>,
}

fn default_status() -> String {
  "published".to_string()
}

impl ValidatePayload for CreateArticleRequest {
  fn validate(&self) -> Result<(), String> {
    let slug = self.slug.trim();
    if !(3..=64).contains(&slug.len())
      || !slug.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
      || slug.starts_with('-')
      || slug.ends_with('-')
    {
      return Err("slug 需为 3..=64 位小写字母、数字与连字符，且首尾不能为连字符".to_string());
    }
    if self.title.trim().chars().count() < 4 || self.title.chars().count() > 120 {
      return Err("title 长度需在 4..=120 个字符之间".to_string());
    }
    if self.summary.trim().is_empty() || self.summary.chars().count() > 500 {
      return Err("summary 不能为空且不能超过 500 个字符".to_string());
    }
    if !matches!(self.status.as_str(), "draft" | "published" | "archived") {
      return Err("status 仅支持 draft、published 或 archived".to_string());
    }
    if self.tags.len() > 8 {
      return Err("单篇文章最多关联 8 个标签".to_string());
    }
    Ok(())
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateArticleRequest {
  pub title: String,
  pub summary: String,
  #[serde(default)]
  pub body_md: Option<String>,
  #[serde(default)]
  pub status: Option<String>,
  #[serde(default)]
  pub tags: Option<Vec<String>>,
}

impl ValidatePayload for UpdateArticleRequest {
  fn validate(&self) -> Result<(), String> {
    if self.title.trim().chars().count() < 4 || self.title.chars().count() > 120 {
      return Err("title 长度需在 4..=120 个字符之间".to_string());
    }
    if self.summary.trim().is_empty() || self.summary.chars().count() > 500 {
      return Err("summary 不能为空且不能超过 500 个字符".to_string());
    }
    if let Some(status) = &self.status
      && !matches!(status.as_str(), "draft" | "published" | "archived")
    {
      return Err("status 仅支持 draft、published 或 archived".to_string());
    }
    if let Some(tags) = &self.tags
      && tags.len() > 8
    {
      return Err("单篇文章最多关联 8 个标签".to_string());
    }
    Ok(())
  }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ArticleListFilter {
  pub tag: Option<String>,
  pub q: Option<String>,
  pub status: Option<String>,
  pub after_id: Option<i64>,
  #[serde(default = "default_page_limit")]
  pub limit: usize,
  #[serde(default)]
  pub simulate_delay_ms: u64,
}

fn default_page_limit() -> usize {
  20
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CursorPage<T> {
  pub items: Vec<T>,
  pub next_cursor: Option<i64>,
  pub has_more: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpsertOutcome {
  Created,
  IdempotentReplay,
}

pub struct StorageRepo {
  pool: SqlitePool,
  orm: DatabaseConnection,
}

fn now_unix_ms() -> i64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
    .unwrap_or(0)
}

fn new_family_id() -> String {
  let bytes: [u8; 16] = rand::random();
  format!("fam_{}", URL_SAFE_NO_PAD.encode(bytes))
}

fn normalize_tags(raw: &[String]) -> Vec<String> {
  let set: BTreeSet<String> =
    raw.iter().map(|t| t.trim().to_lowercase()).filter(|t| !t.is_empty()).collect();
  set.into_iter().collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
  let digest = Sha256::digest(bytes);
  let mut out = String::with_capacity(64);
  for b in digest {
    use std::fmt::Write;
    let _ = write!(&mut out, "{b:02x}");
  }
  out
}

fn escape_like_wildcards(input: &str) -> String {
  let mut escaped = String::with_capacity(input.len());
  for ch in input.chars() {
    if matches!(ch, '%' | '_' | '\\') {
      escaped.push('\\');
    }
    escaped.push(ch);
  }
  escaped
}

impl StorageRepo {
  pub async fn connect_and_migrate(
    database_url: &str,
    max_connections: u32,
    acquire_timeout: Duration,
  ) -> Result<Self, AppError> {
    let is_plain_memory = database_url == "sqlite::memory:" || database_url == "sqlite://:memory:";

    let connect_opts = SqliteConnectOptions::from_str(database_url)
      .map_err(|e| AppError::Internal(format!("invalid sqlite url: {e}")))?
      .create_if_missing(true)
      .foreign_keys(true)
      .busy_timeout(Duration::from_millis(2_000))
      .journal_mode(if is_plain_memory {
        SqliteJournalMode::Memory
      } else {
        SqliteJournalMode::Wal
      })
      .synchronous(SqliteSynchronous::Normal);

    let mut pool_opts = SqlitePoolOptions::new().acquire_timeout(acquire_timeout);
    pool_opts = if is_plain_memory {
      pool_opts.min_connections(1).max_connections(1).idle_timeout(None).max_lifetime(None)
    } else {
      pool_opts.max_connections(max_connections.max(1))
    };

    let pool = pool_opts.connect_with(connect_opts).await?;
    let orm = SqlxSqliteConnector::from_sqlx_sqlite_pool(pool.clone());
    let repo = Self { pool, orm };
    repo.run_migrations().await?;
    Ok(repo)
  }

  pub fn pool(&self) -> &SqlitePool {
    &self.pool
  }

  async fn run_migrations(&self) -> Result<(), AppError> {
    sqlx::query(
      r#"
      CREATE TABLE IF NOT EXISTS _knowhub_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        checksum_hex TEXT NOT NULL,
        applied_at_ms INTEGER NOT NULL
      );
      "#,
    )
    .execute(&self.pool)
    .await?;

    for &(version, name, ddl) in SCHEMA_MIGRATIONS {
      let checksum = sha256_hex(ddl.trim().as_bytes());
      let existing = sqlx::query("SELECT checksum_hex FROM _knowhub_migrations WHERE version = ?1")
        .bind(version)
        .fetch_optional(&self.pool)
        .await?;

      if let Some(row) = existing {
        let recorded: String = row.try_get("checksum_hex")?;
        if recorded != checksum {
          return Err(AppError::Internal(format!(
            "migration v{version} ({name}) checksum mismatch"
          )));
        }
        continue;
      }

      let mut tx = self.pool.begin().await?;
      sqlx::raw_sql(ddl).execute(&mut *tx).await?;
      sqlx::query(
        "INSERT INTO _knowhub_migrations (version, name, checksum_hex, applied_at_ms) VALUES (?1, ?2, ?3, ?4)",
      )
      .bind(version)
      .bind(name)
      .bind(&checksum)
      .bind(now_unix_ms())
      .execute(&mut *tx)
      .await?;
      tx.commit().await?;
    }
    Ok(())
  }

  pub async fn ping(&self) -> Result<(), AppError> {
    sqlx::query("SELECT 1").execute(&self.pool).await?;
    Ok(())
  }

  pub async fn register_user_with_session(
    &self,
    username: &str,
    password_phc: &str,
    role: Role,
    refresh_ttl_ms: i64,
  ) -> Result<(UserRecord, String), AppError> {
    let normalized = username.trim().to_lowercase();
    let now = now_unix_ms();
    let (raw_refresh, refresh_hash) = generate_refresh_token_pair();
    let family_id = new_family_id();

    let mut tx = self.pool.begin().await?;
    let existing = sqlx::query("SELECT 1 FROM users WHERE username = ?1")
      .bind(&normalized)
      .fetch_optional(&mut *tx)
      .await?;
    if existing.is_some() {
      return Err(AppError::Conflict(format!("用户名 '{normalized}' 已被注册")));
    }

    let inserted = sqlx::query(
      "INSERT INTO users (username, password_phc, role, created_at_ms) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(&normalized)
    .bind(password_phc)
    .bind(role.as_str())
    .bind(now)
    .execute(&mut *tx)
    .await?;
    let user_id = inserted.last_insert_rowid();

    sqlx::query(
      r#"
      INSERT INTO refresh_tokens (family_id, user_id, token_sha256, expires_at_ms, created_at_ms)
      VALUES (?1, ?2, ?3, ?4, ?5)
      "#,
    )
    .bind(&family_id)
    .bind(user_id)
    .bind(&refresh_hash)
    .bind(now.saturating_add(refresh_ttl_ms))
    .bind(now)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok((
      UserRecord {
        id: user_id,
        username: normalized,
        password_phc: password_phc.to_string(),
        role,
      },
      raw_refresh,
    ))
  }

  pub async fn find_user_by_username(
    &self,
    username: &str,
  ) -> Result<Option<UserRecord>, AppError> {
    let row_opt =
      sqlx::query("SELECT id, username, password_phc, role FROM users WHERE username = ?1")
        .bind(username.trim().to_lowercase())
        .fetch_optional(&self.pool)
        .await?;

    let Some(row) = row_opt else {
      return Ok(None);
    };
    let role_str: String = row.try_get("role")?;
    Ok(Some(UserRecord {
      id: row.try_get("id")?,
      username: row.try_get("username")?,
      password_phc: row.try_get("password_phc")?,
      role: Role::from_db(&role_str),
    }))
  }

  pub async fn start_refresh_family(
    &self,
    user_id: i64,
    refresh_ttl_ms: i64,
  ) -> Result<String, AppError> {
    let now = now_unix_ms();
    let (raw_refresh, refresh_hash) = generate_refresh_token_pair();
    let family_id = new_family_id();

    sqlx::query(
      r#"
      INSERT INTO refresh_tokens (family_id, user_id, token_sha256, expires_at_ms, created_at_ms)
      VALUES (?1, ?2, ?3, ?4, ?5)
      "#,
    )
    .bind(&family_id)
    .bind(user_id)
    .bind(&refresh_hash)
    .bind(now.saturating_add(refresh_ttl_ms))
    .bind(now)
    .execute(&self.pool)
    .await?;

    Ok(raw_refresh)
  }

  pub async fn rotate_refresh_token(
    &self,
    raw_token: &str,
    refresh_ttl_ms: i64,
  ) -> Result<(AuthenticatedUser, String), AppError> {
    let token_hash = hash_refresh_token(raw_token);
    let now = now_unix_ms();
    let mut tx = self.pool.begin().await?;

    let row_opt = sqlx::query(
      r#"
      SELECT rt.id, rt.family_id, rt.user_id, rt.expires_at_ms, rt.consumed_at_ms, rt.revoked_at_ms,
             u.username, u.role
      FROM refresh_tokens rt
      INNER JOIN users u ON u.id = rt.user_id
      WHERE rt.token_sha256 = ?1
      "#,
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row_opt else {
      return Err(AppError::Unauthorized("Refresh Token 不存在或已失效".to_string()));
    };

    let token_id: i64 = row.try_get("id")?;
    let family_id: String = row.try_get("family_id")?;
    let user_id: i64 = row.try_get("user_id")?;
    let expires_at_ms: i64 = row.try_get("expires_at_ms")?;
    let consumed_at_ms: Option<i64> = row.try_get("consumed_at_ms")?;
    let revoked_at_ms: Option<i64> = row.try_get("revoked_at_ms")?;
    let username: String = row.try_get("username")?;
    let role_str: String = row.try_get("role")?;

    if revoked_at_ms.is_some() {
      return Err(AppError::Unauthorized("当前会话已被安全吊销，请重新登录".to_string()));
    }

    if consumed_at_ms.is_some() {
      sqlx::query(
        "UPDATE refresh_tokens SET revoked_at_ms = ?1 WHERE family_id = ?2 AND revoked_at_ms IS NULL",
      )
      .bind(now)
      .bind(&family_id)
      .execute(&mut *tx)
      .await?;
      tx.commit().await?;
      tracing::warn!(user_id, family_id = %family_id, "refresh token replay detected; entire family revoked");
      return Err(AppError::Unauthorized(
        "检测到已轮转 Refresh Token 异常重放，当前会话家族已全量强制吊销".to_string(),
      ));
    }

    if now > expires_at_ms {
      return Err(AppError::Unauthorized("Refresh Token 已过期".to_string()));
    }

    let mark_consumed = sqlx::query(
      "UPDATE refresh_tokens SET consumed_at_ms = ?1 WHERE id = ?2 AND consumed_at_ms IS NULL",
    )
    .bind(now)
    .bind(token_id)
    .execute(&mut *tx)
    .await?;

    if mark_consumed.rows_affected() == 0 {
      return Err(AppError::Unauthorized("Refresh Token 并发轮转冲突".to_string()));
    }

    let (next_raw, next_hash) = generate_refresh_token_pair();
    sqlx::query(
      r#"
      INSERT INTO refresh_tokens (family_id, user_id, token_sha256, expires_at_ms, created_at_ms)
      VALUES (?1, ?2, ?3, ?4, ?5)
      "#,
    )
    .bind(&family_id)
    .bind(user_id)
    .bind(&next_hash)
    .bind(now.saturating_add(refresh_ttl_ms))
    .bind(now)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok((AuthenticatedUser { user_id, username, role: Role::from_db(&role_str) }, next_raw))
  }

  pub async fn list_all_published(&self) -> Result<Vec<Article>, AppError> {
    let models = article_entity::Entity::find()
      .filter(article_entity::Column::Status.eq("published"))
      .order_by_asc(article_entity::Column::Id)
      .all(&self.orm)
      .await?;

    let ids: Vec<i64> = models.iter().map(|m| m.id).collect();
    let mut tags_map = self.load_tags_batch(&ids).await?;

    Ok(
      models
        .into_iter()
        .map(|m| Article {
          tags: tags_map.remove(&m.id).unwrap_or_default(),
          id: m.id,
          slug: m.slug,
          author_id: m.author_id,
          title: m.title,
          summary: m.summary,
          body_md: m.body_md,
          status: m.status,
          version: m.version,
          updated_at_ms: m.updated_at_ms,
        })
        .collect(),
    )
  }

  pub async fn get_by_slug(&self, slug: &str) -> Result<Option<Article>, AppError> {
    let row_opt = sqlx::query(
      r#"
      SELECT id, slug, author_id, title, summary, body_md, status, version, updated_at_ms
      FROM articles
      WHERE slug = ?1
      "#,
    )
    .bind(slug)
    .fetch_optional(&self.pool)
    .await?;

    let Some(row) = row_opt else {
      return Ok(None);
    };
    let id: i64 = row.try_get("id")?;
    let mut tags_map = self.load_tags_batch(&[id]).await?;
    Ok(Some(Article {
      id,
      slug: row.try_get("slug")?,
      author_id: row.try_get("author_id")?,
      title: row.try_get("title")?,
      summary: row.try_get("summary")?,
      body_md: row.try_get("body_md")?,
      status: row.try_get("status")?,
      version: row.try_get("version")?,
      tags: tags_map.remove(&id).unwrap_or_default(),
      updated_at_ms: row.try_get("updated_at_ms")?,
    }))
  }

  pub async fn create_idempotent(
    &self,
    actor: &AuthenticatedUser,
    idem_key: &str,
    req: CreateArticleRequest,
  ) -> Result<(UpsertOutcome, Article), AppError> {
    let tags = normalize_tags(&req.tags);
    let fingerprint = sha256_hex(
      format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}",
        actor.user_id,
        req.slug.trim(),
        req.title.trim(),
        req.summary.trim(),
        req.body_md.trim(),
        req.status.trim(),
        tags.join(",")
      )
      .as_bytes(),
    );
    let now = now_unix_ms();
    let mut tx = self.pool.begin().await?;

    let existing_idem =
      sqlx::query("SELECT payload_sha256, article_id FROM idempotency_records WHERE idem_key = ?1")
        .bind(idem_key)
        .fetch_optional(&mut *tx)
        .await?;

    if let Some(idem_row) = existing_idem {
      let recorded_hash: String = idem_row.try_get("payload_sha256")?;
      let article_id: i64 = idem_row.try_get("article_id")?;
      if recorded_hash != fingerprint {
        return Err(AppError::Conflict(format!(
          "Idempotency-Key '{idem_key}' 已被绑定到不同作者或载荷的请求"
        )));
      }
      let article = Self::fetch_article_in_tx(&mut tx, article_id).await?;
      tx.commit().await?;
      return Ok((UpsertOutcome::IdempotentReplay, article));
    }

    let slug_exists = sqlx::query("SELECT 1 FROM articles WHERE slug = ?1")
      .bind(req.slug.trim())
      .fetch_optional(&mut *tx)
      .await?;
    if slug_exists.is_some() {
      return Err(AppError::Conflict(format!("文章 slug '{}' 已存在", req.slug.trim())));
    }

    let inserted = sqlx::query(
      r#"
      INSERT INTO articles (slug, author_id, title, summary, body_md, status, version, created_at_ms, updated_at_ms)
      VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?7)
      "#,
    )
    .bind(req.slug.trim())
    .bind(actor.user_id)
    .bind(req.title.trim())
    .bind(req.summary.trim())
    .bind(req.body_md.trim())
    .bind(req.status.trim())
    .bind(now)
    .execute(&mut *tx)
    .await?;
    let article_id = inserted.last_insert_rowid();

    for tag in &tags {
      sqlx::query("INSERT INTO article_tags (article_id, tag) VALUES (?1, ?2)")
        .bind(article_id)
        .bind(tag)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
      "INSERT INTO idempotency_records (idem_key, payload_sha256, article_id, created_at_ms) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(idem_key)
    .bind(&fingerprint)
    .bind(article_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;

    let article = Self::fetch_article_in_tx(&mut tx, article_id).await?;
    tx.commit().await?;
    Ok((UpsertOutcome::Created, article))
  }

  pub async fn update_with_cas(
    &self,
    actor: &AuthenticatedUser,
    slug: &str,
    expected_version: i64,
    req: UpdateArticleRequest,
  ) -> Result<Article, AppError> {
    let now = now_unix_ms();
    let mut tx = self.pool.begin().await?;

    let current_opt =
      sqlx::query("SELECT id, author_id, body_md, status, version FROM articles WHERE slug = ?1")
        .bind(slug)
        .fetch_optional(&mut *tx)
        .await?;

    let Some(current) = current_opt else {
      return Err(AppError::NotFound { resource: "article", id: slug.to_string() });
    };

    let article_id: i64 = current.try_get("id")?;
    let author_id: i64 = current.try_get("author_id")?;
    let current_body: String = current.try_get("body_md")?;
    let current_status: String = current.try_get("status")?;
    let actual_version: i64 = current.try_get("version")?;

    if actor.role != Role::Admin && actor.user_id != author_id {
      return Err(AppError::Forbidden(
        "越权操作被拦截：普通成员只能修改自己创建的文章".to_string(),
      ));
    }

    if actual_version != expected_version {
      return Err(AppError::Conflict(format!(
        "乐观锁版本冲突：客户端基线版本为 v{expected_version}，当前版本已是 v{actual_version}"
      )));
    }

    let next_body = req.body_md.as_deref().map(str::trim).unwrap_or(current_body.as_str());
    let next_status = req.status.as_deref().map(str::trim).unwrap_or(current_status.as_str());

    let updated = sqlx::query(
      r#"
      UPDATE articles
      SET title = ?1,
          summary = ?2,
          body_md = ?3,
          status = ?4,
          version = version + 1,
          updated_at_ms = ?5
      WHERE id = ?6 AND version = ?7
      "#,
    )
    .bind(req.title.trim())
    .bind(req.summary.trim())
    .bind(next_body)
    .bind(next_status)
    .bind(now)
    .bind(article_id)
    .bind(expected_version)
    .execute(&mut *tx)
    .await?;

    if updated.rows_affected() == 0 {
      return Err(AppError::Conflict("乐观锁并发写冲突".to_string()));
    }

    if let Some(raw_tags) = &req.tags {
      let normalized = normalize_tags(raw_tags);
      sqlx::query("DELETE FROM article_tags WHERE article_id = ?1")
        .bind(article_id)
        .execute(&mut *tx)
        .await?;
      for tag in &normalized {
        sqlx::query("INSERT INTO article_tags (article_id, tag) VALUES (?1, ?2)")
          .bind(article_id)
          .bind(tag)
          .execute(&mut *tx)
          .await?;
      }
    }

    let article = Self::fetch_article_in_tx(&mut tx, article_id).await?;
    tx.commit().await?;
    Ok(article)
  }

  pub async fn delete_by_slug(&self, slug: &str) -> Result<(), AppError> {
    let res =
      sqlx::query("DELETE FROM articles WHERE slug = ?1").bind(slug).execute(&self.pool).await?;
    if res.rows_affected() == 0 {
      return Err(AppError::NotFound { resource: "article", id: slug.to_string() });
    }
    Ok(())
  }

  pub async fn list_filtered(
    &self,
    filter: &ArticleListFilter,
  ) -> Result<CursorPage<Article>, AppError> {
    let page_size = filter.limit.clamp(1, 100);
    let mut cond = Condition::all();

    if let Some(status) = filter.status.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      cond = cond.add(article_entity::Column::Status.eq(status));
    }

    if let Some(tag) = filter.tag.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      let mut sub = Query::select();
      sub
        .column(Alias::new("article_id"))
        .from(Alias::new("article_tags"))
        .and_where(Expr::col(Alias::new("tag")).eq(tag.to_lowercase()));
      cond = cond.add(article_entity::Column::Id.in_subquery(sub));
    }

    if let Some(kw) = filter.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      let escaped = escape_like_wildcards(kw);
      let pattern = format!("%{escaped}%");
      let kw_cond = Condition::any()
        .add(
          Expr::col(article_entity::Column::Title)
            .like(LikeExpr::new(pattern.clone()).escape('\\')),
        )
        .add(Expr::col(article_entity::Column::Summary).like(LikeExpr::new(pattern).escape('\\')));
      cond = cond.add(kw_cond);
    }

    if let Some(after_id) = filter.after_id {
      cond = cond.add(article_entity::Column::Id.gt(after_id));
    }

    let mut models = article_entity::Entity::find()
      .filter(cond)
      .order_by_asc(article_entity::Column::Id)
      .limit((page_size + 1) as u64)
      .all(&self.orm)
      .await?;

    let has_more = models.len() > page_size;
    if has_more {
      models.truncate(page_size);
    }
    let next_cursor = if has_more { models.last().map(|m| m.id) } else { None };

    let ids: Vec<i64> = models.iter().map(|m| m.id).collect();
    let mut tags_map = self.load_tags_batch(&ids).await?;

    let items = models
      .into_iter()
      .map(|m| Article {
        tags: tags_map.remove(&m.id).unwrap_or_default(),
        id: m.id,
        slug: m.slug,
        author_id: m.author_id,
        title: m.title,
        summary: m.summary,
        body_md: m.body_md,
        status: m.status,
        version: m.version,
        updated_at_ms: m.updated_at_ms,
      })
      .collect();

    Ok(CursorPage { items, next_cursor, has_more })
  }

  async fn load_tags_batch(
    &self,
    article_ids: &[i64],
  ) -> Result<HashMap<i64, Vec<String>>, AppError> {
    if article_ids.is_empty() {
      return Ok(HashMap::new());
    }
    let mut qb: QueryBuilder<'_, Sqlite> =
      QueryBuilder::new("SELECT article_id, tag FROM article_tags WHERE article_id IN (");
    let mut separated = qb.separated(", ");
    for &id in article_ids {
      separated.push_bind(id);
    }
    separated.push_unseparated(") ORDER BY article_id ASC, tag ASC");

    let rows = qb.build().fetch_all(&self.pool).await?;
    let mut map: HashMap<i64, Vec<String>> = HashMap::with_capacity(article_ids.len());
    for row in rows {
      let article_id: i64 = row.try_get("article_id")?;
      let tag: String = row.try_get("tag")?;
      map.entry(article_id).or_default().push(tag);
    }
    Ok(map)
  }

  async fn fetch_article_in_tx(
    tx: &mut sqlx::Transaction<'_, Sqlite>,
    article_id: i64,
  ) -> Result<Article, AppError> {
    let row = sqlx::query(
      r#"
      SELECT id, slug, author_id, title, summary, body_md, status, version, updated_at_ms
      FROM articles
      WHERE id = ?1
      "#,
    )
    .bind(article_id)
    .fetch_one(&mut **tx)
    .await?;

    let tag_rows =
      sqlx::query("SELECT tag FROM article_tags WHERE article_id = ?1 ORDER BY tag ASC")
        .bind(article_id)
        .fetch_all(&mut **tx)
        .await?;

    let mut tags = Vec::with_capacity(tag_rows.len());
    for tr in tag_rows {
      tags.push(tr.try_get("tag")?);
    }

    Ok(Article {
      id: row.try_get("id")?,
      slug: row.try_get("slug")?,
      author_id: row.try_get("author_id")?,
      title: row.try_get("title")?,
      summary: row.try_get("summary")?,
      body_md: row.try_get("body_md")?,
      status: row.try_get("status")?,
      version: row.try_get("version")?,
      tags,
      updated_at_ms: row.try_get("updated_at_ms")?,
    })
  }
}
