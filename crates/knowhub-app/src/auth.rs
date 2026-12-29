//! 认证与鉴权核心引擎（延续 v0.5）。

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm as ArgonAlgorithm, Argon2, Params, Version};
use axum::extract::{FromRef, FromRequestParts};
use axum::http::header;
use axum::http::request::Parts;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm as JwtAlgorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use crate::error::AppError;
use crate::extract::ValidatePayload;

const JWT_ISSUER: &str = "knowhub";
const MAX_CONCURRENT_HASH_JOBS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
  Member,
  Admin,
}

impl Role {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::Member => "member",
      Self::Admin => "admin",
    }
  }

  pub fn from_db(raw: &str) -> Self {
    if raw == "admin" { Self::Admin } else { Self::Member }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessClaims {
  pub sub: String,
  pub uid: i64,
  pub role: Role,
  pub iss: String,
  pub iat: u64,
  pub exp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialsRequest {
  pub username: String,
  pub password: String,
}

impl ValidatePayload for CredentialsRequest {
  fn validate(&self) -> Result<(), String> {
    let u = self.username.trim();
    if !(3..=32).contains(&u.len())
      || !u.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
      return Err("username 需为 3..=32 位小写字母、数字、连字符或下划线".to_string());
    }
    let pw_chars = self.password.chars().count();
    if !(10..=128).contains(&pw_chars) {
      return Err("password 长度需在 10..=128 个字符之间".to_string());
    }
    Ok(())
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshRequest {
  pub refresh_token: String,
}

impl ValidatePayload for RefreshRequest {
  fn validate(&self) -> Result<(), String> {
    let trimmed = self.refresh_token.trim();
    if trimmed.len() < 24 || trimmed.len() > 128 {
      return Err("refresh_token 长度格式非法".to_string());
    }
    Ok(())
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenPairResponse {
  pub access_token: String,
  pub refresh_token: String,
  pub token_type: String,
  pub expires_in_secs: u64,
  pub role: Role,
}

pub struct AuthEngine {
  encoding_key: EncodingKey,
  decoding_key: DecodingKey,
  validation: Validation,
  access_ttl_secs: u64,
  refresh_ttl_ms: i64,
  argon_params: Params,
  hash_permits: Arc<Semaphore>,
}

impl AuthEngine {
  pub fn new(
    jwt_secret: &str,
    access_ttl_secs: u64,
    refresh_ttl_secs: u64,
    m_cost_kib: u32,
    t_cost: u32,
  ) -> Result<Self, AppError> {
    let argon_params = Params::new(m_cost_kib, t_cost, 1, None)
      .map_err(|e| AppError::Internal(format!("invalid argon2 params: {e}")))?;

    let mut validation = Validation::new(JwtAlgorithm::HS256);
    validation.validate_exp = true;
    validation.leeway = 5;
    validation.set_issuer(&[JWT_ISSUER]);

    Ok(Self {
      encoding_key: EncodingKey::from_secret(jwt_secret.as_bytes()),
      decoding_key: DecodingKey::from_secret(jwt_secret.as_bytes()),
      validation,
      access_ttl_secs,
      refresh_ttl_ms: (refresh_ttl_secs.min(365 * 86_400) as i64) * 1_000,
      argon_params,
      hash_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_HASH_JOBS)),
    })
  }

  pub fn refresh_ttl_ms(&self) -> i64 {
    self.refresh_ttl_ms
  }

  pub fn access_ttl_secs(&self) -> u64 {
    self.access_ttl_secs
  }

  pub async fn hash_password(&self, plain: String) -> Result<String, AppError> {
    let permit = Arc::clone(&self.hash_permits).try_acquire_owned().map_err(|_| {
      AppError::ServiceUnavailable("密码哈希工作池繁忙，触发过载快速丢弃".to_string())
    })?;
    let params = self.argon_params.clone();

    tokio::task::spawn_blocking(move || {
      let _guard = permit;
      let salt_bytes: [u8; 16] = rand::random();
      let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| AppError::Internal(format!("salt encode failed: {e}")))?;
      let argon = Argon2::new(ArgonAlgorithm::Argon2id, Version::V0x13, params);
      argon
        .hash_password(plain.as_bytes(), &salt)
        .map(|ph| ph.to_string())
        .map_err(|e| AppError::Internal(format!("argon2 hash failed: {e}")))
    })
    .await
    .map_err(|e| AppError::Internal(format!("blocking hash task panicked: {e}")))?
  }

  pub async fn verify_password(&self, plain: String, phc_hash: String) -> Result<bool, AppError> {
    let permit = Arc::clone(&self.hash_permits)
      .try_acquire_owned()
      .map_err(|_| AppError::ServiceUnavailable("密码核验工作池繁忙，请稍后重试".to_string()))?;
    let params = self.argon_params.clone();

    tokio::task::spawn_blocking(move || {
      let _guard = permit;
      let parsed = PasswordHash::new(&phc_hash)
        .map_err(|e| AppError::Internal(format!("corrupted password hash: {e}")))?;
      let argon = Argon2::new(ArgonAlgorithm::Argon2id, Version::V0x13, params);
      Ok(argon.verify_password(plain.as_bytes(), &parsed).is_ok())
    })
    .await
    .map_err(|e| AppError::Internal(format!("blocking verify task panicked: {e}")))?
  }

  pub fn sign_access_token(
    &self,
    user_id: i64,
    username: &str,
    role: Role,
  ) -> Result<String, AppError> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let claims = AccessClaims {
      sub: username.to_string(),
      uid: user_id,
      role,
      iss: JWT_ISSUER.to_string(),
      iat: now,
      exp: now.saturating_add(self.access_ttl_secs),
    };
    jsonwebtoken::encode(&Header::new(JwtAlgorithm::HS256), &claims, &self.encoding_key)
      .map_err(|e| AppError::Internal(format!("jwt encode failed: {e}")))
  }

  pub fn verify_access_token(&self, token: &str) -> Result<AuthenticatedUser, AppError> {
    let data = jsonwebtoken::decode::<AccessClaims>(token, &self.decoding_key, &self.validation)
      .map_err(|_| AppError::Unauthorized("Access Token 无效或已过期".to_string()))?;
    Ok(AuthenticatedUser {
      user_id: data.claims.uid,
      username: data.claims.sub,
      role: data.claims.role,
    })
  }
}

pub fn generate_refresh_token_pair() -> (String, String) {
  let random_bytes: [u8; 32] = rand::random();
  let raw_token = format!("khr_{}", URL_SAFE_NO_PAD.encode(random_bytes));
  let hash = hash_refresh_token(&raw_token);
  (raw_token, hash)
}

pub fn hash_refresh_token(raw_token: &str) -> String {
  let digest = Sha256::digest(raw_token.trim().as_bytes());
  let mut out = String::with_capacity(64);
  for b in digest {
    use std::fmt::Write;
    let _ = write!(&mut out, "{b:02x}");
  }
  out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedUser {
  pub user_id: i64,
  pub username: String,
  pub role: Role,
}

impl<S> FromRequestParts<S> for AuthenticatedUser
where
  S: Send + Sync,
  Arc<AuthEngine>: FromRef<S>,
{
  type Rejection = AppError;

  async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
    let Some(auth_val) = parts.headers.get(header::AUTHORIZATION) else {
      return Err(AppError::Unauthorized("缺少 Authorization: Bearer <token> 请求头".to_string()));
    };
    let text = auth_val
      .to_str()
      .map_err(|_| AppError::Unauthorized("Authorization 请求头编码非法".to_string()))?
      .trim();
    let Some(bearer) = text.strip_prefix("Bearer ").or_else(|| text.strip_prefix("bearer ")) else {
      return Err(AppError::Unauthorized("认证方案必须为 Bearer Token".to_string()));
    };
    let engine = Arc::<AuthEngine>::from_ref(state);
    engine.verify_access_token(bearer.trim())
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminUser(pub AuthenticatedUser);

impl<S> FromRequestParts<S> for AdminUser
where
  S: Send + Sync,
  Arc<AuthEngine>: FromRef<S>,
{
  type Rejection = AppError;

  async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
    let user = AuthenticatedUser::from_request_parts(parts, state).await?;
    if user.role != Role::Admin {
      return Err(AppError::Forbidden("此操作需要 admin 角色权限".to_string()));
    }
    Ok(Self(user))
  }
}
