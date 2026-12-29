//! 自定义提取器（延续 v0.5）。

use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use bytes::Bytes;
use serde::de::DeserializeOwned;

use crate::error::AppError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestId(pub Box<str>);

impl<S: Send + Sync> FromRequestParts<S> for RequestId {
  type Rejection = AppError;

  async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
    if let Some(id) = parts.extensions.get::<RequestId>() {
      return Ok(id.clone());
    }
    Ok(Self("req-local-untracked".into()))
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyKey(Box<str>);

impl IdempotencyKey {
  pub fn as_str(&self) -> &str {
    &self.0
  }
}

impl<S: Send + Sync> FromRequestParts<S> for IdempotencyKey {
  type Rejection = AppError;

  async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
    let Some(raw_val) = parts.headers.get("idempotency-key") else {
      return Err(AppError::BadRequest("写操作必须携带请求头 Idempotency-Key".to_string()));
    };
    let text = raw_val
      .to_str()
      .map_err(|_| AppError::BadRequest("Idempotency-Key 必须为可见 ASCII 字符串".to_string()))?
      .trim();

    if !(8..=64).contains(&text.len())
      || !text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
      return Err(AppError::BadRequest(
        "Idempotency-Key 需为 8..=64 位字母、数字、连字符或下划线".to_string(),
      ));
    }
    Ok(Self(text.into()))
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IfMatchVersion(pub i64);

impl<S: Send + Sync> FromRequestParts<S> for IfMatchVersion {
  type Rejection = AppError;

  async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
    let Some(raw_val) = parts.headers.get(header::IF_MATCH) else {
      return Err(AppError::PreconditionRequired(
        "更新文章必须携带 If-Match 请求头（如 If-Match: \"v1\"）以启用乐观锁保护".to_string(),
      ));
    };
    let text = raw_val
      .to_str()
      .map_err(|_| AppError::BadRequest("If-Match 必须为合法 ASCII 字符串".to_string()))?
      .trim();
    let unquoted = text.strip_prefix("W/").unwrap_or(text).trim_matches('"').trim();
    let numeric = unquoted.strip_prefix('v').unwrap_or(unquoted);
    let version: i64 = numeric
      .parse()
      .map_err(|_| AppError::BadRequest(format!("If-Match 版本格式非法：'{text}'")))?;
    if version < 1 {
      return Err(AppError::BadRequest("If-Match 版本号必须大于或等于 1".to_string()));
    }
    Ok(Self(version))
  }
}

pub trait ValidatePayload {
  fn validate(&self) -> Result<(), String>;
}

#[derive(Debug, Clone)]
pub struct ValidatedJson<T>(pub T);

impl<S, T> FromRequest<S> for ValidatedJson<T>
where
  S: Send + Sync,
  T: DeserializeOwned + ValidatePayload,
{
  type Rejection = AppError;

  async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
    let is_json =
      req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|ct| {
        let essence = ct.split(';').next().unwrap_or("").trim();
        essence.eq_ignore_ascii_case("application/json") || essence.ends_with("+json")
      });

    if !is_json {
      return Err(AppError::UnsupportedMediaType(
        "Content-Type 必须为 application/json".to_string(),
      ));
    }

    let bytes = Bytes::from_request(req, state).await.map_err(|rej| {
      if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
        AppError::PayloadTooLarge("请求体超出 KNOWHUB_MAX_BODY_BYTES 限制".to_string())
      } else {
        AppError::BadRequest(format!("读取请求体失败：{rej}"))
      }
    })?;

    let value: T = serde_json::from_slice(&bytes)
      .map_err(|err| AppError::BadRequest(format!("JSON 解析失败：{err}")))?;

    value.validate().map_err(AppError::UnprocessableEntity)?;
    Ok(Self(value))
  }
}
