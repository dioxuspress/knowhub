//! 统一 RFC 9457 错误映射（延续 v0.5）。

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProblemDetails {
  #[serde(rename = "type")]
  pub problem_type: String,
  pub title: String,
  pub status: u16,
  pub detail: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub request_id: Option<String>,
}

#[derive(Debug)]
pub enum AppError {
  BadRequest(String),
  Unauthorized(String),
  Forbidden(String),
  NotFound { resource: &'static str, id: String },
  Conflict(String),
  PayloadTooLarge(String),
  UnsupportedMediaType(String),
  UnprocessableEntity(String),
  PreconditionRequired(String),
  TooManyRequests { retry_after_secs: u64, detail: String },
  ServiceUnavailable(String),
  GatewayTimeout(String),
  Internal(String),
}

impl From<sqlx::Error> for AppError {
  fn from(err: sqlx::Error) -> Self {
    match err {
      sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed => {
        Self::ServiceUnavailable("数据库连接池获取超时，触发快速丢载保护".to_string())
      }
      sqlx::Error::Database(db_err) if db_err.is_unique_violation() => {
        Self::Conflict("唯一性约束冲突：用户名、资源标识或幂等键已存在".to_string())
      }
      other => Self::Internal(format!("sqlx error: {other}")),
    }
  }
}

impl From<sea_orm::DbErr> for AppError {
  fn from(err: sea_orm::DbErr) -> Self {
    match err {
      sea_orm::DbErr::ConnectionAcquire(_) => {
        Self::ServiceUnavailable("SeaORM 获取连接池槽位超时".to_string())
      }
      other => Self::Internal(format!("sea-orm error: {other}")),
    }
  }
}

impl AppError {
  pub fn into_problem_response(self, request_id: Option<String>) -> Response {
    let mut retry_after: Option<u64> = None;
    let mut is_unauthorized = false;

    let (status, slug, title, detail) = match self {
      Self::BadRequest(d) => (StatusCode::BAD_REQUEST, "bad-request", "Bad Request", d),
      Self::Unauthorized(d) => {
        is_unauthorized = true;
        (StatusCode::UNAUTHORIZED, "unauthorized", "Authentication Required", d)
      }
      Self::Forbidden(d) => (StatusCode::FORBIDDEN, "forbidden", "Insufficient Permissions", d),
      Self::NotFound { resource, id } => (
        StatusCode::NOT_FOUND,
        "not-found",
        "Resource Not Found",
        format!("{resource} '{id}' 不存在"),
      ),
      Self::Conflict(d) => (StatusCode::CONFLICT, "conflict", "Resource Conflict", d),
      Self::PayloadTooLarge(d) => {
        (StatusCode::PAYLOAD_TOO_LARGE, "payload-too-large", "Payload Too Large", d)
      }
      Self::UnsupportedMediaType(d) => {
        (StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported-media-type", "Unsupported Media Type", d)
      }
      Self::UnprocessableEntity(d) => {
        (StatusCode::UNPROCESSABLE_ENTITY, "validation-failed", "Validation Failed", d)
      }
      Self::PreconditionRequired(d) => {
        (StatusCode::PRECONDITION_REQUIRED, "precondition-required", "Precondition Required", d)
      }
      Self::TooManyRequests { retry_after_secs, detail } => {
        retry_after = Some(retry_after_secs.max(1));
        (StatusCode::TOO_MANY_REQUESTS, "rate-limited", "Too Many Requests", detail)
      }
      Self::ServiceUnavailable(d) => {
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable", "Service Unavailable", d)
      }
      Self::GatewayTimeout(d) => {
        (StatusCode::GATEWAY_TIMEOUT, "timeout", "Request Deadline Exceeded", d)
      }
      Self::Internal(cause) => {
        tracing::error!(cause = %cause, "unhandled internal error");
        (
          StatusCode::INTERNAL_SERVER_ERROR,
          "internal-error",
          "Internal Server Error",
          "服务内部繁忙，请稍后重试".to_string(),
        )
      }
    };

    let problem = ProblemDetails {
      problem_type: format!("https://knowhub.local/problems/{slug}"),
      title: title.to_string(),
      status: status.as_u16(),
      detail,
      request_id,
    };

    let mut resp = match serde_json::to_vec(&problem) {
      Ok(bytes) => (
        status,
        [(header::CONTENT_TYPE, HeaderValue::from_static("application/problem+json"))],
        bytes,
      )
        .into_response(),
      Err(_) => {
        (StatusCode::INTERNAL_SERVER_ERROR, "{\"status\":500,\"title\":\"Internal Server Error\"}")
          .into_response()
      }
    };

    if is_unauthorized {
      resp
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer realm=\"knowhub\""));
    }
    if let Some(secs) = retry_after
      && let Ok(hv) = HeaderValue::from_str(&secs.to_string())
    {
      resp.headers_mut().insert(header::RETRY_AFTER, hv);
    }
    resp
  }
}

impl IntoResponse for AppError {
  fn into_response(self) -> Response {
    self.into_problem_response(None)
  }
}
