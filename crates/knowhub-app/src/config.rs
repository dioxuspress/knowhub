//! 启动期强类型配置（v0.6 新增 Tantivy 索引目录、Writer 堆内存预算 `>= 15 MiB` 门禁与队列容量）。

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::path::PathBuf;

#[derive(Clone)]
pub struct SecretString(Box<str>);

impl SecretString {
  pub fn new(
    key: &'static str,
    raw: impl Into<Box<str>>,
    min_len: usize,
  ) -> Result<Self, ConfigError> {
    let boxed = raw.into();
    if boxed.trim().len() < min_len {
      return Err(ConfigError::InvalidValue {
        key,
        reason: format!("密钥长度至少需要 {min_len} 个字符"),
      });
    }
    Ok(Self(boxed))
  }

  pub fn expose_secret(&self) -> &str {
    &self.0
  }
}

impl fmt::Debug for SecretString {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("\"[REDACTED]\"")
  }
}

impl fmt::Display for SecretString {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("[REDACTED]")
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
  MissingKey(&'static str),
  InvalidValue { key: &'static str, reason: String },
}

impl fmt::Display for ConfigError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::MissingKey(key) => write!(f, "缺少必填环境变量 {key}"),
      Self::InvalidValue { key, reason } => write!(f, "环境变量 {key} 非法：{reason}"),
    }
  }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone)]
pub struct TlsPaths {
  pub cert_pem: PathBuf,
  pub key_pem: PathBuf,
  pub client_ca_pem: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
  pub bind_addr: SocketAddr,
  pub environment: Environment,
  pub database_url: String,
  pub db_max_connections: NonZeroU32,
  pub db_acquire_timeout_ms: NonZeroU64,
  pub max_body_bytes: NonZeroUsize,
  pub max_in_flight: NonZeroUsize,
  pub rate_per_sec: NonZeroU32,
  pub burst_capacity: NonZeroU32,
  pub request_timeout_ms: NonZeroU64,
  pub jwt_secret: SecretString,
  pub access_ttl_secs: NonZeroU64,
  pub refresh_ttl_secs: NonZeroU64,
  pub argon2_m_cost_kib: NonZeroU32,
  pub argon2_t_cost: NonZeroU32,
  pub bootstrap_admin_user: Option<String>,
  pub tls: Option<TlsPaths>,
  pub search_index_dir: Option<PathBuf>,
  pub search_writer_heap_mb: NonZeroUsize,
  pub search_queue_capacity: NonZeroUsize,
  pub stream_channel_capacity: NonZeroUsize,
  pub room_broadcast_capacity: NonZeroUsize,
  pub ws_send_timeout_ms: NonZeroU64,
  pub upstream_base_url: Option<String>,
  pub upstream_connect_timeout_ms: NonZeroU64,
  pub upstream_read_timeout_ms: NonZeroU64,
  pub upstream_call_timeout_ms: NonZeroU64,
  pub upstream_max_retries: u32,
  pub upstream_base_backoff_ms: NonZeroU64,
  pub upstream_max_backoff_ms: NonZeroU64,
  pub breaker_failure_threshold: NonZeroU32,
  pub breaker_open_cooldown_ms: NonZeroU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
  Dev,
  Prod,
}

impl Environment {
  fn parse(raw: &str) -> Result<Self, ConfigError> {
    match raw.trim().to_ascii_lowercase().as_str() {
      "dev" | "development" => Ok(Self::Dev),
      "prod" | "production" => Ok(Self::Prod),
      other => Err(ConfigError::InvalidValue {
        key: "KNOWHUB_ENV",
        reason: format!("仅支持 dev 或 prod，收到 '{other}'"),
      }),
    }
  }
}

fn parse_nonzero_usize(
  map: &BTreeMap<String, String>,
  key: &'static str,
  default_val: &str,
) -> Result<NonZeroUsize, ConfigError> {
  let raw = map.get(key).map(String::as_str).unwrap_or(default_val);
  let n: usize = raw
    .parse()
    .map_err(|e| ConfigError::InvalidValue { key, reason: format!("必须为正整数 ({e})") })?;
  NonZeroUsize::new(n)
    .ok_or_else(|| ConfigError::InvalidValue { key, reason: "数值必须大于 0".to_string() })
}

fn parse_nonzero_u32(
  map: &BTreeMap<String, String>,
  key: &'static str,
  default_val: &str,
) -> Result<NonZeroU32, ConfigError> {
  let raw = map.get(key).map(String::as_str).unwrap_or(default_val);
  let n: u32 = raw
    .parse()
    .map_err(|e| ConfigError::InvalidValue { key, reason: format!("必须为正整数 ({e})") })?;
  NonZeroU32::new(n)
    .ok_or_else(|| ConfigError::InvalidValue { key, reason: "数值必须大于 0".to_string() })
}

fn parse_nonzero_u64(
  map: &BTreeMap<String, String>,
  key: &'static str,
  default_val: &str,
) -> Result<NonZeroU64, ConfigError> {
  let raw = map.get(key).map(String::as_str).unwrap_or(default_val);
  let n: u64 = raw
    .parse()
    .map_err(|e| ConfigError::InvalidValue { key, reason: format!("必须为正整数 ({e})") })?;
  NonZeroU64::new(n)
    .ok_or_else(|| ConfigError::InvalidValue { key, reason: "数值必须大于 0".to_string() })
}

impl AppConfig {
  pub fn from_env() -> Result<Self, ConfigError> {
    Self::from_pairs(std::env::vars())
  }

  pub fn from_pairs<I, K, V>(pairs: I) -> Result<Self, ConfigError>
  where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
  {
    let map: BTreeMap<String, String> =
      pairs.into_iter().map(|(k, v)| (k.into(), v.into())).collect();

    let bind_raw = map.get("KNOWHUB_BIND").map(String::as_str).unwrap_or("127.0.0.1:3000");
    let bind_addr: SocketAddr = bind_raw.parse().map_err(|e| ConfigError::InvalidValue {
      key: "KNOWHUB_BIND",
      reason: format!("无法解析为 IP:PORT ({e})"),
    })?;

    let environment = match map.get("KNOWHUB_ENV") {
      Some(raw) => Environment::parse(raw)?,
      None => Environment::Dev,
    };

    let database_url = match map.get("KNOWHUB_DATABASE_URL") {
      Some(raw) if !raw.trim().is_empty() => raw.trim().to_string(),
      _ if environment == Environment::Dev => "sqlite::memory:".to_string(),
      _ => return Err(ConfigError::MissingKey("KNOWHUB_DATABASE_URL")),
    };
    if !database_url.starts_with("sqlite:") {
      return Err(ConfigError::InvalidValue {
        key: "KNOWHUB_DATABASE_URL",
        reason: "当前里程碑要求以 sqlite: 开头的连接串".to_string(),
      });
    }

    let db_max_connections = parse_nonzero_u32(&map, "KNOWHUB_DB_MAX_CONNECTIONS", "16")?;
    let db_acquire_timeout_ms = parse_nonzero_u64(&map, "KNOWHUB_DB_ACQUIRE_TIMEOUT_MS", "1500")?;
    let max_body_bytes = parse_nonzero_usize(&map, "KNOWHUB_MAX_BODY_BYTES", "1048576")?;
    let max_in_flight = parse_nonzero_usize(&map, "KNOWHUB_MAX_IN_FLIGHT", "256")?;
    let rate_per_sec = parse_nonzero_u32(&map, "KNOWHUB_RATE_PER_SEC", "200")?;
    let burst_capacity = parse_nonzero_u32(&map, "KNOWHUB_BURST_CAPACITY", "400")?;
    let request_timeout_ms = parse_nonzero_u64(&map, "KNOWHUB_REQUEST_TIMEOUT_MS", "5000")?;

    if db_acquire_timeout_ms >= request_timeout_ms {
      return Err(ConfigError::InvalidValue {
        key: "KNOWHUB_DB_ACQUIRE_TIMEOUT_MS",
        reason: "连接池获取超时必须严格小于单请求总超时".to_string(),
      });
    }

    let jwt_raw = match map.get("KNOWHUB_JWT_SECRET") {
      Some(v) => v.as_str(),
      None if environment == Environment::Dev => "dev-only-jwt-secret-at-least-32-bytes!",
      None => return Err(ConfigError::MissingKey("KNOWHUB_JWT_SECRET")),
    };
    let jwt_secret = SecretString::new("KNOWHUB_JWT_SECRET", jwt_raw, 32)?;

    let access_ttl_secs = parse_nonzero_u64(&map, "KNOWHUB_ACCESS_TTL_SECS", "900")?;
    let refresh_ttl_secs = parse_nonzero_u64(&map, "KNOWHUB_REFRESH_TTL_SECS", "604800")?;
    if refresh_ttl_secs <= access_ttl_secs {
      return Err(ConfigError::InvalidValue {
        key: "KNOWHUB_REFRESH_TTL_SECS",
        reason: "Refresh Token 有效期必须长于 Access Token 有效期".to_string(),
      });
    }

    let default_m_cost = if environment == Environment::Prod { "19456" } else { "4096" };
    let argon2_m_cost_kib = parse_nonzero_u32(&map, "KNOWHUB_ARGON2_M_KIB", default_m_cost)?;
    let argon2_t_cost = parse_nonzero_u32(&map, "KNOWHUB_ARGON2_T_COST", "2")?;

    let bootstrap_admin_user =
      map.get("KNOWHUB_BOOTSTRAP_ADMIN").map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());

    let tls = match (
      map.get("KNOWHUB_TLS_CERT").filter(|s| !s.trim().is_empty()),
      map.get("KNOWHUB_TLS_KEY").filter(|s| !s.trim().is_empty()),
    ) {
      (Some(cert), Some(key)) => Some(TlsPaths {
        cert_pem: PathBuf::from(cert.trim()),
        key_pem: PathBuf::from(key.trim()),
        client_ca_pem: map
          .get("KNOWHUB_TLS_CLIENT_CA")
          .map(|s| s.trim())
          .filter(|s| !s.is_empty())
          .map(PathBuf::from),
      }),
      (None, None) => None,
      _ => {
        return Err(ConfigError::InvalidValue {
          key: "KNOWHUB_TLS_CERT",
          reason: "KNOWHUB_TLS_CERT 与 KNOWHUB_TLS_KEY 必须成对配置".to_string(),
        });
      }
    };

    let search_index_dir = map
      .get("KNOWHUB_SEARCH_INDEX_DIR")
      .map(|s| s.trim())
      .filter(|s| !s.is_empty())
      .map(PathBuf::from);
    if environment == Environment::Prod && search_index_dir.is_none() {
      return Err(ConfigError::MissingKey("KNOWHUB_SEARCH_INDEX_DIR"));
    }

    // Tantivy IndexWriter 单线程最小内存预算门禁为 15 MiB，低于此值创建 Writer 会直接报错！
    let search_writer_heap_mb = parse_nonzero_usize(&map, "KNOWHUB_SEARCH_WRITER_HEAP_MB", "32")?;
    if search_writer_heap_mb.get() < 15 {
      return Err(ConfigError::InvalidValue {
        key: "KNOWHUB_SEARCH_WRITER_HEAP_MB",
        reason: "Tantivy IndexWriter 内存预算至少需要 15 MiB".to_string(),
      });
    }
    let search_queue_capacity = parse_nonzero_usize(&map, "KNOWHUB_SEARCH_QUEUE_CAPACITY", "256")?;
    let stream_channel_capacity =
      parse_nonzero_usize(&map, "KNOWHUB_STREAM_CHANNEL_CAPACITY", "16")?;
    let room_broadcast_capacity =
      parse_nonzero_usize(&map, "KNOWHUB_ROOM_BROADCAST_CAPACITY", "64")?;
    let ws_send_timeout_ms = parse_nonzero_u64(&map, "KNOWHUB_WS_SEND_TIMEOUT_MS", "2000")?;

    let upstream_base_url =
      map.get("KNOWHUB_UPSTREAM_URL").map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let upstream_connect_timeout_ms =
      parse_nonzero_u64(&map, "KNOWHUB_UPSTREAM_CONNECT_TIMEOUT_MS", "500")?;
    let upstream_read_timeout_ms =
      parse_nonzero_u64(&map, "KNOWHUB_UPSTREAM_READ_TIMEOUT_MS", "1500")?;
    let upstream_call_timeout_ms =
      parse_nonzero_u64(&map, "KNOWHUB_UPSTREAM_CALL_TIMEOUT_MS", "2000")?;

    if upstream_connect_timeout_ms >= upstream_call_timeout_ms
      || upstream_call_timeout_ms >= request_timeout_ms
    {
      return Err(ConfigError::InvalidValue {
        key: "KNOWHUB_UPSTREAM_CALL_TIMEOUT_MS",
        reason:
          "必须满足 connect_timeout < upstream_call_timeout < request_timeout_ms 跨层预算关系"
            .to_string(),
      });
    }

    let upstream_max_retries: u32 =
      map.get("KNOWHUB_UPSTREAM_MAX_RETRIES").map(String::as_str).unwrap_or("2").parse().map_err(
        |e| ConfigError::InvalidValue {
          key: "KNOWHUB_UPSTREAM_MAX_RETRIES",
          reason: format!("必须为非负整数 ({e})"),
        },
      )?;
    if upstream_max_retries > 5 {
      return Err(ConfigError::InvalidValue {
        key: "KNOWHUB_UPSTREAM_MAX_RETRIES",
        reason: "最大重试次数不得超过 5 次，防止重试风暴放大".to_string(),
      });
    }

    let upstream_base_backoff_ms =
      parse_nonzero_u64(&map, "KNOWHUB_UPSTREAM_BASE_BACKOFF_MS", "30")?;
    let upstream_max_backoff_ms =
      parse_nonzero_u64(&map, "KNOWHUB_UPSTREAM_MAX_BACKOFF_MS", "400")?;
    let breaker_failure_threshold =
      parse_nonzero_u32(&map, "KNOWHUB_BREAKER_FAILURE_THRESHOLD", "3")?;
    let breaker_open_cooldown_ms =
      parse_nonzero_u64(&map, "KNOWHUB_BREAKER_OPEN_COOLDOWN_MS", "3000")?;

    Ok(Self {
      bind_addr,
      environment,
      database_url,
      db_max_connections,
      db_acquire_timeout_ms,
      max_body_bytes,
      max_in_flight,
      rate_per_sec,
      burst_capacity,
      request_timeout_ms,
      jwt_secret,
      access_ttl_secs,
      refresh_ttl_secs,
      argon2_m_cost_kib,
      argon2_t_cost,
      bootstrap_admin_user,
      tls,
      search_index_dir,
      search_writer_heap_mb,
      search_queue_capacity,
      stream_channel_capacity,
      room_broadcast_capacity,
      ws_send_timeout_ms,
      upstream_base_url,
      upstream_connect_timeout_ms,
      upstream_read_timeout_ms,
      upstream_call_timeout_ms,
      upstream_max_retries,
      upstream_base_backoff_ms,
      upstream_max_backoff_ms,
      breaker_failure_threshold,
      breaker_open_cooldown_ms,
    })
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
  use super::*;

  #[test]
  fn prod_requires_explicit_database_jwt_and_search_dir() {
    let err_db = AppConfig::from_pairs([("KNOWHUB_ENV", "prod")]).expect_err("missing db");
    assert_eq!(err_db, ConfigError::MissingKey("KNOWHUB_DATABASE_URL"));

    let err_jwt = AppConfig::from_pairs([
      ("KNOWHUB_ENV", "prod"),
      ("KNOWHUB_DATABASE_URL", "sqlite:///tmp/test.db"),
    ])
    .expect_err("missing jwt");
    assert_eq!(err_jwt, ConfigError::MissingKey("KNOWHUB_JWT_SECRET"));

    let err_search = AppConfig::from_pairs([
      ("KNOWHUB_ENV", "prod"),
      ("KNOWHUB_DATABASE_URL", "sqlite:///tmp/test.db"),
      ("KNOWHUB_JWT_SECRET", "super-secret-prod-jwt-key-over-32-bytes!"),
    ])
    .expect_err("missing search dir");
    assert_eq!(err_search, ConfigError::MissingKey("KNOWHUB_SEARCH_INDEX_DIR"));
  }

  #[test]
  fn secret_string_redacts_debug_and_display() {
    let cfg = AppConfig::from_pairs([
      ("KNOWHUB_ENV", "prod"),
      ("KNOWHUB_DATABASE_URL", "sqlite:///tmp/test.db"),
      ("KNOWHUB_JWT_SECRET", "super-secret-prod-jwt-key-over-32-bytes!"),
      ("KNOWHUB_SEARCH_INDEX_DIR", "/tmp/knowhub-idx"),
    ])
    .expect("valid prod config");

    let dbg_out = format!("{cfg:?}");
    assert!(!dbg_out.contains("super-secret-prod-jwt-key-over-32-bytes!"));
    assert!(dbg_out.contains("[REDACTED]"));
    assert_eq!(format!("{}", cfg.jwt_secret), "[REDACTED]");
    assert_eq!(cfg.jwt_secret.expose_secret(), "super-secret-prod-jwt-key-over-32-bytes!");
  }

  #[test]
  fn rejects_zero_body_limit() {
    let err = AppConfig::from_pairs([("KNOWHUB_MAX_BODY_BYTES", "0")]).expect_err("zero limit");
    assert!(matches!(err, ConfigError::InvalidValue { key: "KNOWHUB_MAX_BODY_BYTES", .. }));
  }

  #[test]
  fn rejects_acquire_timeout_not_smaller_than_request_timeout() {
    let err = AppConfig::from_pairs([
      ("KNOWHUB_DB_ACQUIRE_TIMEOUT_MS", "5000"),
      ("KNOWHUB_REQUEST_TIMEOUT_MS", "5000"),
    ])
    .expect_err("must reject acquire_timeout >= request_timeout");
    assert!(matches!(err, ConfigError::InvalidValue { key: "KNOWHUB_DB_ACQUIRE_TIMEOUT_MS", .. }));
  }

  #[test]
  fn rejects_tantivy_heap_budget_under_15mb() {
    let err = AppConfig::from_pairs([("KNOWHUB_SEARCH_WRITER_HEAP_MB", "8")])
      .expect_err("heap < 15MB must fail");
    assert!(err.to_string().contains("15 MiB"));
  }

  #[test]
  fn rejects_invalid_upstream_timeout_hierarchy_and_retry_cap() {
    let err = AppConfig::from_pairs([
      ("KNOWHUB_REQUEST_TIMEOUT_MS", "2000"),
      ("KNOWHUB_UPSTREAM_CALL_TIMEOUT_MS", "2000"),
    ])
    .expect_err("must reject upstream_call_timeout >= request_timeout");
    assert!(matches!(
      err,
      ConfigError::InvalidValue { key: "KNOWHUB_UPSTREAM_CALL_TIMEOUT_MS", .. }
    ));

    let err_retry = AppConfig::from_pairs([("KNOWHUB_UPSTREAM_MAX_RETRIES", "6")])
      .expect_err("retries > 5 must fail");
    assert!(matches!(
      err_retry,
      ConfigError::InvalidValue { key: "KNOWHUB_UPSTREAM_MAX_RETRIES", .. }
    ));
  }

  #[test]
  fn rejects_unpaired_tls_cert_or_key() {
    let err = AppConfig::from_pairs([("KNOWHUB_TLS_CERT", "/tmp/server.crt")])
      .expect_err("unpaired TLS cert must fail");
    assert!(matches!(err, ConfigError::InvalidValue { key: "KNOWHUB_TLS_CERT", .. }));
  }
}
