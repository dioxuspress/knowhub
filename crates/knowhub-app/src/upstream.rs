//! 高可靠外部 HTTP 客户端（v0.9 增强版：自动向上游透传 W3C `traceparent` 与 `x-request-id`）。

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::Rng;
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::store::Article;
use crate::telemetry::TraceContext;

#[derive(Debug, Clone)]
pub struct UpstreamConfig {
  pub base_url: Option<String>,
  pub connect_timeout: Duration,
  pub read_timeout: Duration,
  pub call_timeout: Duration,
  pub max_retries: u32,
  pub base_backoff: Duration,
  pub max_backoff: Duration,
  pub failure_threshold: u32,
  pub open_cooldown: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakerStateSnapshot {
  Closed,
  Open,
  HalfOpen,
}

#[derive(Debug)]
enum BreakerPhase {
  Closed { consecutive_failures: u32 },
  Open { opened_at: Instant },
  HalfOpen { probe_in_flight: bool },
}

pub struct CircuitBreaker {
  failure_threshold: u32,
  open_cooldown: Duration,
  phase: Mutex<BreakerPhase>,
}

struct BreakerPermit<'a> {
  breaker: &'a CircuitBreaker,
  is_probe: bool,
  settled: bool,
}

impl<'a> BreakerPermit<'a> {
  fn record_success(mut self) {
    self.settled = true;
    self.breaker.on_success();
  }

  fn record_failure(mut self) {
    self.settled = true;
    self.breaker.on_failure();
  }

  fn disarm(mut self) {
    self.settled = true;
    if self.is_probe {
      let mut guard = self.breaker.phase.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
      if let BreakerPhase::HalfOpen { probe_in_flight } = &mut *guard {
        *probe_in_flight = false;
      }
    }
  }
}

impl Drop for BreakerPermit<'_> {
  fn drop(&mut self) {
    if !self.settled && self.is_probe {
      self.breaker.on_failure();
    }
  }
}

impl CircuitBreaker {
  pub fn new(failure_threshold: u32, open_cooldown: Duration) -> Self {
    Self {
      failure_threshold: failure_threshold.max(1),
      open_cooldown,
      phase: Mutex::new(BreakerPhase::Closed { consecutive_failures: 0 }),
    }
  }

  pub fn snapshot(&self) -> BreakerStateSnapshot {
    let guard = self.phase.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    match &*guard {
      BreakerPhase::Closed { .. } => BreakerStateSnapshot::Closed,
      BreakerPhase::Open { opened_at } => {
        if opened_at.elapsed() >= self.open_cooldown {
          BreakerStateSnapshot::HalfOpen
        } else {
          BreakerStateSnapshot::Open
        }
      }
      BreakerPhase::HalfOpen { .. } => BreakerStateSnapshot::HalfOpen,
    }
  }

  fn acquire(&self) -> Result<BreakerPermit<'_>, Duration> {
    let mut guard = self.phase.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    match &mut *guard {
      BreakerPhase::Closed { .. } => {
        Ok(BreakerPermit { breaker: self, is_probe: false, settled: false })
      }
      BreakerPhase::Open { opened_at } => {
        let elapsed = opened_at.elapsed();
        if elapsed >= self.open_cooldown {
          *guard = BreakerPhase::HalfOpen { probe_in_flight: true };
          Ok(BreakerPermit { breaker: self, is_probe: true, settled: false })
        } else {
          Err(self.open_cooldown.saturating_sub(elapsed))
        }
      }
      BreakerPhase::HalfOpen { probe_in_flight } => {
        if *probe_in_flight {
          Err(Duration::from_millis(100))
        } else {
          *probe_in_flight = true;
          Ok(BreakerPermit { breaker: self, is_probe: true, settled: false })
        }
      }
    }
  }

  fn on_success(&self) {
    let mut guard = self.phase.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = BreakerPhase::Closed { consecutive_failures: 0 };
  }

  fn on_failure(&self) {
    let mut guard = self.phase.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    match &mut *guard {
      BreakerPhase::Closed { consecutive_failures } => {
        *consecutive_failures = consecutive_failures.saturating_add(1);
        if *consecutive_failures >= self.failure_threshold {
          *guard = BreakerPhase::Open { opened_at: Instant::now() };
        }
      }
      BreakerPhase::HalfOpen { .. } | BreakerPhase::Open { .. } => {
        *guard = BreakerPhase::Open { opened_at: Instant::now() };
      }
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamSummarizeRequest {
  pub slug: String,
  pub title: String,
  pub body_md: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpstreamSummarizeResponse {
  pub slug: String,
  pub tl_dr: String,
  pub source: String,
  pub attempts: u32,
  pub trace_id: String,
}

#[derive(Debug, Clone, Deserialize)]
struct RemoteSummaryPayload {
  tl_dr: String,
}

pub struct UpstreamConnector {
  client: Client,
  cfg: UpstreamConfig,
  breaker: Arc<CircuitBreaker>,
}

impl UpstreamConnector {
  pub fn new(cfg: UpstreamConfig) -> Result<Self, AppError> {
    let client = Client::builder()
      .user_agent(concat!("knowhub/", env!("CARGO_PKG_VERSION")))
      .connect_timeout(cfg.connect_timeout)
      .read_timeout(cfg.read_timeout)
      .timeout(cfg.call_timeout)
      .pool_max_idle_per_host(16)
      .pool_idle_timeout(Duration::from_secs(60))
      .build()
      .map_err(|e| AppError::Internal(format!("构造上游 reqwest::Client 失败: {e}")))?;

    Ok(Self::with_client(client, cfg))
  }

  pub fn with_client(client: Client, cfg: UpstreamConfig) -> Self {
    let breaker = Arc::new(CircuitBreaker::new(cfg.failure_threshold, cfg.open_cooldown));
    Self { client, cfg, breaker }
  }

  pub fn breaker_state(&self) -> BreakerStateSnapshot {
    self.breaker.snapshot()
  }

  #[tracing::instrument(
    name = "upstream_summarize",
    skip(self, article, trace),
    fields(slug = %article.slug, trace_id = %trace.trace_id)
  )]
  pub async fn summarize_article(
    &self,
    article: &Article,
    request_id: &str,
    trace: &TraceContext,
    idempotency_key: Option<&str>,
  ) -> Result<UpstreamSummarizeResponse, AppError> {
    let Some(base_url) = &self.cfg.base_url else {
      return Ok(UpstreamSummarizeResponse {
        slug: article.slug.clone(),
        tl_dr: format!("{}（本地降级摘要）", article.summary),
        source: "local_fallback".to_string(),
        attempts: 1,
        trace_id: trace.trace_id.clone(),
      });
    };

    let endpoint = format!("{}/v1/summarize", base_url.trim_end_matches('/'));
    let body = UpstreamSummarizeRequest {
      slug: article.slug.clone(),
      title: article.title.clone(),
      body_md: article.body_md.clone(),
    };
    let outbound_tp = trace.to_traceparent();

    let can_retry = is_method_idempotent(&Method::POST, idempotency_key);
    let max_attempts = if can_retry { self.cfg.max_retries.saturating_add(1) } else { 1 };

    let mut last_err_msg = String::new();

    for attempt_idx in 0..max_attempts {
      let attempt_no = attempt_idx + 1;
      let permit = self.breaker.acquire().map_err(|remain| {
        AppError::ServiceUnavailable(format!(
          "上游 AI 服务熔断器开启中，请在 {}ms 后重试",
          remain.as_millis().max(1)
        ))
      })?;

      let mut req_builder = self
        .client
        .post(&endpoint)
        .header("x-request-id", request_id)
        .header("traceparent", &outbound_tp)
        .json(&body);

      if let Some(idem) = idempotency_key {
        req_builder = req_builder.header("idempotency-key", idem);
      }

      match req_builder.send().await {
        Ok(resp) => {
          let status = resp.status();
          if status.is_success() {
            match resp.json::<RemoteSummaryPayload>().await {
              Ok(parsed) => {
                permit.record_success();
                return Ok(UpstreamSummarizeResponse {
                  slug: article.slug.clone(),
                  tl_dr: parsed.tl_dr,
                  source: "upstream_ai".to_string(),
                  attempts: attempt_no,
                  trace_id: trace.trace_id.clone(),
                });
              }
              Err(decode_err) => {
                permit.record_failure();
                last_err_msg = format!("解析上游响应体失败: {decode_err}");
              }
            }
          } else if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            let retry_after_hint = parse_retry_after_header(resp.headers());
            permit.record_failure();
            last_err_msg = format!("上游返回瞬态错误状态码 {status}");

            if attempt_no < max_attempts {
              let sleep_dur =
                retry_after_hint.map(|d| d.min(self.cfg.max_backoff)).unwrap_or_else(|| {
                  full_jitter_backoff(self.cfg.base_backoff, self.cfg.max_backoff, attempt_idx)
                });
              tokio::time::sleep(sleep_dur).await;
              continue;
            }
          } else {
            permit.disarm();
            return Err(AppError::BadRequest(format!("上游拒绝了摘要请求（HTTP {status}）")));
          }
        }
        Err(net_err) => {
          permit.record_failure();
          last_err_msg = format!("上游网络或超时异常: {net_err}");
        }
      }

      if attempt_no < max_attempts {
        let sleep_dur =
          full_jitter_backoff(self.cfg.base_backoff, self.cfg.max_backoff, attempt_idx);
        tokio::time::sleep(sleep_dur).await;
      }
    }

    Err(AppError::ServiceUnavailable(format!(
      "调用上游 AI 服务失败（共尝试 {max_attempts} 次）：{last_err_msg}"
    )))
  }
}

pub fn is_method_idempotent(method: &Method, idempotency_key: Option<&str>) -> bool {
  matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS | Method::PUT | Method::DELETE)
    || idempotency_key.is_some_and(|k| !k.trim().is_empty())
}

fn parse_retry_after_header(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
  let raw = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?;
  let secs: u64 = raw.trim().parse().ok()?;
  Some(Duration::from_secs(secs))
}

pub fn full_jitter_backoff(base: Duration, cap: Duration, attempt: u32) -> Duration {
  let factor = 1_u64.checked_shl(attempt.min(16)).unwrap_or(u64::MAX);
  let exp_ms = (base.as_millis() as u64).saturating_mul(factor).min(cap.as_millis() as u64).max(1);
  let sampled_ms = rand::rng().random_range(1..=exp_ms);
  Duration::from_millis(sampled_ms)
}
