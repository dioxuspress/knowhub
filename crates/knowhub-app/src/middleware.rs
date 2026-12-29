//! 边缘治理与全链路追踪中间件（v0.9）：
//! - 在最外层提取或派生 W3C `traceparent` 与 `x-request-id`；
//! - 使用 `tracing::Instrument::instrument`（严禁在 `async` 中持有 `Span::enter()` 跨越 `.await`！）与 `tokio_metrics::TaskMonitor::instrument` 双重包裹请求 Future；
//! - 采集 RED 直方图指标并将 `traceparent` + `x-request-id` 统一写回响应头。

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use tower::{Layer, Service};
use tracing::Instrument;

use crate::error::AppError;
use crate::extract::RequestId;
use crate::telemetry::{TRACEPARENT_HEADER, TelemetryRegistry, TraceContext};

pub static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

#[derive(Clone, Debug)]
pub struct MatchedRouteTemplate(pub String);

/// 挂载在 `Router::route_layer` 的轻量级桥接函数：
/// 仅当路由成功匹配时执行，将低基数路由模板（如 `/api/v1/articles/{slug}`）写入 `Response` 扩展供外层指标聚合读取；
/// 未匹配路由（随机 404 扫描）不会触发此层，外层自动归并到 `route="unmatched"`，彻底免疫高基数内存爆炸！
pub async fn propagate_matched_route(req: Request, next: Next) -> Response {
  let matched = req.extensions().get::<MatchedPath>().map(|m| m.as_str().to_string());
  let mut resp = next.run(req).await;
  if let Some(template) = matched {
    resp.extensions_mut().insert(MatchedRouteTemplate(template));
  }
  resp
}

pub struct AtomicTokenBucket {
  origin: Instant,
  rate_milli_per_ms: u64,
  burst_milli: u64,
  packed_state: AtomicU64,
}

impl AtomicTokenBucket {
  pub fn new(rate_per_sec: u32, burst_capacity: u32) -> Self {
    let burst_milli = u64::from(burst_capacity).saturating_mul(1_000).min(u64::from(u32::MAX));
    Self {
      origin: Instant::now(),
      rate_milli_per_ms: u64::from(rate_per_sec),
      burst_milli,
      packed_state: AtomicU64::new(burst_milli),
    }
  }

  pub fn try_acquire_one(&self) -> Result<(), u64> {
    let now_ms = (self.origin.elapsed().as_millis() as u64) & 0xFFFF_FFFF;
    let mut cur = self.packed_state.load(Ordering::Relaxed);
    loop {
      let last_ms = cur >> 32;
      let stored_milli = cur & 0xFFFF_FFFF;
      let delta_ms = now_ms.wrapping_sub(last_ms);
      let refilled = stored_milli
        .saturating_add(delta_ms.saturating_mul(self.rate_milli_per_ms))
        .min(self.burst_milli);

      if refilled < 1_000 {
        let deficit = 1_000_u64.saturating_sub(refilled);
        let wait_ms = deficit.div_ceil(self.rate_milli_per_ms.max(1));
        return Err(wait_ms.div_ceil(1_000).max(1));
      }

      let next_milli = refilled - 1_000;
      let next_packed = (now_ms << 32) | (next_milli & 0xFFFF_FFFF);
      match self.packed_state.compare_exchange_weak(
        cur,
        next_packed,
        Ordering::AcqRel,
        Ordering::Relaxed,
      ) {
        Ok(_) => return Ok(()),
        Err(actual) => cur = actual,
      }
    }
  }
}

struct InFlightGuard {
  counter: Arc<AtomicUsize>,
}

impl Drop for InFlightGuard {
  fn drop(&mut self) {
    self.counter.fetch_sub(1, Ordering::Release);
  }
}

#[derive(Clone)]
pub struct EdgeGovernanceLayer {
  shared: Arc<EdgeShared>,
}

struct EdgeShared {
  req_seq: AtomicU64,
  in_flight: Arc<AtomicUsize>,
  max_in_flight: usize,
  bucket: AtomicTokenBucket,
  timeout: Duration,
  telemetry: Arc<TelemetryRegistry>,
}

impl EdgeGovernanceLayer {
  pub fn new(
    max_in_flight: usize,
    rate_per_sec: u32,
    burst_capacity: u32,
    timeout: Duration,
    telemetry: Arc<TelemetryRegistry>,
  ) -> Self {
    Self {
      shared: Arc::new(EdgeShared {
        req_seq: AtomicU64::new(1),
        in_flight: Arc::new(AtomicUsize::new(0)),
        max_in_flight: max_in_flight.max(1),
        bucket: AtomicTokenBucket::new(rate_per_sec, burst_capacity),
        timeout,
        telemetry,
      }),
    }
  }

  pub fn current_in_flight(&self) -> usize {
    self.shared.in_flight.load(Ordering::Acquire)
  }
}

impl<S> Layer<S> for EdgeGovernanceLayer {
  type Service = EdgeGovernanceService<S>;

  fn layer(&self, inner: S) -> Self::Service {
    EdgeGovernanceService { inner, shared: Arc::clone(&self.shared) }
  }
}

#[derive(Clone)]
pub struct EdgeGovernanceService<S> {
  inner: S,
  shared: Arc<EdgeShared>,
}

impl<S> Service<Request> for EdgeGovernanceService<S>
where
  S: Service<Request, Response = Response> + Clone + Send + 'static,
  S::Future: Send + 'static,
{
  type Response = Response;
  type Error = S::Error;
  type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

  fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
    self.inner.poll_ready(cx)
  }

  fn call(&mut self, mut req: Request) -> Self::Future {
    let fresh_clone = self.inner.clone();
    let mut ready_inner = std::mem::replace(&mut self.inner, fresh_clone);
    let shared = Arc::clone(&self.shared);
    let started_at = Instant::now();

    let req_id_str = req
      .headers()
      .get(&X_REQUEST_ID)
      .and_then(|v| v.to_str().ok())
      .filter(|s| !s.trim().is_empty() && s.len() <= 64)
      .map(str::to_string)
      .unwrap_or_else(|| {
        let seq = shared.req_seq.fetch_add(1, Ordering::Relaxed);
        format!("kh-{seq:08x}")
      });

    let raw_tp = req.headers().get(&TRACEPARENT_HEADER).and_then(|v| v.to_str().ok());
    let trace_ctx = TraceContext::from_optional_header(raw_tp);
    let resp_traceparent = trace_ctx.to_traceparent();

    let method_str = req.method().as_str().to_string();
    let path_str = req.uri().path().to_string();
    let is_exempt_probe = path_str == "/healthz" || path_str == "/metrics";

    let req_span = tracing::info_span!(
      "http_request",
      trace_id = %trace_ctx.trace_id,
      span_id = %trace_ctx.span_id,
      parent_span_id = trace_ctx.parent_span_id.as_deref().unwrap_or("root"),
      request_id = %req_id_str,
      method = %method_str,
    );

    req.extensions_mut().insert(RequestId(req_id_str.clone().into_boxed_str()));
    req.extensions_mut().insert(trace_ctx);

    let monitor = shared.telemetry.task_monitor().clone();

    let instrumented_work = async move {
      let finalize = |mut resp: Response, fallback_route: &str| -> Response {
        if let Ok(hv) = HeaderValue::from_str(&req_id_str) {
          resp.headers_mut().insert(X_REQUEST_ID.clone(), hv);
        }
        if let Ok(tp_hv) = HeaderValue::from_str(&resp_traceparent) {
          resp.headers_mut().insert(TRACEPARENT_HEADER.clone(), tp_hv);
        }
        let route_label = resp
          .extensions()
          .get::<MatchedRouteTemplate>()
          .map(|m| m.0.as_str())
          .unwrap_or(fallback_route);
        shared.telemetry.observe_http_request(
          &method_str,
          route_label,
          resp.status().as_u16(),
          started_at.elapsed(),
        );
        resp
      };

      if !is_exempt_probe {
        let prev = shared.in_flight.fetch_add(1, Ordering::AcqRel);
        let _guard = InFlightGuard { counter: Arc::clone(&shared.in_flight) };
        if prev >= shared.max_in_flight {
          shared.telemetry.record_load_shed();
          let resp = AppError::ServiceUnavailable(format!(
            "当前并发请求数已达上限 ({})，触发快速丢载保护",
            shared.max_in_flight
          ))
          .into_problem_response(Some(req_id_str.clone()));
          return Ok(finalize(resp, "edge_load_shed"));
        }

        if let Err(retry_secs) = shared.bucket.try_acquire_one() {
          shared.telemetry.record_rate_limited();
          let resp = AppError::TooManyRequests {
            retry_after_secs: retry_secs,
            detail: "请求速率超出配额，请按 Retry-After 退避重试".to_string(),
          }
          .into_problem_response(Some(req_id_str.clone()));
          return Ok(finalize(resp, "edge_rate_limited"));
        }

        return match tokio::time::timeout(shared.timeout, ready_inner.call(req)).await {
          Ok(Ok(resp)) => Ok(finalize(resp, "unmatched")),
          Ok(Err(err)) => Err(err),
          Err(_elapsed) => {
            shared.telemetry.record_timeout();
            let resp = AppError::GatewayTimeout(format!(
              "请求处理超过 {} ms 截止时间预算",
              shared.timeout.as_millis()
            ))
            .into_problem_response(Some(req_id_str.clone()));
            Ok(finalize(resp, "edge_timeout"))
          }
        };
      }

      let resp = ready_inner.call(req).await?;
      Ok(finalize(resp, &path_str))
    }
    .instrument(req_span);

    // 注意：`tracing::Instrument` 对所有 `T: Sized` 做了泛型覆盖实现，同作用域内必须用全限定语法调用 `TaskMonitor::instrument`！
    Box::pin(tokio_metrics::TaskMonitor::instrument(&monitor, instrumented_work))
  }
}
