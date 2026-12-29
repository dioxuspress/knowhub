//! 生产级可观测性套件（v0.9）：
//! 1. W3C Trace Context（`traceparent: 00-<trace_id>-<span_id>-<flags>`）解析、子 Span 派生与全链路透传；
//! 2. 无锁原子桶 RED 直方图 + 低基数路由模板聚合（免疫随机 404 URL 标签基数爆炸）；
//! 3. `tokio-metrics::TaskMonitor` 异步任务轮询耗时与调度排队饥饿监控；
//! 4. 标准 Prometheus Text Exposition 0.0.4 `/metrics` 渲染与幂等 `try_init` JSON 日志初始化。

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use axum::extract::FromRequestParts;
use axum::http::HeaderName;
use axum::http::request::Parts;
use rand::Rng;
use tokio_metrics::TaskMonitor;
use tracing_subscriber::EnvFilter;

use crate::config::Environment;
use crate::error::AppError;
use crate::upstream::BreakerStateSnapshot;

pub static TRACEPARENT_HEADER: HeaderName = HeaderName::from_static("traceparent");

/// 固定微秒延迟分桶边界：1ms, 5ms, 10ms, 25ms, 50ms, 100ms, 250ms, 500ms, 1000ms（外加隐式 +Inf 总计数）
const LATENCY_BOUNDS_US: [u64; 9] =
  [1_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000];
const MAX_TRACKED_ROUTE_KEYS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
  pub trace_id: String,
  pub span_id: String,
  pub parent_span_id: Option<String>,
  pub trace_flags: u8,
}

impl TraceContext {
  /// 解析上游传入的 W3C `traceparent` 头并为当前服务节点派生全新的 64-bit `span_id`；
  /// 若格式不合规范（版本非 `00` 或全零 ID），返回 `None` 以便回退生成全新根链路。
  pub fn parse_and_fork_child(raw_header: &str) -> Option<Self> {
    let trimmed = raw_header.trim();
    let mut parts = trimmed.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags_hex = parts.next()?;
    if parts.next().is_some() {
      return None;
    }

    if version != "00"
      || trace_id.len() != 32
      || parent_id.len() != 16
      || flags_hex.len() != 2
      || !is_lowercase_hex(trace_id)
      || !is_lowercase_hex(parent_id)
      || !is_lowercase_hex(flags_hex)
      || trace_id.bytes().all(|b| b == b'0')
      || parent_id.bytes().all(|b| b == b'0')
    {
      return None;
    }

    let trace_flags = u8::from_str_radix(flags_hex, 16).ok()?;
    Some(Self {
      trace_id: trace_id.to_string(),
      span_id: random_nonzero_hex_u64(),
      parent_span_id: Some(parent_id.to_string()),
      trace_flags,
    })
  }

  pub fn new_root() -> Self {
    Self {
      trace_id: format!("{}{}", random_nonzero_hex_u64(), random_nonzero_hex_u64()),
      span_id: random_nonzero_hex_u64(),
      parent_span_id: None,
      trace_flags: 0x01,
    }
  }

  pub fn from_optional_header(raw: Option<&str>) -> Self {
    raw.and_then(Self::parse_and_fork_child).unwrap_or_else(Self::new_root)
  }

  /// 构造下游调用或响应回写使用的 W3C `traceparent` 头（以当前节点的 `span_id` 作为下游的父 Span）。
  pub fn to_traceparent(&self) -> String {
    format!("00-{}-{}-{:02x}", self.trace_id, self.span_id, self.trace_flags)
  }
}

impl<S> FromRequestParts<S> for TraceContext
where
  S: Send + Sync,
{
  type Rejection = AppError;

  async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
    if let Some(ctx) = parts.extensions.get::<Self>() {
      return Ok(ctx.clone());
    }
    Ok(Self::new_root())
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RouteLabelKey {
  method: String,
  route: String,
  status_class: &'static str,
}

pub struct TelemetryRegistry {
  latency_buckets: [AtomicU64; 9],
  latency_count: AtomicU64,
  latency_sum_micros: AtomicU64,
  rate_limited_total: AtomicU64,
  load_shed_total: AtomicU64,
  timed_out_total: AtomicU64,
  route_counters: Mutex<HashMap<RouteLabelKey, u64>>,
  http_task_monitor: TaskMonitor,
}

impl Default for TelemetryRegistry {
  fn default() -> Self {
    Self::new()
  }
}

impl TelemetryRegistry {
  pub fn new() -> Self {
    // 注意 tokio-metrics 经典陷阱（/docs/tokio-metrics/05-pitfalls/builder-cannot-move）：
    // `with_slow_poll_threshold` 返回 `&mut Builder`，而 `build(self)` 按值消费 Builder，不能单行链式调用！
    let mut builder = TaskMonitor::builder();
    builder.with_slow_poll_threshold(Duration::from_millis(5));
    let monitor = builder.build();
    Self {
      latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
      latency_count: AtomicU64::new(0),
      latency_sum_micros: AtomicU64::new(0),
      rate_limited_total: AtomicU64::new(0),
      load_shed_total: AtomicU64::new(0),
      timed_out_total: AtomicU64::new(0),
      route_counters: Mutex::new(HashMap::new()),
      http_task_monitor: monitor,
    }
  }

  pub fn task_monitor(&self) -> &TaskMonitor {
    &self.http_task_monitor
  }

  pub fn record_rate_limited(&self) {
    self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
  }

  pub fn record_load_shed(&self) {
    self.load_shed_total.fetch_add(1, Ordering::Relaxed);
  }

  pub fn record_timeout(&self) {
    self.timed_out_total.fetch_add(1, Ordering::Relaxed);
  }

  /// 记录单次 HTTP 请求 RED（Rate / Errors / Duration）观测点：
  /// 注意非累加原子桶在抓取渲染时再前缀求和转换为 Prometheus 累积桶（`le`），写路径仅需单次原子自增！
  pub fn observe_http_request(
    &self,
    method: &str,
    route_template: &str,
    status: u16,
    elapsed: Duration,
  ) {
    let micros = (elapsed.as_micros().min(u128::from(u64::MAX))) as u64;
    self.latency_count.fetch_add(1, Ordering::Relaxed);
    self.latency_sum_micros.fetch_add(micros, Ordering::Relaxed);

    for (idx, bound_us) in LATENCY_BOUNDS_US.iter().enumerate() {
      if micros <= *bound_us {
        self.latency_buckets[idx].fetch_add(1, Ordering::Relaxed);
        break;
      }
    }

    let status_class = match status {
      200..=299 => "2xx",
      300..=399 => "3xx",
      400..=499 => "4xx",
      _ => "5xx",
    };

    if let Ok(mut map) = self.route_counters.lock() {
      let safe_route =
        if map.len() >= MAX_TRACKED_ROUTE_KEYS { "overflow_guard" } else { route_template };
      let key =
        RouteLabelKey { method: method.to_string(), route: safe_route.to_string(), status_class };
      let entry = map.entry(key).or_insert(0);
      *entry = entry.saturating_add(1);
    }
  }

  pub fn render_prometheus(&self, in_flight: usize, breaker: BreakerStateSnapshot) -> String {
    let mut out = String::with_capacity(2048);

    let _ = writeln!(
      out,
      "# HELP knowhub_http_in_flight_requests Current number of in-flight HTTP requests."
    );
    let _ = writeln!(out, "# TYPE knowhub_http_in_flight_requests gauge");
    let _ = writeln!(out, "knowhub_http_in_flight_requests {in_flight}");

    let breaker_code = match breaker {
      BreakerStateSnapshot::Closed => 0,
      BreakerStateSnapshot::Open => 1,
      BreakerStateSnapshot::HalfOpen => 2,
    };
    let _ = writeln!(
      out,
      "# HELP knowhub_upstream_circuit_breaker_state Upstream circuit breaker state (0=closed, 1=open, 2=half_open)."
    );
    let _ = writeln!(out, "# TYPE knowhub_upstream_circuit_breaker_state gauge");
    let _ = writeln!(out, "knowhub_upstream_circuit_breaker_state {breaker_code}");

    let _ = writeln!(
      out,
      "# HELP knowhub_edge_rejections_total Edge governance fast-fail rejections by reason."
    );
    let _ = writeln!(out, "# TYPE knowhub_edge_rejections_total counter");
    let _ = writeln!(
      out,
      "knowhub_edge_rejections_total{{reason=\"rate_limited\"}} {}",
      self.rate_limited_total.load(Ordering::Relaxed)
    );
    let _ = writeln!(
      out,
      "knowhub_edge_rejections_total{{reason=\"load_shed\"}} {}",
      self.load_shed_total.load(Ordering::Relaxed)
    );
    let _ = writeln!(
      out,
      "knowhub_edge_rejections_total{{reason=\"timeout\"}} {}",
      self.timed_out_total.load(Ordering::Relaxed)
    );

    let _ = writeln!(
      out,
      "# HELP knowhub_http_requests_total Total HTTP requests partitioned by low-cardinality route template."
    );
    let _ = writeln!(out, "# TYPE knowhub_http_requests_total counter");
    if let Ok(map) = self.route_counters.lock() {
      let mut sorted: Vec<_> = map.iter().collect();
      sorted.sort_by(|(a, _), (b, _)| {
        (&a.route, &a.method, a.status_class).cmp(&(&b.route, &b.method, b.status_class))
      });
      for (k, count) in sorted {
        let escaped_route = escape_prom_label(&k.route);
        let _ = writeln!(
          out,
          "knowhub_http_requests_total{{method=\"{}\",route=\"{}\",status_class=\"{}\"}} {}",
          k.method, escaped_route, k.status_class, count
        );
      }
    }

    let _ = writeln!(
      out,
      "# HELP knowhub_http_request_duration_seconds HTTP request latency histogram in seconds."
    );
    let _ = writeln!(out, "# TYPE knowhub_http_request_duration_seconds histogram");
    let total_count = self.latency_count.load(Ordering::Relaxed);
    let sum_secs = (self.latency_sum_micros.load(Ordering::Relaxed) as f64) / 1_000_000.0;
    let mut cumulative = 0_u64;
    for (idx, bound_us) in LATENCY_BOUNDS_US.iter().enumerate() {
      cumulative = cumulative.saturating_add(self.latency_buckets[idx].load(Ordering::Relaxed));
      let le_secs = (*bound_us as f64) / 1_000_000.0;
      let _ = writeln!(
        out,
        "knowhub_http_request_duration_seconds_bucket{{le=\"{le_secs:.3}\"}} {cumulative}"
      );
    }
    let _ =
      writeln!(out, "knowhub_http_request_duration_seconds_bucket{{le=\"+Inf\"}} {total_count}");
    let _ = writeln!(out, "knowhub_http_request_duration_seconds_sum {sum_secs:.6}");
    let _ = writeln!(out, "knowhub_http_request_duration_seconds_count {total_count}");

    // 采集 tokio-metrics 累积运行指标：监测异步调度排队延迟与慢轮询（>5ms 阻塞异步线程）告警！
    let task_m = self.http_task_monitor.cumulative();
    let _ = writeln!(
      out,
      "# HELP knowhub_tokio_tasks_instrumented_total Total async request futures instrumented by tokio-metrics."
    );
    let _ = writeln!(out, "# TYPE knowhub_tokio_tasks_instrumented_total counter");
    let _ = writeln!(out, "knowhub_tokio_tasks_instrumented_total {}", task_m.instrumented_count);

    let _ = writeln!(
      out,
      "# HELP knowhub_tokio_task_polls_total Total Future::poll invocations across HTTP tasks."
    );
    let _ = writeln!(out, "# TYPE knowhub_tokio_task_polls_total counter");
    let _ = writeln!(out, "knowhub_tokio_task_polls_total {}", task_m.total_poll_count);

    let _ = writeln!(
      out,
      "# HELP knowhub_tokio_task_slow_polls_total Polls exceeding 5ms threshold (blocking-in-async indicator)."
    );
    let _ = writeln!(out, "# TYPE knowhub_tokio_task_slow_polls_total counter");
    let _ = writeln!(out, "knowhub_tokio_task_slow_polls_total {}", task_m.total_slow_poll_count);

    let sched_secs = task_m.total_scheduled_duration.as_secs_f64();
    let _ = writeln!(
      out,
      "# HELP knowhub_tokio_task_scheduled_seconds_total Cumulative time tasks spent waiting in Tokio run queue."
    );
    let _ = writeln!(out, "# TYPE knowhub_tokio_task_scheduled_seconds_total counter");
    let _ = writeln!(out, "knowhub_tokio_task_scheduled_seconds_total {sched_secs:.6}");

    out
  }
}

/// 幂等全局日志订阅器初始化：
/// - 生产环境开启结构化 JSON 输出并展平当前 Span 上下文（自动注入 `trace_id` / `span_id`）；
/// - 使用 `OnceLock` + `try_init` 杜绝并行集成测试多次初始化触发 panic！
pub fn init_tracing_subscriber(env: Environment) {
  static INIT: OnceLock<()> = OnceLock::new();
  INIT.get_or_init(|| {
    let filter = EnvFilter::try_from_default_env()
      .unwrap_or_else(|_| EnvFilter::new("knowhub=info,axum=info"));
    match env {
      Environment::Prod => {
        let _ = tracing_subscriber::fmt()
          .with_env_filter(filter)
          .json()
          .with_current_span(true)
          .flatten_event(true)
          .try_init();
      }
      Environment::Dev => {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).compact().try_init();
      }
    }
  });
}

fn is_lowercase_hex(s: &str) -> bool {
  s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn random_nonzero_hex_u64() -> String {
  let mut rng = rand::rng();
  let mut v: u64 = rng.random();
  if v == 0 {
    v = 1;
  }
  format!("{v:016x}")
}

fn escape_prom_label(raw: &str) -> String {
  raw.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
  use super::*;

  #[test]
  fn w3c_traceparent_parser_validates_spec_and_rejects_all_zero_ids() {
    let valid =
      TraceContext::parse_and_fork_child("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        .expect("valid traceparent");
    assert_eq!(valid.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(valid.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
    assert_ne!(valid.span_id, "00f067aa0ba902b7");
    assert_eq!(valid.trace_flags, 0x01);

    assert!(
      TraceContext::parse_and_fork_child("00-00000000000000000000000000000000-00f067aa0ba902b7-01")
        .is_none()
    );
    assert!(
      TraceContext::parse_and_fork_child("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01")
        .is_none()
    );
  }
}
