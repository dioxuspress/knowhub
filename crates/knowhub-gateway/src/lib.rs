//! Decoupled Pingora 0.9 edge reverse proxy for `knowhub`:
//! 1. Caps HTTP/1.1 idle keepalive duration (avoiding Pingora's default `Some(0)` infinite keepalive) and sets explicit upstream `connection_timeout` / `read_timeout`;
//! 2. Runs active `HttpHealthCheck` against backend `GET /readyz` to evict draining or unhealthy peers;
//! 3. Supports deterministic canary traffic splitting (`x-knowhub-canary` override or sticky hash weight `0..=100%`) with lossless automatic fallback to `stable`;
//! 4. Strips spoofed `Forwarded`, overwrites `X-Forwarded-For` / `X-Real-IP`, coalesces HTTP/2 multi-segment `cookie` headers (RFC 9113 §8.2.3), and preserves application-issued CSP headers.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr as StdSocketAddr;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use pingora_core::protocols::l4::socket::SocketAddr as PingoraSocketAddr;
use pingora_core::protocols::l4::stream::Stream as L4Stream;
use pingora_core::protocols::{GetSocketDigest, SocketDigest, Stream as PingoraStream};
use pingora_core::server::ShutdownWatch;
use pingora_core::server::configuration::ServerConf;
use pingora_core::services::listening::Service as ListeningService;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::{Error as PingoraError, Result as PingoraResult};
use pingora_http::{RequestHeader, ResponseHeader};
use pingora_load_balancing::LoadBalancer;
use pingora_load_balancing::health_check::HttpHealthCheck;
use pingora_load_balancing::selection::RoundRobin;
use pingora_proxy::{ProxyHttp, Session, http_proxy};
use tokio::net::TcpListener;
use tokio::sync::watch;

pub const HSTS_HEADER_VALUE: &str = "max-age=31536000; includeSubDomains";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayError {
  InvalidConfig(String),
  Runtime(String),
}

impl fmt::Display for GatewayError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidConfig(msg) => write!(f, "invalid gateway configuration: {msg}"),
      Self::Runtime(msg) => write!(f, "gateway runtime error: {msg}"),
    }
  }
}

impl std::error::Error for GatewayError {}

#[derive(Debug, Clone)]
pub struct GatewayConfig {
  pub stable_upstreams: Vec<String>,
  pub canary_upstreams: Vec<String>,
  pub canary_weight_percent: u8,
  pub downstream_keepalive_secs: u64,
  pub upstream_connect_timeout: Duration,
  pub upstream_read_timeout: Duration,
  pub host_redirects: HashMap<String, String>,
}

impl Default for GatewayConfig {
  fn default() -> Self {
    Self {
      stable_upstreams: vec!["127.0.0.1:8080".to_string()],
      canary_upstreams: Vec::new(),
      canary_weight_percent: 0,
      downstream_keepalive_secs: 60,
      upstream_connect_timeout: Duration::from_millis(800),
      upstream_read_timeout: Duration::from_secs(5),
      host_redirects: HashMap::new(),
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteLane {
  Stable,
  Canary,
  CanaryFallbackStable,
}

impl RouteLane {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::Stable => "stable",
      Self::Canary => "canary",
      Self::CanaryFallbackStable => "canary_fallback_stable",
    }
  }
}

pub struct GatewayCtx {
  pub want_canary: bool,
  pub chosen_lane: RouteLane,
}

#[derive(Clone)]
pub struct KnowhubEdgeGateway {
  stable_lb: Arc<LoadBalancer<RoundRobin>>,
  canary_lb: Option<Arc<LoadBalancer<RoundRobin>>>,
  canary_weight_percent: u8,
  downstream_keepalive_secs: u64,
  upstream_connect_timeout: Duration,
  upstream_read_timeout: Duration,
  host_redirects: Arc<HashMap<String, String>>,
}

impl KnowhubEdgeGateway {
  pub fn new(cfg: GatewayConfig) -> Result<Self, GatewayError> {
    if cfg.stable_upstreams.is_empty() {
      return Err(GatewayError::InvalidConfig(
        "at least one stable_upstreams backend is required".to_string(),
      ));
    }
    if cfg.canary_weight_percent > 100 {
      return Err(GatewayError::InvalidConfig(
        "canary_weight_percent must be within 0..=100".to_string(),
      ));
    }

    let stable_lb = build_readyz_lb(&cfg.stable_upstreams, cfg.upstream_connect_timeout)?;
    let canary_lb = if cfg.canary_upstreams.is_empty() {
      None
    } else {
      Some(build_readyz_lb(&cfg.canary_upstreams, cfg.upstream_connect_timeout)?)
    };

    Ok(Self {
      stable_lb,
      canary_lb,
      canary_weight_percent: cfg.canary_weight_percent,
      downstream_keepalive_secs: cfg.downstream_keepalive_secs.max(1),
      upstream_connect_timeout: cfg.upstream_connect_timeout,
      upstream_read_timeout: cfg.upstream_read_timeout,
      host_redirects: Arc::new(cfg.host_redirects),
    })
  }

  /// Runs a full synchronous round of active HTTP `/readyz` probes across stable and canary pools.
  pub async fn run_health_checks_once(&self) {
    self.stable_lb.backends().run_health_check(false).await;
    if let Some(canary) = &self.canary_lb {
      canary.backends().run_health_check(false).await;
    }
  }

  pub fn decide_canary(&self, req: &RequestHeader) -> bool {
    if self.canary_lb.is_none() {
      return false;
    }
    if let Some(mode) = req.headers.get("x-knowhub-canary").and_then(|v| v.to_str().ok()) {
      let trimmed = mode.trim();
      if trimmed.eq_ignore_ascii_case("always") || trimmed == "1" {
        return true;
      }
      if trimmed.eq_ignore_ascii_case("never") || trimmed == "0" {
        return false;
      }
    }
    if self.canary_weight_percent == 0 {
      return false;
    }
    if self.canary_weight_percent >= 100 {
      return true;
    }
    let sticky_key = req
      .headers
      .get("x-canary-key")
      .and_then(|v| v.to_str().ok())
      .unwrap_or_else(|| req.uri.path());
    (fnv1a_hash_u64(sticky_key.as_bytes()) % 100) < u64::from(self.canary_weight_percent)
  }

  pub fn match_redirect(&self, req: &RequestHeader) -> Option<String> {
    if self.host_redirects.is_empty() {
      return None;
    }
    let host = extract_normalized_host(req)?;
    let target_base = self.host_redirects.get(&host)?.trim_end_matches('/');
    let path_q = req.uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    if path_q.starts_with('/') {
      Some(format!("{target_base}{path_q}"))
    } else {
      Some(format!("{target_base}/{path_q}"))
    }
  }
}

fn build_readyz_lb(
  addrs: &[String],
  connect_timeout: Duration,
) -> Result<Arc<LoadBalancer<RoundRobin>>, GatewayError> {
  let mut lb = LoadBalancer::try_from_iter(addrs.iter().map(String::as_str))
    .map_err(|e| GatewayError::InvalidConfig(format!("failed to parse upstream address: {e}")))?;

  let mut hc = HttpHealthCheck::new("knowhub.internal", false);
  let mut probe_req = RequestHeader::build("GET", b"/readyz", None)
    .map_err(|e| GatewayError::Runtime(format!("failed to build /readyz probe header: {e}")))?;
  let _ = probe_req.insert_header("Host", "knowhub.internal");
  hc.req = probe_req;
  hc.peer_template.options.connection_timeout = Some(connect_timeout);
  hc.peer_template.options.read_timeout = Some(Duration::from_secs(1));

  lb.set_health_check(Box::new(hc));
  lb.health_check_frequency = Some(Duration::from_secs(2));
  Ok(Arc::new(lb))
}

#[async_trait]
impl ProxyHttp for KnowhubEdgeGateway {
  type CTX = GatewayCtx;

  fn new_ctx(&self) -> Self::CTX {
    GatewayCtx { want_canary: false, chosen_lane: RouteLane::Stable }
  }

  async fn early_request_filter(
    &self,
    session: &mut Session,
    _ctx: &mut Self::CTX,
  ) -> PingoraResult<()> {
    // Pitfall guard (/docs/pingora/10-pitfalls/keepalive-forever):
    // Pingora sets HTTP/1.1 keepalive to `Some(0)` (infinite) by default; cap it explicitly.
    if session.get_keepalive() == Some(0) {
      session.set_keepalive(Some(self.downstream_keepalive_secs));
    }
    Ok(())
  }

  async fn request_filter(
    &self,
    session: &mut Session,
    ctx: &mut Self::CTX,
  ) -> PingoraResult<bool> {
    if let Some(location) = self.match_redirect(session.req_header()) {
      // Pitfall guard (/docs/pingora/10-pitfalls/ok-true-no-response):
      // Always flush complete response headers with `end_of_stream = true` before returning `Ok(true)`.
      let mut resp = ResponseHeader::build(301, None)
        .map_err(|_| PingoraError::new_str("failed to build 301 redirect header"))?;
      let _ = resp.insert_header("Location", location);
      let _ = resp.insert_header("Strict-Transport-Security", HSTS_HEADER_VALUE);
      let _ = resp.insert_header("Content-Length", "0");
      let _ = session.write_response_header_ref(&resp, true).await;
      return Ok(true);
    }

    ctx.want_canary = self.decide_canary(session.req_header());
    Ok(false)
  }

  async fn upstream_peer(
    &self,
    _session: &mut Session,
    ctx: &mut Self::CTX,
  ) -> PingoraResult<Box<HttpPeer>> {
    let selected = if ctx.want_canary {
      if let Some(canary_lb) = &self.canary_lb {
        if let Some(backend) = canary_lb.select(b"", 32) {
          ctx.chosen_lane = RouteLane::Canary;
          Some(backend)
        } else {
          ctx.chosen_lane = RouteLane::CanaryFallbackStable;
          self.stable_lb.select(b"", 32)
        }
      } else {
        ctx.chosen_lane = RouteLane::Stable;
        self.stable_lb.select(b"", 32)
      }
    } else {
      ctx.chosen_lane = RouteLane::Stable;
      self.stable_lb.select(b"", 32)
    };

    let backend = selected.ok_or_else(|| PingoraError::new_str("no healthy knowhub backend"))?;
    let mut peer = HttpPeer::new(backend, false, String::new());
    // Pitfall guard (/docs/pingora/10-pitfalls/no-connect-timeout):
    // `HttpPeer::new` leaves `connection_timeout = None` (OS SYN retry minutes); enforce explicit budget.
    peer.options.connection_timeout = Some(self.upstream_connect_timeout);
    peer.options.read_timeout = Some(self.upstream_read_timeout);
    Ok(Box::new(peer))
  }

  async fn upstream_request_filter(
    &self,
    session: &mut Session,
    upstream_request: &mut RequestHeader,
    ctx: &mut Self::CTX,
  ) -> PingoraResult<()> {
    let client_ip = session.client_addr().and_then(extract_ip_without_port);
    sanitize_forwarding_headers(upstream_request, client_ip.as_deref());
    coalesce_h2_cookies(upstream_request);
    let _ = upstream_request.insert_header("x-knowhub-lane", ctx.chosen_lane.as_str());
    Ok(())
  }

  async fn response_filter(
    &self,
    _session: &mut Session,
    upstream_response: &mut ResponseHeader,
    ctx: &mut Self::CTX,
  ) -> PingoraResult<()> {
    apply_gateway_security_headers(upstream_response, ctx.chosen_lane);
    Ok(())
  }
}

/// Strips client-spoofed `Forwarded` and forcefully overwrites `X-Forwarded-For` / `X-Real-IP`.
pub fn sanitize_forwarding_headers(req: &mut RequestHeader, client_ip: Option<&str>) {
  let _ = req.insert_header("X-Forwarded-Proto", "https");
  req.remove_header("Forwarded");
  if let Some(ip) = client_ip {
    let _ = req.insert_header("X-Real-IP", ip);
    let _ = req.insert_header("X-Forwarded-For", ip);
  } else {
    req.remove_header("X-Forwarded-For");
    req.remove_header("X-Real-IP");
  }
}

/// RFC 9113 §8.2.3: coalesces split HTTP/2 `cookie` headers into a single `; `-joined `Cookie` header.
pub fn coalesce_h2_cookies(req: &mut RequestHeader) {
  let mut iter = req.headers.get_all("cookie").into_iter();
  let Some(first) = iter.next() else {
    return;
  };
  let Some(second) = iter.next() else {
    return;
  };
  let mut joined = String::new();
  for val in [first, second].into_iter().chain(iter) {
    if let Ok(s) = val.to_str() {
      let trimmed = s.trim();
      if !trimmed.is_empty() {
        if !joined.is_empty() {
          joined.push_str("; ");
        }
        joined.push_str(trimmed);
      }
    }
  }
  if !joined.is_empty() {
    let _ = req.insert_header("Cookie", joined);
  }
}

/// Injects gateway security headers (HSTS, lane tag, fallback hardening) without clobbering app-issued CSP.
pub fn apply_gateway_security_headers(resp: &mut ResponseHeader, lane: RouteLane) {
  let _ = resp.insert_header("Strict-Transport-Security", HSTS_HEADER_VALUE);
  let _ = resp.insert_header("Server", "knowhub-pingora");
  let _ = resp.insert_header("x-knowhub-lane", lane.as_str());
  for (name, default_val) in [
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
  ] {
    if !resp.headers.contains_key(name) {
      let _ = resp.insert_header(name, default_val);
    }
  }
}

/// Drives the real Pingora `HttpProxy` state machine on an already-bound `TcpListener` (ideal for race-free ephemeral-port tests and embedded deployments).
pub fn spawn_gateway_on_listener(
  listener: TcpListener,
  gateway: KnowhubEdgeGateway,
) -> Result<(StdSocketAddr, watch::Sender<bool>), GatewayError> {
  let listen_addr = listener
    .local_addr()
    .map_err(|e| GatewayError::Runtime(format!("failed to read gateway listen address: {e}")))?;

  let conf = Arc::new(ServerConf {
    grace_period_seconds: Some(2),
    graceful_shutdown_timeout_seconds: Some(1),
    ..Default::default()
  });
  let shared_app = Arc::new(http_proxy(&conf, gateway));

  let (shutdown_tx, shutdown_rx): (watch::Sender<bool>, ShutdownWatch) = watch::channel(false);
  tokio::spawn(async move {
    let mut stop_watch = shutdown_rx.clone();
    loop {
      tokio::select! {
        accept_res = listener.accept() => {
          if let Ok((tcp_stream, _peer)) = accept_res {
            let mut l4 = L4Stream::from(tcp_stream);
            #[cfg(unix)]
            {
              let digest = SocketDigest::from_raw_fd(l4.as_raw_fd());
              l4.set_socket_digest(digest);
            }
            let io_stream: PingoraStream = Box::new(l4);
            let app = Arc::clone(&shared_app);
            let sw = shutdown_rx.clone();
            tokio::spawn(async move {
              ListeningService::handle_event(io_stream, app, sw).await;
            });
          }
        }
        changed = stop_watch.changed() => {
          if changed.is_err() || *stop_watch.borrow() {
            break;
          }
        }
      }
    }
  });

  Ok((listen_addr, shutdown_tx))
}

fn extract_ip_without_port(addr: &PingoraSocketAddr) -> Option<String> {
  Some(addr.as_inet()?.ip().to_string())
}

fn extract_normalized_host(req: &RequestHeader) -> Option<String> {
  if let Some(uri_host) = req.uri.host()
    && let Some(norm) = normalize_host_str(uri_host)
  {
    return Some(norm);
  }
  let hdr_host = req.headers.get("host").and_then(|v| v.to_str().ok())?;
  normalize_host_str(hdr_host)
}

fn normalize_host_str(raw: &str) -> Option<String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return None;
  }
  let host_only = if trimmed.starts_with('[') {
    let end = trimmed.find(']')?;
    &trimmed[..=end]
  } else {
    trimmed.split(':').next().unwrap_or("")
  };
  let lowered = host_only.trim().trim_end_matches('.').to_ascii_lowercase();
  if lowered.is_empty() { None } else { Some(lowered) }
}

fn fnv1a_hash_u64(bytes: &[u8]) -> u64 {
  let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
  for &b in bytes {
    hash ^= u64::from(b);
    hash = hash.wrapping_mul(0x0100_0000_01b3);
  }
  hash
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
  use super::*;

  #[test]
  fn rejects_empty_stable_upstreams_and_out_of_range_canary_weight() {
    let err_empty =
      KnowhubEdgeGateway::new(GatewayConfig { stable_upstreams: Vec::new(), ..Default::default() })
        .err()
        .expect("empty stable upstreams must fail");
    assert!(matches!(err_empty, GatewayError::InvalidConfig(_)));

    let err_weight = KnowhubEdgeGateway::new(GatewayConfig {
      stable_upstreams: vec!["127.0.0.1:8081".to_string()],
      canary_weight_percent: 101,
      ..Default::default()
    })
    .err()
    .expect("canary weight > 100 must fail");
    assert!(matches!(err_weight, GatewayError::InvalidConfig(_)));
  }

  #[test]
  fn header_filters_strip_spoofed_xff_coalesce_h2_cookies_and_preserve_csp() {
    const TEST_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'";

    let mut req = RequestHeader::build("GET", b"/portal", None).expect("req");
    req.insert_header("X-Forwarded-For", "1.2.3.4, 10.0.0.1").expect("spoofed xff");
    req.insert_header("Forwarded", "for=1.2.3.4;proto=http").expect("spoofed fwd");
    req.append_header("cookie", "lang=zh").expect("c1");
    req.append_header("cookie", "theme=emerald").expect("c2");
    req.append_header("cookie", "sid=tok_99").expect("c3");

    sanitize_forwarding_headers(&mut req, Some("198.51.100.42"));
    coalesce_h2_cookies(&mut req);

    assert!(req.headers.get("forwarded").is_none());
    assert_eq!(
      req.headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()),
      Some("198.51.100.42")
    );
    assert_eq!(req.headers.get("x-real-ip").and_then(|v| v.to_str().ok()), Some("198.51.100.42"));
    assert_eq!(
      req.headers.get("cookie").and_then(|v| v.to_str().ok()),
      Some("lang=zh; theme=emerald; sid=tok_99")
    );

    let mut resp = ResponseHeader::build(200, None).expect("resp");
    resp.insert_header("Content-Security-Policy", TEST_CSP).expect("app csp");
    apply_gateway_security_headers(&mut resp, RouteLane::Canary);
    assert_eq!(
      resp.headers.get("content-security-policy").and_then(|v| v.to_str().ok()),
      Some(TEST_CSP)
    );
    assert_eq!(resp.headers.get("x-knowhub-lane").and_then(|v| v.to_str().ok()), Some("canary"));
    assert_eq!(
      resp.headers.get("strict-transport-security").and_then(|v| v.to_str().ok()),
      Some(HSTS_HEADER_VALUE)
    );
  }

  #[test]
  fn host_redirect_normalizes_port_case_and_trailing_dot() {
    let mut redirects = HashMap::new();
    redirects.insert("legacy.knowhub.local".to_string(), "https://knowhub.dev/".to_string());

    let gw = KnowhubEdgeGateway::new(GatewayConfig {
      stable_upstreams: vec!["127.0.0.1:8081".to_string()],
      host_redirects: redirects,
      ..Default::default()
    })
    .expect("gw");

    let mut req = RequestHeader::build("GET", b"/portal?q=rust", None).expect("req");
    req.insert_header("Host", "LEGACY.KNOWHUB.LOCAL.:8080").expect("host");

    assert_eq!(gw.match_redirect(&req).as_deref(), Some("https://knowhub.dev/portal?q=rust"));
  }

  #[test]
  fn canary_decision_honors_explicit_headers_and_sticky_hashing() {
    let gw = KnowhubEdgeGateway::new(GatewayConfig {
      stable_upstreams: vec!["127.0.0.1:8081".to_string()],
      canary_upstreams: vec!["127.0.0.1:8082".to_string()],
      canary_weight_percent: 50,
      ..Default::default()
    })
    .expect("gw");

    let mut force_on = RequestHeader::build("GET", b"/api/v1/meta", None).expect("req");
    force_on.insert_header("x-knowhub-canary", "always").expect("hdr");
    assert!(gw.decide_canary(&force_on));

    let mut force_off = RequestHeader::build("GET", b"/api/v1/meta", None).expect("req");
    force_off.insert_header("x-knowhub-canary", "never").expect("hdr");
    assert!(!gw.decide_canary(&force_off));

    let mut sticky = RequestHeader::build("GET", b"/api/v1/meta", None).expect("req");
    sticky.insert_header("x-canary-key", "user-42-session").expect("hdr");
    let first = gw.decide_canary(&sticky);
    let second = gw.decide_canary(&sticky);
    assert_eq!(first, second);
  }
}
