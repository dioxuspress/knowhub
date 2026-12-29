# knowhub

[English](README.md) | [简体中文](README_CN.md)

[![CI](https://github.com/dioxuspress/knowhub/actions/workflows/ci.yml/badge.svg)](https://github.com/dioxuspress/knowhub/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust 2024](https://img.shields.io/badge/Rust-2024_Edition-orange.svg)](https://www.rust-lang.org/)
[![Zero unwrap()](https://img.shields.io/badge/unwrap()%2Fexpect()-0_denied-brightgreen.svg)](Cargo.toml)

**Zero-`unwrap()`, offline-verifiable Production Rust Microservice & Pingora 0.9 Edge Gateway**—combining **Pingora `0.9`** (active `/readyz` failover & canary routing), **Tower `0.5`** (lock-free token bucket, load shedding, deadline timeout), **Axum `0.8`** (zero-copy extractors, idempotency, `If-Match` CAS, RFC 9457 Problem Details), **SQLx `0.8` + SeaORM `1.1`** (single-pool hybrid store), **Argon2id / JWT refresh-family rotation**, **Rustls `0.23` (`aws-lc-rs`) TLS/mTLS**, **Tantivy `0.27` + Jieba** (NRT Group-Commit full-text search), **SSE / WebSocket backpressure hub**, **3-state resilient `reqwest` circuit breaker**, **W3C TraceContext + Prometheus / `tokio-metrics`**, and **Dioxus `0.7` SSR** (strict `'wasm-unsafe-eval'` CSP without `'unsafe-eval'`).

`knowhub` is organized along real build and runtime boundaries into a **3-crate Rust 2024 Cargo Workspace** (`knowhub-app` with zero Pingora dependency, `knowhub-gateway` with zero app/DB/UI dependency, and `knowhub` unified runtime binary + `IsolatedCluster` black-box verification & SLO benchmark harness). Every crate enforces workspace-wide `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`, and `rust::unsafe_op_in_unsafe_fn = "deny"`. All **36 offline unit and 12-chapter black-box integration tests** plus the **2,000-request Pingora SLO benchmark suite** run 100% offline with zero external databases, zero cloud keys, and zero port collisions.

- **Companion 12-Chapter / 48-Lesson Column (Chinese)**: [Production Rust Full-Stack & High-Concurrency Microservices](https://rustineverything.app/course/rust-web)
- **Engineering Case Study**: [rustineverything.app/case/axum-production-gateway](https://rustineverything.app/case/axum-production-gateway)
- **Deep-Dive Source Code Guides**: [`pingora`](https://rustineverything.app/docs/pingora) · [`axum`](https://rustineverything.app/docs/axum) · [`tower`](https://rustineverything.app/docs/tower) · [`tokio`](https://rustineverything.app/docs/tokio) · [`sqlx`](https://rustineverything.app/docs/sqlx) · [`sea-orm`](https://rustineverything.app/docs/sea-orm) · [`tantivy`](https://rustineverything.app/docs/tantivy) · [`reqwest`](https://rustineverything.app/docs/reqwest) · [`rustls`](https://rustineverything.app/docs/rustls) · [`tokio-metrics`](https://rustineverything.app/docs/tokio-metrics)

---

## Architecture Overview

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/arch.dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/arch.light.svg">
  <img alt="knowhub v1.0.0 Production Rust Microservice and Pingora 0.9 Edge Gateway Architecture" src="docs/images/arch.light.svg">
</picture>

---

## Workspace Map (3 Decoupled Crates)

| Crate | Boundary & Responsibility | Zero-Coupling Guarantee | Tests |
| :--- | :--- | :--- | :---: |
| [`knowhub-app`](crates/knowhub-app) | Pure-Rust full-stack backend: typed config (`SecretString`), RFC 9457 errors, Axum extractors, lock-free Tower `EdgeGovernanceLayer`, SQLx+SeaORM single-pool WAL store, Argon2id/JWT rotation & RBAC, Rustls `aws-lc-rs` TLS/mTLS, Tantivy+Jieba NRT writer thread, SSE/WS hub, 3-state `reqwest` circuit breaker, W3C TraceContext + Prometheus/`tokio-metrics`, Dioxus 0.7 SSR portal | **Zero Pingora dependency** (`cargo check -p knowhub-app`) | `12` unit |
| [`knowhub-gateway`](crates/knowhub-gateway) | Pingora `0.9` edge reverse proxy: finite HTTP/1.1 keepalive cap, explicit upstream connect/read timeouts, active `/readyz` HTTP health probes, deterministic canary routing & lossless failover to `stable`, spoofed `Forwarded`/`X-Forwarded-For` stripping, RFC 9113 HTTP/2 `cookie` coalescing, host 301 redirects, CSP preservation | **Zero SQLx / SeaORM / Tantivy / Dioxus dependency** (`cargo check -p knowhub-gateway`) | `4` unit |
| [`knowhub`](crates/knowhub) | Unified production binary (`KNOWHUB_ROLE=app` or `gateway`, `21 MiB` stripped Release), `IsolatedCluster` ephemeral-port black-box harness, `knowhub-bench` lock-free SLO runner, and full 12-chapter E2E fault-injection test suite | Composes `knowhub-app` + `knowhub-gateway` at the edge | `20` E2E |

---

## Verified Offline Release Benchmark Ledger

All numbers below are recorded directly in [`benchmarks/offline_metrics.json`](benchmarks/offline_metrics.json) from `python3 scripts/run_offline_benchmarks.py --profile release` (16 concurrent workers × 125 requests = **2,000 requests per pass**, mixed workload: **60% JSON API read + 25% Tantivy CJK/code BM25 search + 15% Dioxus 0.7 SSR HTML render**, `rustc 1.101.0`, `100%` offline, `0` failures):

| Metric | Direct Axum App | Through Pingora 0.9 Gateway | Gate / Notes |
| :--- | :---: | :---: | :--- |
| **Total Requests / Failures** | `2,000` / **`0`** | `2,000` / **`0`** | Zero dropped requests |
| **Mixed Throughput** | **`1,468.0 req/s`** | **`957.2 req/s`** | Includes Tantivy BM25 + Dioxus SSR |
| **P50 Latency** | **`9.37 ms`** (`9,374 µs`) | **`12.85 ms`** (`12,852 µs`) | `+3.48 ms` full proxy round-trip under 16× concurrency |
| **P95 Latency** | **`30.61 ms`** (`30,606 µs`) | **`49.37 ms`** (`49,366 µs`) | Zero-lock per-worker `Vec::with_capacity` sampling |
| **P99 Latency** | **`48.93 ms`** (`48,932 µs`) | **`68.09 ms`** (`68,085 µs`) | Passes `< 100 ms` Release SLO gate |
| **Canary `/readyz` Failover** | — | **`1.23 ms`** | `stable` → `canary` → `canary_fallback_stable`, 0 errors |
| **Tokio Runtime Health** | **`4,040`** tasks instrumented | **`0`** slow polls (`> 5 ms`) | Zero blocking-in-async regressions in Release |
| **Security & Cardinality** | Strict `'wasm-unsafe-eval'` CSP | `route="unmatched"` bounded | Zero `'unsafe-eval'`, random 404 probes collapsed |
| **Stripped Release Binary** | — | **`21 MiB`** single executable | Bundles both `app` and Pingora `gateway` roles |

---

## Quick Start (100% Offline)

### 1. Format, Strict Zero-`unwrap()` Clippy, Decoupled Checks & All 36 Tests

```bash
git clone https://github.com/dioxuspress/knowhub.git && cd knowhub
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p knowhub-app --all-targets
cargo check -p knowhub-gateway --all-targets
cargo test --workspace
```

### 2. Run the Offline SLO & Failover Benchmark Suite

```bash
# Release 2,000-request direct vs Pingora benchmark + update benchmarks/offline_metrics.json (~3.8 s run)
python3 scripts/run_offline_benchmarks.py --profile release

# Fast CI debug verification without overwriting benchmarks/offline_metrics.json
python3 scripts/run_offline_benchmarks.py --profile debug --verify-only
```

### 3. Run Locally (Dual-Role Single Binary)

```bash
# Terminal 1: Start full-stack app instance (dev defaults: in-memory SQLite + RAM Tantivy)
KNOWHUB_BIND=127.0.0.1:8081 KNOWHUB_BOOTSTRAP_ADMIN=ops_root \
  cargo run --release -p knowhub --bin knowhub

# Terminal 2: Start Pingora 0.9 edge gateway in front of it
KNOWHUB_ROLE=gateway KNOWHUB_GATEWAY_BIND=127.0.0.1:8080 \
  KNOWHUB_STABLE_UPSTREAMS=127.0.0.1:8081 \
  cargo run --release -p knowhub --bin knowhub

# Terminal 3: Verify portal SSR, strict CSP, lane header, and Prometheus metrics
curl -i http://127.0.0.1:8080/portal
curl -s http://127.0.0.1:8080/metrics | head -n 30
```

### 4. Production Non-Root Docker Compose (Stable + Canary + Pingora Gateway)

```bash
# Builds multi-stage non-root image, launches stable (8081) + canary (8082) + Pingora gateway (8080),
# and verifies x-knowhub-lane, strict CSP, canary override, and /metrics
./scripts/container_release.sh
```

---

## 12-Chapter Production Invariants Covered by E2E Tests

Every production pitfall taught in the companion column is locked by a deterministic offline test in [`crates/knowhub/tests/full_stack_e2e.rs`](crates/knowhub/tests/full_stack_e2e.rs):

1. **Startup Fail-Fast & RFC 9457 (`config.rs`, `error.rs`)**: `SecretString` always redacts `Debug`/`Display`; production rejects missing DB/JWT/search paths, `< 15 MiB` Tantivy heap, or invalid cross-layer timeout hierarchy (`db_acquire < upstream_call < request_timeout`).
2. **Zero-Copy Axum Extractors (`extract.rs`)**: Enforces `415` non-JSON, `413` oversized body, `422` validation failure, `428` missing `If-Match`, and `409` idempotency payload tampering as `application/problem+json`.
3. **Lock-Free Tower Edge Governance (`middleware.rs`)**: Single 64-bit CAS `AtomicTokenBucket` (`429` + `Retry-After`), `InFlightGuard` load shedding (`503`), deadline cancellation (`504`), `/healthz`/`/metrics` probe exemption, and graceful in-flight draining.
4. **SQLx + SeaORM Single-Pool Hybrid Store (`store.rs`)**: Shared `SqlitePool` in WAL mode with checksummed migrations, transactional `Idempotency-Key`, optimistic `If-Match` CAS, keyset cursor pagination, escaped `LIKE` wildcards (`100%`), and batched tag loading (no N+1).
5. **AuthN / AuthZ & Post-Quantum Rustls (`auth.rs`, `tls.rs`)**: `Semaphore`-bounded `spawn_blocking` Argon2id hashing, HS256 JWT + refresh token family rotation with instant family-wide breach revocation on replay, compile-time `AuthenticatedUser` / `AdminUser` typestates, and explicit `rustls::crypto::aws_lc_rs::default_provider()` TLS/mTLS.
6. **Tantivy + Jieba NRT Search (`search.rs`)**: Dedicated OS writer thread with bounded channel and Group-Commit (`<= 64` mutations/fsync), `ReloadPolicy::Manual`, `STRING` slug deletion, and CJK + Rust code identifier (`FromRequestParts`) BM25 snippet highlighting.
7. **SSE & WebSocket Backpressure (`stream_hub.rs`)**: Bounded `mpsc` SSE streaming with `Last-Event-ID` ring replay and immediate producer cancellation on client disconnect; WebSocket `split()` with write timeout, `RecvError::Lagged` self-healing events, and automatic empty-room GC.
8. **Resilient Upstream `reqwest` Client (`upstream.rs`)**: Retries strictly gated by HTTP idempotency or `Idempotency-Key`, full-jitter exponential backoff + `Retry-After`, and a 3-state `Closed` / `Open` / `HalfOpen` circuit breaker.
9. **W3C TraceContext & Low-Cardinality Telemetry (`telemetry.rs`)**: Strict W3C `traceparent` validation/forking propagated to upstream calls, async-safe `Instrument::instrument`, `MatchedPath` collapsing random 404 probes into `route="unmatched"`, lock-free latency histograms, and `tokio-metrics::TaskMonitor`.
10. **Dioxus 0.7 Isomorphic SSR & Strict CSP (`portal.rs`)**: `dioxus_ssr::pre_render` hydration anchors, Unicode escaping (`\u003c`/`\u003e`/`\u0026`/U+2028/U+2029) preventing `</script>` XSS breakout, safe Markdown sanitization, real HTTP `404` status, and `'wasm-unsafe-eval'` CSP without `'unsafe-eval'`.
11. **Pingora 0.9 Edge Gateway (`knowhub-gateway`)**: Caps HTTP/1.1 keepalive away from Pingora's default infinite `Some(0)`, sets explicit `connection_timeout`/`read_timeout`, actively probes `/readyz` for automatic canary-to-stable failover, overwrites spoofed `X-Forwarded-For`, coalesces H2 `cookie` headers, and preserves app CSP.
12. **Zero-Interference Black-Box Testing & SLO (`bench_harness.rs`)**: Parallel `IsolatedCluster` spawning (4 clusters concurrently, zero port/storage collisions) and lock-free mixed-workload SLO verification.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
