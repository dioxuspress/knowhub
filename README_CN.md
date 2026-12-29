# knowhub

[English](README.md) | [简体中文](README_CN.md)

[![CI](https://github.com/dioxuspress/knowhub/actions/workflows/ci.yml/badge.svg)](https://github.com/dioxuspress/knowhub/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust 2024](https://img.shields.io/badge/Rust-2024_Edition-orange.svg)](https://www.rust-lang.org/)
[![Zero unwrap()](https://img.shields.io/badge/unwrap()%2Fexpect()-0_denied-brightgreen.svg)](Cargo.toml)

**全仓零 `unwrap()`、可 100% 离线复现的生产级 Rust 全栈微服务与 Pingora 0.9 边缘网关参考实现**——完整贯通 **Pingora `0.9`**（`/readyz` 主动探活与金丝雀无损回退）、**Tower `0.5`**（无锁原子令牌桶、过载快速丢弃、截止时间超时）、**Axum `0.8`**（零拷贝提取器、幂等键、`If-Match` 乐观锁 CAS、RFC 9457 统一错误）、**SQLx `0.8` + SeaORM `1.1`**（单连接池混合仓储）、**Argon2id / JWT 刷新令牌家族重放吊销**、**Rustls `0.23`（`aws-lc-rs` 后量子套件）TLS/mTLS**、**Tantivy `0.27` + Jieba**（专属写线程微批近实时检索）、**SSE 断点续传与 WebSocket 滞后自愈**、**三态熔断 `reqwest` 客户端**、**W3C TraceContext + 低基数 Prometheus / `tokio-metrics`** 以及 **Dioxus `0.7` SSR 严格 CSP 门户**。

`knowhub` 按真实构建与运行边界拆分为 **3-Crate Rust 2024 Cargo Workspace**（`knowhub-app` 零 Pingora 依赖、`knowhub-gateway` 零应用/数据库/UI 依赖、`knowhub` 统一生产入口 + `IsolatedCluster` 黑盒验收与零锁 SLO 压测套件）。全仓强制开启 `clippy::unwrap_used = "deny"`、`clippy::expect_used = "deny"`、`clippy::undocumented_unsafe_blocks = "deny"` 与 `rust::unsafe_op_in_unsafe_fn = "deny"`。全部 **36 项离线单元与 12 章黑盒集成测试** 以及 **2,000 次并发 Pingora 混合负载压测** 均无需外部数据库、无需 API Key、零端口冲突即可全离线一键跑通。

- **配套十二章 48 课实战专栏**：[《Rust Web 全栈与高并发微服务实战》](https://rustineverything.app/course/rust-web)
- **工程架构案例剖析**：[rustineverything.app/case/axum-production-gateway](https://rustineverything.app/case/axum-production-gateway)
- **底层生态源码解析**：[`pingora`](https://rustineverything.app/docs/pingora) · [`axum`](https://rustineverything.app/docs/axum) · [`tower`](https://rustineverything.app/docs/tower) · [`tokio`](https://rustineverything.app/docs/tokio) · [`sqlx`](https://rustineverything.app/docs/sqlx) · [`sea-orm`](https://rustineverything.app/docs/sea-orm) · [`tantivy`](https://rustineverything.app/docs/tantivy) · [`reqwest`](https://rustineverything.app/docs/reqwest) · [`rustls`](https://rustineverything.app/docs/rustls) · [`tokio-metrics`](https://rustineverything.app/docs/tokio-metrics)

---

## 系统架构全景

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/arch.dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/arch.light.svg">
  <img alt="knowhub v1.0.0 生产级 Rust 微服务与 Pingora 0.9 边缘网关架构图" src="docs/images/arch.light.svg">
</picture>

---

## Workspace 结构（3 个解耦 Crate）

| Crate | 职责边界 | 解耦保证 | 测试数 |
| :--- | :--- | :--- | :---: |
| [`knowhub-app`](crates/knowhub-app) | 纯 Rust 全栈应用核心：强类型启动配置（`SecretString`）、RFC 9457 错误映射、Axum 自定义提取器、无锁 Tower 边缘治理层、SQLx+SeaORM 单连接池 WAL 仓储、Argon2id/JWT 轮转与 RBAC、Rustls `aws-lc-rs` TLS/mTLS、Tantivy+Jieba 专属写线程 NRT 检索、SSE/WebSocket 流式中心、三态熔断 `reqwest` 客户端、W3C Trace + Prometheus/`tokio-metrics`、Dioxus 0.7 SSR 严格 CSP 门户 | **零 Pingora 依赖**（可独立 `cargo check -p knowhub-app`） | `12` 单测 |
| [`knowhub-gateway`](crates/knowhub-gateway) | Pingora `0.9` 边缘反向代理网关：封顶 HTTP/1.1 Keep-Alive（避开默认无限挂死 `Some(0)`）、显式上游连接/读超时、主动 `/readyz` HTTP 探针、确定性灰度路由与金丝雀排空无损回退 `stable`、覆盖伪造 `X-Forwarded-For` / 剥离 `Forwarded`、RFC 9113 HTTP/2 `cookie` 合并、旧域名 301 短路、保留应用层 CSP | **零 SQLx / SeaORM / Tantivy / Dioxus 依赖**（可独立 `cargo check -p knowhub-gateway`） | `4` 单测 |
| [`knowhub`](crates/knowhub) | 统一生产二进制（通过 `KNOWHUB_ROLE=app\|gateway` 切换角色，stripped Release 仅 `21 MiB`）、`IsolatedCluster` 随机端口黑盒夹具、`knowhub-bench` 零锁 SLO 压测工具与覆盖全 12 章的 E2E 故障注入测试套件 | 在最外层组合 `knowhub-app` + `knowhub-gateway` | `20` E2E |

---

## 离线 Release 实测 SLO 账本

以下全部指标均由 `python3 scripts/run_offline_benchmarks.py --profile release` 实机跑出并落盘于 [`benchmarks/offline_metrics.json`](benchmarks/offline_metrics.json)（16 并发协程 × 125 请求 = **每轮 2,000 次混合请求**：**60% JSON API 读取 + 25% Tantivy CJK/代码 BM25 全文检索 + 15% Dioxus 0.7 SSR 渲染**，`rustc 1.101.0`，100% 离线，0 失败）：

| 指标项 | 直连 Axum 应用实例 | 经由 Pingora 0.9 边缘网关 | 门禁与工程说明 |
| :--- | :---: | :---: | :--- |
| **总请求数 / 失败数** | `2,000` / **`0`** | `2,000` / **`0`** | 零丢包、零 5xx |
| **混合吞吐量** | **`1,468.0 req/s`** | **`957.2 req/s`** | 含 Tantivy 中文分词检索 + Dioxus SSR 渲染 |
| **P50 延迟** | **`9.37 ms`**（`9,374 µs`） | **`12.85 ms`**（`12,852 µs`） | 16 并发下真实全链路反代中位开销 `+3.48 ms` |
| **P95 延迟** | **`30.61 ms`**（`30,606 µs`） | **`49.37 ms`**（`49,366 µs`） | 预分配局部 `Vec::with_capacity` 热路径零锁争用 |
| **P99 延迟** | **`48.93 ms`**（`48,932 µs`） | **`68.09 ms`**（`68,085 µs`） | 稳过 `< 100 ms` Release P99 SLO 门禁 |
| **金丝雀 `/readyz` 排空回退** | — | **`1.23 ms`** | `stable` → `canary` → `canary_fallback_stable` 零报错 |
| **Tokio 运行时健康度** | 共监测 **`4,040`** 任务 | **`0`** 次慢轮询（`> 5 ms`） | Release 热路径零同步阻塞异步工作线程 |
| **安全头与指标基数** | 仅允许 `'wasm-unsafe-eval'` | `route="unmatched"` 封顶 | 零 `'unsafe-eval'`，随机 404 探测免疫基数爆炸 |
| **Release 单体产物** | — | **`21 MiB`** 单可执行文件 | 一份二进制覆盖 `app` 与 Pingora `gateway` 双角色 |

---

## 快速上手（100% 离线）

### 1. 格式校验、零 `unwrap()` Clippy、解耦编译与全部 36 项测试

```bash
git clone https://github.com/dioxuspress/knowhub.git && cd knowhub
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p knowhub-app --all-targets
cargo check -p knowhub-gateway --all-targets
cargo test --workspace
```

### 2. 运行离线 SLO 与金丝雀容灾压测套件

```bash
# Release 模式运行 2,000 次直连 vs Pingora 对比压测并更新 benchmarks/offline_metrics.json（实测约 3.8 s）
python3 scripts/run_offline_benchmarks.py --profile release

# CI 快速校验模式（不修改 benchmarks/offline_metrics.json）
python3 scripts/run_offline_benchmarks.py --profile debug --verify-only
```

### 3. 本地双角色联调

```bash
# 终端 1：启动全栈应用节点（dev 默认内存 SQLite + 内存 Tantivy）
KNOWHUB_BIND=127.0.0.1:8081 KNOWHUB_BOOTSTRAP_ADMIN=ops_root \
  cargo run --release -p knowhub --bin knowhub

# 终端 2：启动前置 Pingora 0.9 边缘网关
KNOWHUB_ROLE=gateway KNOWHUB_GATEWAY_BIND=127.0.0.1:8080 \
  KNOWHUB_STABLE_UPSTREAMS=127.0.0.1:8081 \
  cargo run --release -p knowhub --bin knowhub

# 终端 3：验收 SSR 严格 CSP、泳道标识头与 Prometheus 指标
curl -i http://127.0.0.1:8080/portal
curl -s http://127.0.0.1:8080/metrics | head -n 30
```

### 4. 非 root 多阶段容器化与双泳道蓝绿/灰度编排

```bash
# 构建最小化非 root 镜像，拉起 knowhub-stable (8081) + knowhub-canary (8082) + Pingora gateway (8080)
# 并自动验收 x-knowhub-lane、严格 CSP、金丝雀路由与 /metrics
./scripts/container_release.sh
```

---

## 全 12 章核心工程不变量（均由 E2E 故障注入测试锁定）

[`crates/knowhub/tests/full_stack_e2e.rs`](crates/knowhub/tests/full_stack_e2e.rs) 逐项锁定了配套专栏全部 12 章的生产底线：

1. **启动期 Fail-Fast 与 RFC 9457 错误契约（`config.rs`、`error.rs`）**：`SecretString` 永不泄露明文；生产模式强校验 DB/JWT/索引目录、`>= 15 MiB` Tantivy 堆预算以及跨层超时顺序（`db_acquire < upstream_call < request_timeout`）。
2. **Axum 零拷贝提取器（`extract.rs`）**：严格按 `application/problem+json` 返回 `415` 非 JSON、`413` 超大请求体、`422` 载荷校验失败、`428` 缺失 `If-Match` 与 `409` 幂等键载荷篡改。
3. **无锁 Tower 边缘治理（`middleware.rs`）**：单次 64-bit CAS `AtomicTokenBucket`（`429` + `Retry-After`）、`InFlightGuard` 并发过载快速丢弃（`503`）、截止时间超时（`504`）、`/healthz` 与 `/metrics` 探针豁免及优雅排空。
4. **SQLx + SeaORM 单连接池混合仓储（`store.rs`）**：共享 WAL 模式 `SqlitePool`、校验和迁移、事务级 `Idempotency-Key`、`If-Match` 乐观锁 CAS、Keyset 游标分页、`LIKE` 通配符转义（`100%`）与批量标签加载（杜绝 N+1）。
5. **认证鉴权与后量子 Rustls（`auth.rs`、`tls.rs`）**：`Semaphore` 限流 `spawn_blocking` Argon2id、HS256 JWT + Refresh Token 家族轮转与重放全家族连坐吊销、`AuthenticatedUser` / `AdminUser` 类型状态 RBAC 及显式 `rustls::crypto::aws_lc_rs::default_provider()` TLS/mTLS。
6. **Tantivy + Jieba 近实时检索（`search.rs`）**：独占 OS 写线程 + 有界队列 Group-Commit（`<= 64` 变更合并单次 fsync）、`ReloadPolicy::Manual`、`STRING` 精确删除连字符 slug 与中英代码标识符（`FromRequestParts`）BM25 高亮召回。
7. **SSE 与 WebSocket 背压治理（`stream_hub.rs`）**：有界 `mpsc` SSE 配合 `Last-Event-ID` 环形重放及客户端断连即时终止生成；WebSocket `split()` 读写分离、下行写超时、`RecvError::Lagged` 滞后自愈帧与空房间自动回收。
8. **高可靠上游 `reqwest` 客户端（`upstream.rs`）**：仅对幂等方法或携带 `Idempotency-Key` 的写请求启用 Full-Jitter 指数退避 + `Retry-After` 重试，叠加三态（`Closed` / `Open` / `HalfOpen`）熔断器防级联雪崩。
9. **W3C 全链路追踪与低基数监控（`telemetry.rs`）**：W3C `traceparent` 校验与子 Span 派生透传至上游、异步安全的 `Instrument::instrument`、`MatchedPath` 将恶意随机 404 收敛至 `route="unmatched"`、无锁延迟直方图与 `tokio-metrics::TaskMonitor`。
10. **Dioxus 0.7 同构 SSR 与严格 CSP（`portal.rs`）**：`dioxus_ssr::pre_render` 水合锚点、单字节级 Unicode 转义封死 `</script>` 注入、Markdown 内联 HTML 清洗、真实 HTTP `404` 与无 `'unsafe-eval'` 严格 `'wasm-unsafe-eval'` CSP。
11. **Pingora 0.9 边缘网关（`knowhub-gateway`）**：封顶 HTTP/1.1 Keep-Alive 避开 `Some(0)` 永久挂死、显式设置上游连接/读超时、主动 `/readyz` 探针驱动金丝雀无损回退、覆盖伪造 `X-Forwarded-For`、RFC 9113 H2 `cookie` 合并并原样透传应用层 CSP。
12. **零干扰并发黑盒验收与 SLO（`bench_harness.rs`）**：4 集群并发随机端口 `IsolatedCluster` 零冲突运行与零锁竞争混合负载 SLO 门禁。

---

## 开源协议

本项目基于 [Apache License, Version 2.0](LICENSE) 开源。
