#!/usr/bin/env python3
"""Offline SLO benchmark and verification runner for `knowhub` v1.0.0.

Builds `knowhub-bench` in debug or release profile, executes a 100% offline full-stack
benchmark (Axum + SQLite + Tantivy/Jieba + Dioxus 0.7 SSR + Pingora 0.9 edge gateway),
asserts all SLO, canary failover, strict CSP, and low-cardinality Prometheus invariants,
and optionally records a reproducible ledger in `benchmarks/offline_metrics.json`.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LEDGER_PATH = ROOT / "benchmarks" / "offline_metrics.json"


def run_cmd(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
  return subprocess.run(
    cmd,
    cwd=cwd,
    text=True,
    capture_output=True,
    check=False,
  )


def get_rustc_version() -> str:
  res = run_cmd(["rustc", "--version"], ROOT)
  return res.stdout.strip() if res.returncode == 0 else "unknown"


def resolve_binary_path(profile: str) -> Path:
  meta = run_cmd(["cargo", "metadata", "--no-deps", "--format-version", "1"], ROOT)
  if meta.returncode != 0:
    raise RuntimeError(f"cargo metadata failed: {meta.stderr}")
  target_dir = Path(json.loads(meta.stdout)["target_directory"])
  subdir = "release" if profile == "release" else "debug"
  exe = "knowhub-bench.exe" if os.name == "nt" else "knowhub-bench"
  return target_dir / subdir / exe


def main() -> int:
  parser = argparse.ArgumentParser(description="Run knowhub offline SLO benchmark suite.")
  parser.add_argument(
    "--profile",
    choices=("debug", "release"),
    default="release",
    help="Cargo build profile (default: release).",
  )
  parser.add_argument(
    "--verify-only",
    action="store_true",
    help="Run lightweight CI verification pass without rewriting benchmarks/offline_metrics.json.",
  )
  parser.add_argument("--concurrency", type=int, default=None)
  parser.add_argument("--requests-per-worker", type=int, default=None)
  parser.add_argument("--max-p99-ms", type=int, default=None)
  parser.add_argument(
    "--output",
    type=Path,
    default=LEDGER_PATH,
    help="Ledger JSON output path (ignored when --verify-only is set).",
  )
  args = parser.parse_args()

  build_cmd = ["cargo", "build", "-p", "knowhub", "--bin", "knowhub-bench"]
  if args.profile == "release":
    build_cmd.append("--release")

  t_build = time.monotonic()
  build_res = run_cmd(build_cmd, ROOT)
  build_secs = time.monotonic() - t_build
  if build_res.returncode != 0:
    sys.stderr.write(build_res.stdout)
    sys.stderr.write(build_res.stderr)
    return build_res.returncode

  bin_path = resolve_binary_path(args.profile)
  bench_cmd = [str(bin_path), "--json"]
  if args.verify_only:
    bench_cmd.append("--verify-only")
  if args.concurrency is not None:
    bench_cmd.extend(["--concurrency", str(args.concurrency)])
  if args.requests_per_worker is not None:
    bench_cmd.extend(["--requests-per-worker", str(args.requests_per_worker)])
  if args.max_p99_ms is not None:
    bench_cmd.extend(["--max-p99-ms", str(args.max_p99_ms)])

  t_run = time.monotonic()
  bench_res = run_cmd(bench_cmd, ROOT)
  run_secs = time.monotonic() - t_run
  if bench_res.returncode != 0:
    sys.stderr.write(bench_res.stdout)
    sys.stderr.write(bench_res.stderr)
    return bench_res.returncode

  metrics = json.loads(bench_res.stdout)
  direct = metrics["direct_app"]
  gw = metrics["through_pingora"]
  cf = metrics["canary_failover"]
  sec = metrics["security_and_telemetry"]

  assert metrics["slo_passed"] is True, "SLO gate failed"
  assert direct["failed_requests"] == 0, "Direct app had failures"
  assert gw["failed_requests"] == 0, "Pingora gateway had failures"
  assert cf["stable_lane_ok"] and cf["canary_lane_ok"] and cf["fallback_lane_ok"]
  assert sec["portal_csp_wasm_only"] and sec["portal_csp_no_unsafe_eval"]
  assert sec["hydration_markers_present"] and sec["metrics_route_cardinality_bounded"]
  assert sec["search_cjk_and_code_hits"] >= 1

  envelope = {
    "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "profile": args.profile,
    "rustc": get_rustc_version(),
    "platform": f"{platform.system()} {platform.machine()}",
    "cpu_count": os.cpu_count() or 1,
    "build_elapsed_s": round(build_secs, 2),
    "suite_wall_s": round(run_secs, 2),
    "metrics": metrics,
  }

  print(
    f"[knowhub-bench:{args.profile}] PASS in {run_secs:.2f}s | "
    f"direct={direct['throughput_rps']:.1f} req/s (P50={direct['p50_us']}us P99={direct['p99_us']}us) | "
    f"pingora={gw['throughput_rps']:.1f} req/s (P50={gw['p50_us']}us P99={gw['p99_us']}us) | "
    f"failover={cf['failover_probe_ms']:.2f}ms | slow_polls={sec['tokio_slow_polls']}"
  )

  if not args.verify_only:
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
      json.dumps(envelope, indent=2, ensure_ascii=False) + "\n",
      encoding="utf-8",
    )
    print(f"Wrote ledger to {args.output}")

  return 0


if __name__ == "__main__":
  raise SystemExit(main())
