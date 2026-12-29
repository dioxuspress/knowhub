#!/usr/bin/env bash
# knowhub v1.0.0 production container build, dual-lane canary compose orchestration, and smoke verification.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
IMAGE_TAG="${IMAGE_TAG:-knowhub:1.0.0}"
GATEWAY_URL="${GATEWAY_URL:-http://127.0.0.1:8080}"

cd "${REPO_ROOT}"

echo "[1/4] Building minimal non-root image with BuildKit: ${IMAGE_TAG}"
DOCKER_BUILDKIT=1 docker build -t "${IMAGE_TAG}" -f Dockerfile .

echo "[2/4] Starting knowhub-stable / knowhub-canary / knowhub-gateway topology"
docker compose -f docker-compose.yaml up -d --wait

echo "[3/4] Verifying Pingora edge lane header and Dioxus 0.7 strict CSP"
curl -fsSI "${GATEWAY_URL}/portal" | grep -i "x-knowhub-lane:"
curl -fsSI "${GATEWAY_URL}/portal" | grep -i "wasm-unsafe-eval"

echo "[4/4] Verifying explicit canary routing and Prometheus /metrics exposition"
curl -fsSI -H "x-knowhub-canary: always" "${GATEWAY_URL}/api/v1/meta" | grep -i "x-knowhub-lane: canary"
curl -fsS "${GATEWAY_URL}/metrics" | grep "knowhub_http_requests_total"

echo "knowhub v1.0.0 container release verification passed!"
