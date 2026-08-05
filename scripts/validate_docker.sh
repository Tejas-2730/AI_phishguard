#!/usr/bin/env bash
# ===================================================================
# PhishGuard – Docker Stack Validation
#   Validates the full container stack end-to-end.
#
# Prerequisites:
#   - Docker engine running (Docker Desktop on Windows: after the first
#     install, WSL2/VirtualMachinePlatform requires a reboot before the
#     engine can start).
#
# Usage:
#   bash scripts/validate_docker.sh            # dev stack
#   bash scripts/validate_docker.sh --prod     # dev + prod override
# ===================================================================
set -euo pipefail

cd "$(dirname "$0")/.."

MODE="${1:-dev}"
if [[ "$MODE" == "--prod" ]]; then
  COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.prod.yml)
else
  COMPOSE=(docker compose)
fi

echo "═══ PhishGuard Docker validation ($MODE) ═══"

echo "→ Checking Docker engine…"
docker info >/dev/null 2>&1 || { echo "✗ Docker engine is not running."; exit 1; }
echo "✓ Engine OK"

echo "→ Validating compose files…"
"${COMPOSE[@]}" config --quiet && echo "✓ Compose config valid"

echo "→ Building images…"
"${COMPOSE[@]}" build --pull || { echo "✗ Build failed"; exit 1; }
echo "✓ Build OK"

echo "→ Starting stack…"
"${COMPOSE[@]}" up -d
echo "✓ Stack started"

echo "→ Waiting for health…"
sleep 20
"${COMPOSE[@]}" ps

echo "→ Probing backend health…"
curl -fsS http://localhost:8000/health && echo && echo "✓ Backend healthy"

echo "→ Probing ML service health…"
curl -fsS http://localhost:8001/health && echo && echo "✓ ML service healthy"

echo "→ Probing frontend…"
curl -fsS -o /dev/null -w "%{http_code}" http://localhost:8080/ && echo && echo "✓ Frontend serving"

echo
echo "═══ All checks passed. Stack is up. ═══"
echo "  Frontend : http://localhost:8080"
echo "  API      : http://localhost:8000/docs"
echo "  ML       : http://localhost:8001/health"
echo
echo "Tear down with: ${COMPOSE[*]} down"
