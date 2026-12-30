#!/usr/bin/env bash
# End-to-end WhiteDNS + Containerlab + Nokia SR Linux integration runner.
# Runs all C++17 research-backed CLI checks, Python lab validators, and
# optionally executes a full live deep scan on an authorized domain.
#
# Usage:
#   ./labs/fabric/scripts/run-all.sh [domain]
#   Example: ./labs/fabric/scripts/run-all.sh accure.ai

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../../.." && pwd)"
OUT_DIR="$ROOT_DIR/labs/artifacts"
DOMAIN="${1:-}"
WHITEDNS_BIN="${WHITEDNS_BIN:-$HOME/.cache/whitedns-build/whitedns}"

mkdir -p "$OUT_DIR"

if [ ! -x "$WHITEDNS_BIN" ]; then
  if [ -x "$ROOT_DIR/build/whitedns" ]; then
    WHITEDNS_BIN="$ROOT_DIR/build/whitedns"
  elif command -v whitedns >/dev/null 2>&1; then
    WHITEDNS_BIN="$(command -v whitedns)"
  else
    echo "Error: whitedns binary not found (set WHITEDNS_BIN)." >&2
    exit 1
  fi
fi

echo "[1/7] WhiteDNS fabric-check (15 integrated C++17 modules)"
"$WHITEDNS_BIN" fabric-check --format json | tee "$OUT_DIR/fabric_check.json"

echo "[2/7] WhiteDNS route-check (ROV, MOAS, ASPA, Peerlock, NO_EXPORT)"
"$WHITEDNS_BIN" route-check --format json | tee "$OUT_DIR/route_check.json"

echo "[3/7] WhiteDNS policy-check (5-tuple SR Linux cpm-filter ACL verification)"
"$WHITEDNS_BIN" policy-check "$ROOT_DIR/labs/soar/fixtures/cpm-rules.json" --format json | tee "$OUT_DIR/policy_check.json"

echo "[4/7] DNS paired oracle check (labs/dns/fixtures/dnssec-paired.json)"
python3 "$ROOT_DIR/labs/dns/scripts/check-oracle.py" --input "$ROOT_DIR/labs/dns/fixtures/dnssec-paired.json" > "$OUT_DIR/dns_oracle_fixture.json"
echo "  -> $OUT_DIR/dns_oracle_fixture.json"

echo "[5/7] SR Linux policer sizing (M/M/1/K + token bucket)"
python3 "$ROOT_DIR/labs/fabric/scripts/policer-calc.py" --lambda-pps 1400 --mu-pps 2000 --queue-k 64 --burst 400 --window 1.0 | tee "$OUT_DIR/policer_sizing.json"

echo "[6/7] SOAR responder dry-run (all 7 safety gates)"
python3 "$ROOT_DIR/labs/soar/respond.py" \
  --config "$ROOT_DIR/labs/soar/policy.example.json" \
  --input "$ROOT_DIR/labs/soar/fixtures/findings.json" \
  --audit-log "$OUT_DIR/soar_audit_dryrun.jsonl" > "$OUT_DIR/soar_dryrun.json"
echo "  -> $OUT_DIR/soar_dryrun.json"

# Auto-detect dedicated Containerlab Docker socket if present
if [ -z "${DOCKER_HOST:-}" ]; then
  if [ -S "/run/docker-containerlab.sock" ]; then
    export DOCKER_HOST="unix:///run/docker-containerlab.sock"
  elif [ -S "/var/run/docker.sock" ]; then
    export DOCKER_HOST="unix:///var/run/docker.sock"
  fi
fi

echo "[7/7] Containerlab status check (DOCKER_HOST=${DOCKER_HOST:-default})"
if command -v containerlab >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  containerlab inspect --all || true
  python3 "$ROOT_DIR/labs/fabric/scripts/clab-graph.py" --all-labs --live --out "$OUT_DIR/clab_full_graph.json"
  python3 "$ROOT_DIR/labs/fabric/scripts/clab-graph.py" --all-labs --live --risk-level high --exclude-benign --out "$OUT_DIR/clab_high_risk.json"
else
  echo "  Docker daemon not reachable — generating offline topology & risk graphs."
  python3 "$ROOT_DIR/labs/fabric/scripts/clab-graph.py" --all-labs --out "$OUT_DIR/clab_full_graph.json"
  python3 "$ROOT_DIR/labs/fabric/scripts/clab-graph.py" --all-labs --risk-level high --exclude-benign --out "$OUT_DIR/clab_high_risk.json"
fi

if [ -n "$DOMAIN" ]; then
  echo ""
  echo "=== Live Authorized Deep Scan: $DOMAIN ==="
  "$WHITEDNS_BIN" oracle-check "$DOMAIN" --format json | tee "$OUT_DIR/${DOMAIN}_oracle.json"
  "$WHITEDNS_BIN" kg-live "$DOMAIN" --format full-json > "$OUT_DIR/${DOMAIN}_kg.json"
  echo "  -> $OUT_DIR/${DOMAIN}_kg.json"
  "$WHITEDNS_BIN" deep "$DOMAIN" > "$OUT_DIR/${DOMAIN}_deep.txt"
  echo "  -> $OUT_DIR/${DOMAIN}_deep.txt"
  "$WHITEDNS_BIN" audit "$DOMAIN" --format json > "$OUT_DIR/${DOMAIN}_audit.json" || true
  echo "  -> $OUT_DIR/${DOMAIN}_audit.json"
fi

echo ""
echo "Integration run complete. Artifacts written to: $OUT_DIR"
