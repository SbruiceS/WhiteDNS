#!/usr/bin/env bash
# WhiteDNS Phase 2 — gNMI Streaming Telemetry Collector (gnmic)
# Subscribes to Nokia SR Linux BGP neighbor state, interface counters, and
# cpm-filter ACL hit counters on the isolated 172.31.253.0/24 mgmt network.
#
# Credentials come from environment variables (lab-only defaults; no real secrets):
#   SRL_USER (default: admin)
#   SRL_PASS (must be supplied via environment when running live)
#
# Usage:
#   ./scripts/gnmic_collect.sh [--mode run|dry-run] [--targets <csv>] [--sample-interval 10s]

set -euo pipefail

MODE="dry-run"
TARGETS="172.31.253.10:57400,172.31.253.11:57400,172.31.253.12:57400"
SAMPLE_INTERVAL="10s"
SRL_USER="${SRL_USER:-admin}"
SRL_PASS="${SRL_PASS:-LAB_ONLY_PASSWORD_PLACEHOLDER}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      MODE="${2:-}"
      shift 2
      ;;
    run|dry-run)
      MODE="$1"
      shift
      ;;
    --targets)
      TARGETS="${2:-}"
      shift 2
      ;;
    --sample-interval)
      SAMPLE_INTERVAL="${2:-}"
      shift 2
      ;;
    -h|--help)
      sed -n '2,10p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

GNMIC_CMD=(
  gnmic
  -a "$TARGETS"
  -u "$SRL_USER"
  -p "$SRL_PASS"
  --insecure
  subscribe
  --stream-mode sample
  --sample-interval "$SAMPLE_INTERVAL"
  --path "/network-instance[name=default]/protocols/bgp/neighbor/session-state"
  --path "/interface[name=ethernet-*]/statistics"
  --path "/acl/cpm-filter/ipv4-filter/entry/statistics/matched-packets"
)

case "$MODE" in
  dry-run)
    printf '[dry-run] %s\n' "${GNMIC_CMD[*]//$SRL_PASS/\$SRL_PASS}"
    ;;
  run)
    if [[ "$SRL_PASS" == "LAB_ONLY_PASSWORD_PLACEHOLDER" ]]; then
      echo "Set SRL_PASS in your environment before running live gNMI collection." >&2
      exit 2
    fi
    exec "${GNMIC_CMD[@]}"
    ;;
  *)
    echo "Invalid mode '$MODE'. Expected: run|dry-run" >&2
    exit 2
    ;;
esac
