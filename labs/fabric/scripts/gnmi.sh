#!/usr/bin/env bash
# WhiteDNS Phase 2 — gNMI Streaming Telemetry Collector (gnmic)
# Subscribes to Nokia SR Linux BGP neighbor state, interface counters, and
# cpm-filter ACL hit counters on the isolated 172.31.253.0/24 mgmt network.
#
# Credentials come from environment variables (lab-only defaults; no real secrets):
#   SRL_USER (default: admin)
#   SRL_PASS (passed to gnmic via GNMIC_PASSWORD env var, never on argv)
# TLS verification is ON by default; set GNMI_CA_CERT for lab CA bundles or
# opt in explicitly to GNMI_INSECURE=1 for self-signed lab certs only.
#
# Usage:
#   ./scripts/gnmi.sh [--mode run|dry-run] [--targets <csv>] [--sample-interval 10s]

set -euo pipefail

MODE="dry-run"
TARGETS="172.31.253.10:57400,172.31.253.11:57400,172.31.253.12:57400"
SAMPLE_INTERVAL="10s"
SRL_USER="${SRL_USER:-admin}"
SRL_PASS="${SRL_PASS:-LAB_ONLY_PASSWORD_PLACEHOLDER}"
GNMI_CA_CERT="${GNMI_CA_CERT:-}"
GNMI_INSECURE="${GNMI_INSECURE:-0}"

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
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if ! [[ "$SAMPLE_INTERVAL" =~ ^[0-9]+(ms|s|m|h)$ ]]; then
  echo "Invalid --sample-interval '$SAMPLE_INTERVAL'. Expected e.g. 10s." >&2
  exit 2
fi

TLS_ARGS=()
if [[ -n "$GNMI_CA_CERT" ]]; then
  TLS_ARGS+=(--tls-ca "$GNMI_CA_CERT")
elif [[ "$GNMI_INSECURE" == "1" ]]; then
  echo "WARNING: GNMI_INSECURE=1 disables TLS certificate verification (lab use only)." >&2
  TLS_ARGS+=(--insecure)
fi

GNMIC_CMD=(
  gnmic
  -a "$TARGETS"
  -u "$SRL_USER"
  "${TLS_ARGS[@]}"
  subscribe
  --stream-mode sample
  --sample-interval "$SAMPLE_INTERVAL"
  --path "/network-instance[name=default]/protocols/bgp/neighbor/session-state"
  --path "/interface[name=ethernet-*]/statistics"
  --path "/acl/cpm-filter/ipv4-filter/entry/statistics/matched-packets"
)

case "$MODE" in
  dry-run)
    printf '[dry-run] GNMIC_PASSWORD=<from-SRL_PASS> '
    printf '%q ' "${GNMIC_CMD[@]}"
    printf '\n'
    ;;
  run)
    if [[ "$SRL_PASS" == "LAB_ONLY_PASSWORD_PLACEHOLDER" ]]; then
      echo "Set SRL_PASS in your environment before running live gNMI collection." >&2
      exit 2
    fi
    export GNMIC_PASSWORD="$SRL_PASS"
    unset SRL_PASS
    exec "${GNMIC_CMD[@]}"
    ;;
  *)
    echo "Invalid mode '$MODE'. Expected: run|dry-run" >&2
    exit 2
    ;;
esac
