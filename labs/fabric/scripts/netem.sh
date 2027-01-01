#!/usr/bin/env bash
# WhiteDNS Phase 2 — Containerlab netem Chaos Script
# Applies, inspects, or clears latency, jitter, and packet loss ONLY on
# wdlab2-whitedns-p2-fabric-* container interfaces.
#
# Usage:
#   ./scripts/netem.sh [--mode apply|show|clear|dry-run] [--node <name>] [--interface <if>]
#                            [--delay 80ms] [--jitter 20ms] [--loss 15%]
#
# Default mode is dry-run so CI and accidental invocations never mutate links.

set -euo pipefail

PREFIX="wdlab2"
TOPO_NAME="whitedns-p2-fabric"
MODE="dry-run"
NODE="anycast-dns1"
IFACE="eth1"
DELAY="80ms"
JITTER="20ms"
LOSS="15"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      MODE="${2:-}"
      shift 2
      ;;
    apply|show|clear|dry-run)
      MODE="$1"
      shift
      ;;
    --node)
      NODE="${2:-}"
      shift 2
      ;;
    --interface)
      IFACE="${2:-}"
      shift 2
      ;;
    --delay)
      DELAY="${2:-}"
      shift 2
      ;;
    --jitter)
      JITTER="${2:-}"
      shift 2
      ;;
    --loss)
      LOSS="${2:-}"
      LOSS="${LOSS%%%}"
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

case "$NODE" in
  spine1|leaf1|leaf2|anycast-dns1|anycast-dns2|rogue-bgp-dns|telemetry-sink|wd-probe)
    ;;
  *)
    echo "Refusing unknown node '$NODE' (must belong to $TOPO_NAME)." >&2
    exit 2
    ;;
esac

if ! [[ "$IFACE" =~ ^[A-Za-z0-9._-]{1,15}$ ]]; then
  echo "Invalid --interface '$IFACE'." >&2
  exit 2
fi
if ! [[ "$DELAY" =~ ^[0-9]+(\.[0-9]+)?(us|ms|s)$ ]]; then
  echo "Invalid --delay '$DELAY' (expected e.g. 80ms)." >&2
  exit 2
fi
if ! [[ "$JITTER" =~ ^[0-9]+(\.[0-9]+)?(us|ms|s)$ ]]; then
  echo "Invalid --jitter '$JITTER' (expected e.g. 20ms)." >&2
  exit 2
fi
if ! [[ "$LOSS" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
  echo "Invalid --loss '$LOSS' (expected numeric percentage 0..100)." >&2
  exit 2
fi
if ! python3 - "$LOSS" <<'PY'
import sys
v = float(sys.argv[1])
raise SystemExit(0 if 0.0 <= v <= 100.0 else 1)
PY
then
  echo "Invalid --loss '$LOSS' (must be between 0 and 100)." >&2
  exit 2
fi

CONTAINER="${PREFIX}-${TOPO_NAME}-${NODE}"

if [[ "$CONTAINER" != wdlab2-whitedns-p2-fabric-* ]]; then
  echo "Isolation guard failed for container name: $CONTAINER" >&2
  exit 1
fi

APPLY_CMD=(containerlab tools netem set -n "$CONTAINER" -i "$IFACE" --delay "$DELAY" --jitter "$JITTER" --loss "$LOSS")
SHOW_CMD=(containerlab tools netem show -n "$CONTAINER")
CLEAR_CMD=(containerlab tools netem set -n "$CONTAINER" -i "$IFACE" --delay 0ms --jitter 0ms --loss 0)

run_or_print() {
  if [[ "$MODE" == "dry-run" ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

case "$MODE" in
  dry-run)
    run_or_print "${APPLY_CMD[@]}"
    run_or_print "${SHOW_CMD[@]}"
    run_or_print "${CLEAR_CMD[@]}"
    ;;
  apply)
    echo "Applying netem impairment on ${CONTAINER}:${IFACE} (delay=${DELAY}, jitter=${JITTER}, loss=${LOSS}%)"
    "${APPLY_CMD[@]}"
    ;;
  show)
    "${SHOW_CMD[@]}"
    ;;
  clear)
    echo "Clearing netem impairment on ${CONTAINER}:${IFACE}"
    "${CLEAR_CMD[@]}"
    ;;
  *)
    echo "Invalid mode '$MODE'. Expected: apply|show|clear|dry-run" >&2
    exit 2
    ;;
esac
