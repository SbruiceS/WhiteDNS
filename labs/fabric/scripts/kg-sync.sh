#!/usr/bin/env bash
# WhiteDNS Phase 2 — Lab Telemetry to DnsKnowledgeGraph Ingestion Script
# Runs `whitedns kg-live` and `whitedns tunnel-scan` against captured lab logs
# (or a local RFC 5737 / .lab fixture fallback) and writes JSON outputs into
# labs/artifacts/ for inspection in gui-rs (`whitedns-gui`).
#
# Usage:
#   ./scripts/kg-sync.sh [--mode live|fixture|dry-run] [--domain www.whitedns.lab]
#                             [--resolver 198.51.100.53] [--log <zeek_or_csv_log>]
#                             [--out-dir <dir>]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${LAB_DIR}/../.." && pwd)"

MODE="dry-run"
DOMAIN="www.whitedns.lab"
RESOLVER="198.51.100.53"
LOG_FILE=""
OUT_DIR="${REPO_ROOT}/labs/artifacts"
WHITEDNS_BIN="${WHITEDNS_BIN:-${REPO_ROOT}/build/whitedns}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      MODE="${2:-}"
      shift 2
      ;;
    live|fixture|dry-run)
      MODE="$1"
      shift
      ;;
    --domain)
      DOMAIN="${2:-}"
      shift 2
      ;;
    --resolver)
      RESOLVER="${2:-}"
      shift 2
      ;;
    --log)
      LOG_FILE="${2:-}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:-}"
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

DOMAIN_RE='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$'
IPV4_RE='^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
if ! [[ "$DOMAIN" =~ $DOMAIN_RE ]]; then
  echo "Invalid --domain value: $DOMAIN" >&2
  exit 2
fi
if ! [[ "$RESOLVER" =~ $IPV4_RE ]]; then
  echo "Invalid --resolver IPv4 address: $RESOLVER" >&2
  exit 2
fi

KG_JSON="${OUT_DIR}/phase2_kg_live.json"
STIX_JSON="${OUT_DIR}/phase2_kg_stix.json"
TUNNEL_TXT="${OUT_DIR}/phase2_tunnel_scan.txt"

if [[ -z "$LOG_FILE" ]]; then
  LOG_FILE="${OUT_DIR}/phase2_fixture_dns.csv"
fi

write_fixture_log() {
  mkdir -p "$OUT_DIR"
  cat > "$LOG_FILE" <<'EOF'
ts,query,qtype,rcode,answer
1700000001,www.whitedns.lab,A,NOERROR,192.0.2.53
1700000002,ns1.whitedns.lab,A,NOERROR,192.0.2.10
1700000003,anycast.whitedns.lab,A,NOERROR,198.51.100.53
1700000004,probe.whitedns.lab,TXT,NOERROR,v=lab-telemetry
EOF
}

write_fixture_kg() {
  mkdir -p "$OUT_DIR"
  python3 - "$DOMAIN" "$RESOLVER" "$KG_JSON" <<'PY'
import json
import sys
from pathlib import Path

domain, resolver, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
doc = {
    "schema": "whitedns-kg-lab-fixture-v1",
    "topology": "whitedns-p2-fabric",
    "prefix": "wdlab2",
    "domain": domain,
    "anycast_vip": resolver,
    "notes": "RFC 5737 / .lab fixture fallback generated because live lab or whitedns binary was unavailable.",
    "nodes": [
        {"id": f"domain:{domain}", "kind": "domain"},
        {"id": f"vip:{resolver}", "kind": "anycast_resolver", "asns": [65101, 65102]},
        {"id": "asn:65999", "kind": "rogue_candidate", "hijack_active": False},
    ],
    "edges": [
        {"src": f"domain:{domain}", "dst": f"vip:{resolver}", "rel": "resolved_via"},
    ],
}
Path(out_path).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
PY
}

print_gui_instructions() {
  cat <<EOF

Next step — open artifacts in gui-rs (whitedns-gui):
  cargo run --manifest-path "${REPO_ROOT}/gui-rs/Cargo.toml" --bin whitedns-gui
  # Artifacts written to:
  #   ${KG_JSON}
  #   ${STIX_JSON}
  #   ${TUNNEL_TXT}
EOF
}

case "$MODE" in
  dry-run)
    echo "[dry-run] mkdir -p ${OUT_DIR}"
    echo "[dry-run] ${WHITEDNS_BIN} kg-live ${DOMAIN} -s ${RESOLVER} --format full-json --export-stix ${STIX_JSON} > ${KG_JSON}"
    echo "[dry-run] ${WHITEDNS_BIN} tunnel-scan ${LOG_FILE} > ${TUNNEL_TXT}"
    print_gui_instructions
    ;;
  fixture)
    write_fixture_log
    write_fixture_kg
    if [[ -x "$WHITEDNS_BIN" ]]; then
      "$WHITEDNS_BIN" tunnel-scan "$LOG_FILE" > "$TUNNEL_TXT" || true
    else
      echo "whitedns binary not found at ${WHITEDNS_BIN}; wrote fixture CSV only: ${LOG_FILE}" > "$TUNNEL_TXT"
    fi
    print_gui_instructions
    ;;
  live)
    mkdir -p "$OUT_DIR"
    if [[ ! -x "$WHITEDNS_BIN" ]]; then
      echo "whitedns binary not found at ${WHITEDNS_BIN}; falling back to fixture mode." >&2
      write_fixture_log
      write_fixture_kg
      echo "fixture fallback (missing binary)" > "$TUNNEL_TXT"
      print_gui_instructions
      exit 0
    fi
    "$WHITEDNS_BIN" kg-live "$DOMAIN" -s "$RESOLVER" --format full-json --export-stix "$STIX_JSON" > "$KG_JSON"
    if [[ ! -f "$LOG_FILE" ]]; then
      write_fixture_log
    fi
    "$WHITEDNS_BIN" tunnel-scan "$LOG_FILE" > "$TUNNEL_TXT"
    print_gui_instructions
    ;;
  *)
    echo "Invalid mode '$MODE'. Expected: live|fixture|dry-run" >&2
    exit 2
    ;;
esac
