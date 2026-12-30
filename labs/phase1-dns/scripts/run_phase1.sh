#!/usr/bin/env bash
# Runner for WhiteDNS Phase 1: Pure DNS Attack Lab & CI Regression Suite.
#
# Modes:
#   ./scripts/run_phase1.sh          Run offline stdlib unit & fixture validation suite
#   ./scripts/run_phase1.sh --live   Also deploy whitedns-dns.clab.yml, run checks,
#                                    capture .pcapng on failure, and destroy cleanly.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TOPO="${LAB_DIR}/whitedns-dns.clab.yml"
CAPTURE_DIR="${LAB_DIR}/captures"
LIVE=0
DEPLOYED=0
FAILED=0

for arg in "$@"; do
    case "${arg}" in
        --live)
            LIVE=1
            ;;
        --help|-h)
            echo "Usage: $(basename "$0") [--live]"
            exit 0
            ;;
        *)
            echo "Unknown option: ${arg}" >&2
            exit 1
            ;;
    esac
done

cleanup() {
    local rc=$?
    if [[ "${DEPLOYED}" -eq 1 ]]; then
        if [[ "${rc}" -ne 0 || "${FAILED}" -ne 0 ]]; then
            mkdir -p "${CAPTURE_DIR}"
            echo "Capturing packet trace on failure into ${CAPTURE_DIR}/ ..."
            containerlab capture -t "${TOPO}" --node wd-runner --interface eth0 \
                2>/dev/null || echo "WARNING: containerlab capture unavailable or failed."
        fi
        echo "Destroying WhiteDNS Phase 1 lab..."
        containerlab destroy -t "${TOPO}" --cleanup || true
    fi
    exit "${rc}"
}
trap cleanup EXIT

echo "=== Phase 1 offline fixture & invariant suite ==="
cd "${LAB_DIR}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
    PYTHON_BIN="python"
fi
"${PYTHON_BIN}" -m unittest discover -s tests -p "test_*.py" -v

if [[ "${LIVE}" -eq 0 ]]; then
    echo "=== Offline suite passed (pass --live to deploy Containerlab topology) ==="
    exit 0
fi

echo "=== Phase 1 live Containerlab run ==="
if ! command -v containerlab >/dev/null 2>&1; then
    echo "ERROR: containerlab binary not found in PATH." >&2
    exit 2
fi

containerlab inspect -t "${TOPO}" >/dev/null 2>&1 || true
containerlab deploy -t "${TOPO}" --reconfigure
DEPLOYED=1

echo "Waiting for containers to settle..."
sleep 5

EXPECTED_NODES=(
    "wdlab1-whitedns-p1-dns-auth-good"
    "wdlab1-whitedns-p1-dns-auth-broken-dnssec"
    "wdlab1-whitedns-p1-dns-auth-oversized"
    "wdlab1-whitedns-p1-dns-resolver-unbound"
    "wdlab1-whitedns-p1-dns-rogue-coredns"
    "wdlab1-whitedns-p1-dns-zeek"
    "wdlab1-whitedns-p1-dns-wd-runner"
)

for node in "${EXPECTED_NODES[@]}"; do
    state="$(docker inspect -f '{{.State.Running}}' "${node}" 2>/dev/null || echo "missing")"
    if [[ "${state}" != "true" ]]; then
        echo "ERROR: Node ${node} is not running (state=${state})" >&2
        FAILED=1
    fi
done

if [[ "${FAILED}" -ne 0 ]]; then
    echo "One or more Phase 1 lab nodes failed health check." >&2
    exit 1
fi

echo "=== Phase 1 live checks passed ==="
