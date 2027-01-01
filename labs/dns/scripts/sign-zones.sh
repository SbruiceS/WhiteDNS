#!/usr/bin/env bash
# Offline DNSSEC fixture generator for WhiteDNS Phase 1 lab.
# Generates signed zones ONLY under ./generated/ (gitignored; never commit private keys).
#
# Scenarios produced:
#   1. good.whitedns.lab   — cleanly signed with active RRSIG validity (30 days)
#   2. broken.whitedns.lab — signed with EXPIRED RRSIG validity (2020-01-01..2020-01-31)
#                            plus a mismatched DS record (broken-mismatch.ds)
#
# Requirements: BIND 9 dnssec-keygen, dnssec-signzone, dnssec-dsfromkey

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${LAB_DIR}/generated"

safe_rm_out_dir() {
    local target="${1:-}"
    local expected="${LAB_DIR}/generated"
    if [[ -z "${target}" || "${target}" == "/" || "${target}" == *".."* || "${target}" != "${expected}" ]]; then
        echo "ERROR: Refusing unsafe rm target: '${target}'" >&2
        exit 1
    fi
    rm -rf -- "${target}"
}

umask 077

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    echo "Usage: $(basename "$0") [--clean]"
    echo "Generates offline DNSSEC fixtures under ${OUT_DIR}/."
    exit 0
fi

if [[ "${1:-}" == "--clean" ]]; then
    safe_rm_out_dir "${OUT_DIR}"
    echo "Removed ${OUT_DIR}"
    exit 0
fi

for tool in dnssec-keygen dnssec-signzone dnssec-dsfromkey; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "ERROR: Required tool '${tool}' not found." >&2
        echo "Install BIND 9 utilities (e.g., Debian/Ubuntu: sudo apt-get install -y bind9utils)." >&2
        exit 2
    fi
done

safe_rm_out_dir "${OUT_DIR}"
mkdir -p "${OUT_DIR}/good" "${OUT_DIR}/broken" "${OUT_DIR}/mismatch"

# 1. Cleanly signed good.whitedns.lab (active 30-day signature window)
echo "[1/3] Signing good.whitedns.lab with valid RRSIG..."
cp "${LAB_DIR}/configs/bind9-good/db.good.whitedns.lab" "${OUT_DIR}/good/db.good.whitedns.lab"
(
    cd "${OUT_DIR}/good"
    KSK="$(dnssec-keygen -a ECDSAP256SHA256 -f KSK -n ZONE good.whitedns.lab.)"
    ZSK="$(dnssec-keygen -a ECDSAP256SHA256 -n ZONE good.whitedns.lab.)"
    cat "${KSK}.key" "${ZSK}.key" >> db.good.whitedns.lab
    dnssec-signzone -A -3 "$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')" \
        -N INCREMENT -o good.whitedns.lab. -t \
        -s now -e +2592000 \
        -f db.good.whitedns.lab.signed \
        db.good.whitedns.lab "${KSK}" "${ZSK}"
    dnssec-dsfromkey -2 "${KSK}.key" > "${OUT_DIR}/good.whitedns.lab.ds"
    awk '{print}' "${KSK}.key" > "${OUT_DIR}/good.whitedns.lab.ta"
)

# 2. Broken signed broken.whitedns.lab (EXPIRED RRSIG timestamps in 2020)
echo "[2/3] Signing broken.whitedns.lab with EXPIRED RRSIG..."
cp "${LAB_DIR}/configs/bind9-broken/db.broken.whitedns.lab" "${OUT_DIR}/broken/db.broken.whitedns.lab"
(
    cd "${OUT_DIR}/broken"
    KSK="$(dnssec-keygen -a ECDSAP256SHA256 -f KSK -n ZONE broken.whitedns.lab.)"
    ZSK="$(dnssec-keygen -a ECDSAP256SHA256 -n ZONE broken.whitedns.lab.)"
    cat "${KSK}.key" "${ZSK}.key" >> db.broken.whitedns.lab
    dnssec-signzone -A -3 "0123456789abcdef" \
        -N INCREMENT -o broken.whitedns.lab. -t \
        -s 20200101000000 -e 20200131000000 \
        -f db.broken.whitedns.lab.signed \
        db.broken.whitedns.lab "${KSK}" "${ZSK}"
    dnssec-dsfromkey -2 "${KSK}.key" > "${OUT_DIR}/broken.whitedns.lab.real.ds"
)

# 3. Mismatched DS fixture (derived from an unrelated throwaway KSK)
echo "[3/3] Generating mismatched DS fixture for broken.whitedns.lab..."
(
    cd "${OUT_DIR}/mismatch"
    FAKE_KSK="$(dnssec-keygen -a ECDSAP256SHA256 -f KSK -n ZONE broken.whitedns.lab.)"
    dnssec-dsfromkey -2 "${FAKE_KSK}.key" > "${OUT_DIR}/broken-mismatch.ds"
)

echo "Done. Generated fixtures in ${OUT_DIR}/ (do NOT commit private keys)."
ls -1 "${OUT_DIR}"/*.ds "${OUT_DIR}"/*.ta "${OUT_DIR}/good/db.good.whitedns.lab.signed" "${OUT_DIR}/broken/db.broken.whitedns.lab.signed"
