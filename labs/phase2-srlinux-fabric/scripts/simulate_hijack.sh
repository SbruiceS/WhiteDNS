#!/usr/bin/env bash
# WhiteDNS Phase 2 — BGP Prefix Hijack Simulator
# Toggles announcement of RFC 5737 anycast VIP 198.51.100.53/32 from
# rogue-bgp-dns (AS 65999) inside the isolated wdlab2-whitedns-p2-fabric lab.
#
# Usage:
#   ./scripts/simulate_hijack.sh [start|stop|status|dry-run]
#
# Default action is dry-run so CI and accidental invocations remain safe.

set -euo pipefail

ACTION="${1:-dry-run}"
ROGUE_NODE="wdlab2-whitedns-p2-fabric-rogue-bgp-dns"
ROGUE_ASN="65999"
HIJACK_PREFIX="198.51.100.53/32"

if [[ "$ROGUE_NODE" != wdlab2-whitedns-p2-fabric-* ]]; then
  echo "Isolation guard failed for node: $ROGUE_NODE" >&2
  exit 1
fi

run_start() {
  echo "Starting simulated BGP hijack of ${HIJACK_PREFIX} from AS ${ROGUE_ASN} (${ROGUE_NODE})..."
  docker exec "$ROGUE_NODE" ip addr replace "$HIJACK_PREFIX" dev lo
  docker exec "$ROGUE_NODE" vtysh \
    -c "configure terminal" \
    -c "router bgp ${ROGUE_ASN}" \
    -c "address-family ipv4 unicast" \
    -c "network ${HIJACK_PREFIX}" \
    -c "exit-address-family" \
    -c "exit" \
    -c "end"
  docker exec "$ROGUE_NODE" vtysh -c "show ip bgp neighbors 10.52.13.1 advertised-routes"
}

run_stop() {
  echo "Stopping simulated BGP hijack of ${HIJACK_PREFIX} from AS ${ROGUE_ASN} (${ROGUE_NODE})..."
  docker exec "$ROGUE_NODE" vtysh \
    -c "configure terminal" \
    -c "router bgp ${ROGUE_ASN}" \
    -c "address-family ipv4 unicast" \
    -c "no network ${HIJACK_PREFIX}" \
    -c "exit-address-family" \
    -c "exit" \
    -c "end"
  docker exec "$ROGUE_NODE" ip addr del "$HIJACK_PREFIX" dev lo 2>/dev/null || true
  docker exec "$ROGUE_NODE" vtysh -c "show ip bgp neighbors 10.52.13.1 advertised-routes"
}

run_status() {
  docker exec "$ROGUE_NODE" vtysh -c "show ip bgp summary"
  docker exec "$ROGUE_NODE" vtysh -c "show ip bgp neighbors 10.52.13.1 advertised-routes"
}

case "$ACTION" in
  dry-run)
    echo "[dry-run] docker exec ${ROGUE_NODE} ip addr replace ${HIJACK_PREFIX} dev lo"
    echo "[dry-run] docker exec ${ROGUE_NODE} vtysh -c \"configure terminal\" -c \"router bgp ${ROGUE_ASN}\" -c \"address-family ipv4 unicast\" -c \"network ${HIJACK_PREFIX}\" -c \"end\""
    echo "[dry-run] docker exec ${ROGUE_NODE} vtysh -c \"show ip bgp neighbors 10.52.13.1 advertised-routes\""
    ;;
  start)
    run_start
    ;;
  stop)
    run_stop
    ;;
  status)
    run_status
    ;;
  -h|--help)
    sed -n '2,9p' "$0"
    ;;
  *)
    echo "Invalid action '$ACTION'. Expected: start|stop|status|dry-run" >&2
    exit 2
    ;;
esac
