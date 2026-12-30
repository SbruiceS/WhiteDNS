#!/usr/bin/env bash
# Auto-downloads Containerlab (ghcr.io/srl-labs/clab) and Nokia SR Linux
# (ghcr.io/nokia/srlinux) for WhiteDNS without touching Nexyora or other labs.
#
# Usage:
#   ./labs/bootstrap.sh          # pull images + start isolated Compose stack
#   ./labs/bootstrap.sh pull     # pull images only (no containers started)
#   ./labs/bootstrap.sh clab     # pull images + deploy Containerlab topology
#   ./labs/bootstrap.sh down     # stop WhiteDNS Compose stack only

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

MODE="${1:-up}"
CLAB_IMAGE="${CLAB_IMAGE:-ghcr.io/srl-labs/clab:latest}"
SRLINUX_IMAGE="${SRLINUX_IMAGE:-ghcr.io/nokia/srlinux:25.3.3}"
export CLAB_IMAGE SRLINUX_IMAGE

if ! command -v docker >/dev/null 2>&1; then
  echo "Error: docker is not installed or not on PATH." >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "Error: Docker daemon is not running (unix:///var/run/docker.sock unavailable)." >&2
  echo "Start Docker Desktop or dockerd first, then re-run this script." >&2
  exit 1
fi

mkdir -p "$ROOT_DIR/labs/artifacts"

pull_core_images() {
  echo "[whitedns-lab] Ensuring Containerlab image: $CLAB_IMAGE"
  if ! docker image inspect "$CLAB_IMAGE" >/dev/null 2>&1; then
    docker pull "$CLAB_IMAGE"
  else
    echo "[whitedns-lab] Already cached locally: $CLAB_IMAGE"
  fi

  echo "[whitedns-lab] Ensuring Nokia SR Linux image: $SRLINUX_IMAGE"
  if ! docker image inspect "$SRLINUX_IMAGE" >/dev/null 2>&1; then
    docker pull "$SRLINUX_IMAGE"
  else
    echo "[whitedns-lab] Already cached locally: $SRLINUX_IMAGE"
  fi
}

case "$MODE" in
  pull)
    pull_core_images
    if docker compose version >/dev/null 2>&1; then
      docker compose -f "$ROOT_DIR/docker-compose.yml" pull
    else
      echo "[whitedns-lab] Note: docker compose plugin not found; core images pulled via docker pull."
    fi
    ;;
  up)
    pull_core_images
    docker compose -f "$ROOT_DIR/docker-compose.yml" up -d
    echo ""
    echo "[whitedns-lab] Isolated lab is up (zero overlap with Nexyora)."
    echo "  Auth DNS     : 127.0.0.1:15353 (whitedns.lab -> 198.51.100.10)"
    echo "  Resolver DNS : 127.0.0.1:15354 (Unbound -> auth-dns)"
    echo "  Rogue DNS    : 127.0.0.1:15355 (whitedns.lab -> 203.0.113.66)"
    echo "  SR Linux API : http://127.0.0.1:18080 | gNMI 127.0.0.1:15740"
    echo "  Try: docker exec wd-cli whitedns resolve whitedns.lab -S 172.31.251.20,172.31.251.30,172.31.251.40"
    ;;
  clab)
    pull_core_images
    if command -v containerlab >/dev/null 2>&1; then
      sudo containerlab deploy -t "$ROOT_DIR/labs/whitedns-srlinux.clab.yml"
    else
      docker run --rm -it --privileged \
        --entrypoint "" \
        --network host \
        --pid host \
        -v /var/run/docker.sock:/var/run/docker.sock \
        -v /var/run/netns:/var/run/netns \
        -v /etc/hosts:/etc/hosts \
        -v /var/lib/docker/containers:/var/lib/docker/containers \
        -v "$ROOT_DIR:$ROOT_DIR" \
        -w "$ROOT_DIR" \
        "$CLAB_IMAGE" containerlab deploy -t "$ROOT_DIR/labs/whitedns-srlinux.clab.yml"
    fi
    ;;
  down)
    docker compose -f "$ROOT_DIR/docker-compose.yml" down
    ;;
  *)
    echo "Usage: $0 [up|pull|clab|down]" >&2
    exit 2
    ;;
esac
