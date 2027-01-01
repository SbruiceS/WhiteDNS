#!/usr/bin/env bash
# Auto-downloads Containerlab (ghcr.io/srl-labs/clab) and Nokia SR Linux
# (ghcr.io/nokia/srlinux) for WhiteDNS without touching Nexyora or other labs.
#
# Usage:
#   ./labs/up.sh          # pull images + start isolated Compose stack
#   ./labs/up.sh pull     # pull images only (no containers started)
#   ./labs/up.sh clab     # pull images + deploy Containerlab topology
#   ./labs/up.sh down     # stop WhiteDNS Compose stack only

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

MODE="${1:-up}"
# Keep pinned minor versions in sync with docker-compose.yml / .env.example.
CLAB_IMAGE="${CLAB_IMAGE:-ghcr.io/srl-labs/clab:0.79.0}"
SRLINUX_IMAGE="${SRLINUX_IMAGE:-ghcr.io/nokia/srlinux:25.3.3}"
export CLAB_IMAGE SRLINUX_IMAGE

if ! [[ "$MODE" =~ ^(up|pull|clab|down)$ ]]; then
  echo "Usage: $0 [up|pull|clab|down]" >&2
  exit 2
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "Error: docker is not installed or not on PATH." >&2
  exit 1
fi

# Auto-detect Containerlab dedicated Docker socket before failing
if [ -z "${DOCKER_HOST:-}" ]; then
  if [ -S "/run/docker-containerlab.sock" ]; then
    export DOCKER_HOST="unix:///run/docker-containerlab.sock"
    echo "[whitedns-lab] Using Containerlab socket: $DOCKER_HOST"
  elif [ -S "/var/run/docker.sock" ]; then
    export DOCKER_HOST="unix:///var/run/docker.sock"
  fi
fi

if ! docker info >/dev/null 2>&1; then
  echo "Error: Docker daemon is not reachable at ${DOCKER_HOST:-unix:///var/run/docker.sock}." >&2
  echo "Tip: check '/run/docker-containerlab.sock' or start dockerd first." >&2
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
    if docker compose version >/dev/null 2>&1; then
      docker compose -f "$ROOT_DIR/docker-compose.yml" up -d
      echo ""
      echo "[whitedns-lab] Isolated lab is up (zero overlap with Nexyora)."
      echo "  Auth DNS     : 127.0.0.1:15353 (whitedns.lab -> 198.51.100.10)"
      echo "  Resolver DNS : 127.0.0.1:15354 (Unbound -> auth-dns)"
      echo "  Rogue DNS    : 127.0.0.1:15355 (whitedns.lab -> 203.0.113.66)"
      echo "  SR Linux API : http://127.0.0.1:18080 | gNMI 127.0.0.1:15740"
      echo "  Try: docker exec wd-cli whitedns resolve whitedns.lab -S 172.31.251.20,172.31.251.30,172.31.251.40"
    else
      echo "[whitedns-lab] docker compose plugin not installed — falling back to native Containerlab deploy."
      if command -v containerlab >/dev/null 2>&1; then
        containerlab deploy -t "$ROOT_DIR/labs/lab.clab.yml"
      else
        echo "Install docker-compose-plugin or run: ./labs/up.sh clab" >&2
        exit 1
      fi
    fi
    ;;
  clab)
    pull_core_images
    if command -v containerlab >/dev/null 2>&1; then
      if [ "$(id -u)" -eq 0 ]; then
        containerlab deploy -t "$ROOT_DIR/labs/lab.clab.yml"
      elif command -v sudo >/dev/null 2>&1; then
        sudo containerlab deploy -t "$ROOT_DIR/labs/lab.clab.yml"
      else
        echo "Error: root privileges or sudo required to run 'containerlab deploy'." >&2
        exit 1
      fi
    else
      # Containerlab DooD fallback requires elevated privileges on isolated lab subnets.
      docker run --rm -it --privileged \
        --entrypoint "" \
        --network host \
        --pid host \
        -v /var/run/docker.sock:/var/run/docker.sock \
        -v /var/run/netns:/var/run/netns \
        -v /etc/hosts:/etc/hosts \
        -v /var/lib/docker/containers:/var/lib/docker/containers \
        -v "$ROOT_DIR/labs:$ROOT_DIR/labs:ro" \
        -w "$ROOT_DIR" \
        "$CLAB_IMAGE" containerlab deploy -t "$ROOT_DIR/labs/lab.clab.yml"
    fi
    ;;
  down)
    docker compose -f "$ROOT_DIR/docker-compose.yml" down
    ;;
esac
