#!/usr/bin/env bash
# Safe launcher for WhiteDNS Rust GUI under WSLg / Linux VMs.
# Enables software OpenGL (llvmpipe) to avoid Mesa/Zink dri2 EGL failures
# and auto-connects the compiled whitedns CLI binary if present in a safe location.
set -euo pipefail

export DISPLAY="${DISPLAY:-:0}"
export WINIT_UNIX_BACKEND="${WINIT_UNIX_BACKEND:-x11}"
export LIBGL_ALWAYS_SOFTWARE="${LIBGL_ALWAYS_SOFTWARE:-1}"

# Auto-detect dedicated Containerlab Docker socket if present (e.g. WSLg multi-daemon setups)
if [ -z "${DOCKER_HOST:-}" ]; then
  if [ -S "/run/docker-containerlab.sock" ]; then
    export DOCKER_HOST="unix:///run/docker-containerlab.sock"
  elif [ -S "/var/run/docker.sock" ]; then
    export DOCKER_HOST="unix:///var/run/docker.sock"
  fi
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
export WHITEDNS_ROOT="${WHITEDNS_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"

# Never fall back to world-writable /tmp paths. Only auto-select a user-owned,
# non-symlink cache binary that is not group/world-writable.
if [ -z "${WHITEDNS_BIN:-}" ]; then
  CACHE_BIN="${HOME}/.cache/whitedns-build/whitedns"
  if [ -f "$CACHE_BIN" ] && [ ! -L "$CACHE_BIN" ] && [ -x "$CACHE_BIN" ] && [ -O "$CACHE_BIN" ]; then
    PERMS="$(stat -c '%a' "$CACHE_BIN" 2>/dev/null || echo '777')"
    if [ "${PERMS: -2:1}" -lt 2 ] 2>/dev/null && [ "${PERMS: -1:1}" -lt 2 ] 2>/dev/null; then
      export WHITEDNS_BIN="$CACHE_BIN"
    fi
  fi
fi

BIN="${WHITEDNS_GUI_BIN:-$HOME/.cache/whitedns-gui-target/release/whitedns-gui}"
if [ ! -x "$BIN" ]; then
  CARGO_TARGET_DIR="$HOME/.cache/whitedns-gui-target" cargo build --release --locked --manifest-path "$SCRIPT_DIR/Cargo.toml"
fi

exec "$BIN" "$@"
