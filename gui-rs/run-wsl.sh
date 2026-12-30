#!/usr/bin/env bash
# Safe launcher for WhiteDNS Rust GUI under WSLg / Linux VMs.
# Enables software OpenGL (llvmpipe) to avoid Mesa/Zink dri2 EGL failures
# and auto-connects the compiled whitedns CLI binary if present.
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

if [ -z "${WHITEDNS_BIN:-}" ]; then
  if [ -x "$HOME/.cache/whitedns-build/whitedns" ]; then
    export WHITEDNS_BIN="$HOME/.cache/whitedns-build/whitedns"
  elif [ -x "/tmp/whitedns-build/whitedns" ]; then
    export WHITEDNS_BIN="/tmp/whitedns-build/whitedns"
  fi
fi

BIN="${WHITEDNS_GUI_BIN:-$HOME/.cache/whitedns-gui-target/release/whitedns-gui}"
if [ ! -x "$BIN" ]; then
  SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
  CARGO_TARGET_DIR="$HOME/.cache/whitedns-gui-target" cargo build --release --manifest-path "$SCRIPT_DIR/Cargo.toml"
fi

exec "$BIN" "$@"
