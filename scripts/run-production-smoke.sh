#!/usr/bin/env bash
set -euo pipefail

BINARY="${1:-./build/whitedns}"
DOMAIN_FILE="${2:-./tests/production_domains.txt}"
SERVER="${3:-8.8.8.8}"
OUTPUT_DIR="${4:-./test-results}"

DOMAIN_RE='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$'

if [ ! -x "$BINARY" ]; then
  echo "WhiteDNS binary not found or not executable: $BINARY" >&2
  exit 1
fi

if [ ! -f "$DOMAIN_FILE" ]; then
  echo "Domain file not found: $DOMAIN_FILE" >&2
  exit 1
fi

mkdir -p "$OUTPUT_DIR"

while IFS= read -r raw_domain || [ -n "$raw_domain" ]; do
  domain="${raw_domain%$'\r'}"
  domain="${domain#"${domain%%[![:space:]]*}"}"
  domain="${domain%"${domain##*[![:space:]]}"}"
  case "$domain" in
    ""|\#*) continue ;;
  esac
  domain="${domain%.}"
  if ! [[ "$domain" =~ $DOMAIN_RE ]] || [[ "${#domain}" -gt 253 ]]; then
    echo "Refusing invalid domain entry (possible path traversal or injection): $domain" >&2
    exit 1
  fi
  echo "== WhiteDNS smoke: $domain =="
  "$BINARY" -j -s "$SERVER" -r -n -w -x -t A,AAAA,NS,MX,TXT -- "$domain" > "$OUTPUT_DIR/$domain.json"
  echo "artifact=$OUTPUT_DIR/$domain.json"
done < "$DOMAIN_FILE"
