#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-Gadget}"
FRIDA_HOST="${FRIDA_HOST:-127.0.0.1:27042}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="/tmp/fortnite-read-network-state-${STAMP}.log"

echo "Read-only network state target: ${TARGET}"
echo "Frida host: ${FRIDA_HOST}"
echo "Writing: ${OUT}"
echo "Waiting for Gadget endpoint..."

while true; do
  if frida-ps -H "${FRIDA_HOST}" -a >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

frida -H "${FRIDA_HOST}" -n "${TARGET}" -l "${SCRIPT_DIR}/frida_read_network_state.js" | tee "${OUT}"
