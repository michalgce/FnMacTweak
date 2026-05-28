#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-Fortnite}"
MODE="${TRACE_MODE:-attach}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="/tmp/fortnite-readonly-net-offsets-${STAMP}.log"

usage() {
  cat <<EOF
Usage:
  $0 [frida-process-name|pid|bundle-id]

Modes:
  TRACE_MODE=attach    attach to already-running process/name/bundle-id (default)
  TRACE_MODE=await     wait for a matching process to launch
  TRACE_MODE=frontmost attach to the frontmost app

Examples:
  $0 FortniteClient-IOS-Shipping
  TRACE_MODE=attach $0 12345
  TRACE_MODE=await $0 Fortnite
  TRACE_MODE=frontmost $0
EOF
}

if [[ "${TARGET}" == "-h" || "${TARGET}" == "--help" ]]; then
  usage
  exit 0
fi

echo "Read-only inspect target: ${TARGET}"
echo "Mode: ${MODE}"
echo "Writing: ${OUT}"

case "${MODE}" in
  await)
    frida -W "${TARGET}" -l "${SCRIPT_DIR}/frida_readonly_net_offsets.js" | tee "${OUT}"
    ;;
  attach)
    if [[ "${TARGET}" =~ ^[0-9]+$ ]]; then
      frida -p "${TARGET}" -l "${SCRIPT_DIR}/frida_readonly_net_offsets.js" | tee "${OUT}"
    elif [[ "${TARGET}" == *.* ]]; then
      frida -N "${TARGET}" -l "${SCRIPT_DIR}/frida_readonly_net_offsets.js" | tee "${OUT}"
    else
      frida -n "${TARGET}" -l "${SCRIPT_DIR}/frida_readonly_net_offsets.js" | tee "${OUT}"
    fi
    ;;
  frontmost)
    frida -F -l "${SCRIPT_DIR}/frida_readonly_net_offsets.js" | tee "${OUT}"
    ;;
  *)
    echo "Unknown TRACE_MODE=${MODE}" >&2
    usage >&2
    exit 2
    ;;
esac
