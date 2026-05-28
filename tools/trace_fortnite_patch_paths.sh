#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-Fortnite}"
MODE="${TRACE_MODE:-await}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="/tmp/fortnite-patch-path-trace-${STAMP}.log"

usage() {
  cat <<EOF
Usage:
  $0 [frida-process-name|pid|bundle-id]

Modes:
  TRACE_MODE=await     wait for a matching process to launch (default)
  TRACE_MODE=attach    attach to an already-running process/name/bundle-id
  TRACE_MODE=frontmost attach to the frontmost app

Examples:
  $0
  TRACE_MODE=attach $0 Fortnite
  TRACE_MODE=attach $0 12345
  TRACE_MODE=attach $0 com.epicgames.FortniteGame.FCKN796WBA
  TRACE_MODE=frontmost $0
EOF
}

if [[ "${TARGET}" == "-h" || "${TARGET}" == "--help" ]]; then
  usage
  exit 0
fi

echo "Tracing target: ${TARGET}"
echo "Mode: ${MODE}"
echo "Writing: ${OUT}"
echo "Stop with Ctrl-C after the kick."

case "${MODE}" in
  await)
    echo "Waiting for Fortnite launch. Start Fortnite now if it is not already launching."
    frida -W "${TARGET}" -l "${SCRIPT_DIR}/trace_fortnite_patch_paths.js" | tee "${OUT}"
    ;;
  attach)
    if [[ "${TARGET}" =~ ^[0-9]+$ ]]; then
      frida -p "${TARGET}" -l "${SCRIPT_DIR}/trace_fortnite_patch_paths.js" | tee "${OUT}"
    elif [[ "${TARGET}" == *.* ]]; then
      frida -N "${TARGET}" -l "${SCRIPT_DIR}/trace_fortnite_patch_paths.js" | tee "${OUT}"
    else
      frida -n "${TARGET}" -l "${SCRIPT_DIR}/trace_fortnite_patch_paths.js" | tee "${OUT}"
    fi
    ;;
  frontmost)
    frida -F -l "${SCRIPT_DIR}/trace_fortnite_patch_paths.js" | tee "${OUT}"
    ;;
  *)
    echo "Unknown TRACE_MODE=${MODE}" >&2
    usage >&2
    exit 2
    ;;
esac
