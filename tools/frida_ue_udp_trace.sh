#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-FortniteClient-IOS-Shipping}"
MODE="${TRACE_MODE:-attach}"
FRIDA_HOST="${FRIDA_HOST:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="/tmp/fortnite-ue-udp-trace-${STAMP}.log"
FRIDA_BASE=(frida)
FRIDA_PS_BASE=(frida-ps)

if [[ -n "${FRIDA_HOST}" ]]; then
  FRIDA_BASE+=( -H "${FRIDA_HOST}" )
  FRIDA_PS_BASE+=( -H "${FRIDA_HOST}" )
fi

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
  FRIDA_HOST=127.0.0.1:27042 $0 Gadget
EOF
}

if [[ "${TARGET}" == "-h" || "${TARGET}" == "--help" ]]; then
  usage
  exit 0
fi

echo "UE UDP trace target: ${TARGET}"
echo "Mode: ${MODE}"
if [[ -n "${FRIDA_HOST}" ]]; then
  echo "Frida host: ${FRIDA_HOST}"
fi
echo "Writing: ${OUT}"

resolve_remote_pid() {
  "${FRIDA_PS_BASE[@]}" -a 2>/dev/null | awk -v target="${TARGET}" '
    NR > 1 && tolower($0) ~ tolower(target) && $1 ~ /^[0-9]+$/ { print $1; exit }
  '
}

case "${MODE}" in
  await)
    echo "Waiting for process matching: ${TARGET}"
    while true; do
      if [[ -n "${FRIDA_HOST}" ]]; then
        PID="$(resolve_remote_pid || true)"
      else
        PID="$("${FRIDA_PS_BASE[@]}" 2>/dev/null | awk -v target="${TARGET}" 'tolower($0) ~ tolower(target) { print $1; exit }' || true)"
      fi
      if [[ -n "${PID}" && "${PID}" =~ ^[0-9]+$ ]]; then
        echo "Found PID: ${PID}"
        "${FRIDA_BASE[@]}" -p "${PID}" -l "${SCRIPT_DIR}/frida_ue_udp_trace.js" | tee "${OUT}"
        exit ${PIPESTATUS[0]}
      fi
      sleep 1
    done
    ;;
  attach)
    if [[ "${TARGET}" =~ ^[0-9]+$ ]]; then
      "${FRIDA_BASE[@]}" -p "${TARGET}" -l "${SCRIPT_DIR}/frida_ue_udp_trace.js" | tee "${OUT}"
    elif [[ -n "${FRIDA_HOST}" ]]; then
      PID="$(resolve_remote_pid || true)"
      if [[ -z "${PID}" ]]; then
        echo "No remote process matching: ${TARGET}" >&2
        exit 1
      fi
      echo "Resolved remote PID: ${PID}"
      "${FRIDA_BASE[@]}" -p "${PID}" -l "${SCRIPT_DIR}/frida_ue_udp_trace.js" | tee "${OUT}"
    elif [[ "${TARGET}" == *.* ]]; then
      "${FRIDA_BASE[@]}" -N "${TARGET}" -l "${SCRIPT_DIR}/frida_ue_udp_trace.js" | tee "${OUT}"
    else
      "${FRIDA_BASE[@]}" -n "${TARGET}" -l "${SCRIPT_DIR}/frida_ue_udp_trace.js" | tee "${OUT}"
    fi
    ;;
  frontmost)
    "${FRIDA_BASE[@]}" -F -l "${SCRIPT_DIR}/frida_ue_udp_trace.js" | tee "${OUT}"
    ;;
  *)
    echo "Unknown TRACE_MODE=${MODE}" >&2
    usage >&2
    exit 2
    ;;
esac
