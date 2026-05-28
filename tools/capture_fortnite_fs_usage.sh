#!/usr/bin/env bash
set -euo pipefail

PROCESS_NAME="${1:-FortniteClient-IOS-Shipping}"
OUT_DIR="${FORTNITE_FS_LOG_DIR:-/tmp}"
STAMP="$(date +%Y%m%d-%H%M%S)"
RAW_LOG="${OUT_DIR}/fortnite-fs-raw-${STAMP}.log"
FILTERED_LOG="${OUT_DIR}/fortnite-fs-filtered-${STAMP}.log"

FILTER_REGEX='(\.pak|\.utoc|\.ucas|\.sig|\.manifest|ManifestCache|InstalledBundles|PersistentDownloadDir|GameCustom|InstallBundle|BundleSource|HotfixForNextBoot|configrules\.bin)'

cat <<EOF
Capturing file activity for: ${PROCESS_NAME}
Raw log:      ${RAW_LOG}
Filtered log: ${FILTERED_LOG}

Run this before reproducing the kick. Stop with Ctrl-C after the error appears.
fs_usage usually requires sudo; if prompted, enter your macOS password.
EOF

if ! command -v fs_usage >/dev/null 2>&1; then
  echo "error: fs_usage not found" >&2
  exit 1
fi

cleanup() {
  echo
  echo "Stopped."
  echo "Raw log:      ${RAW_LOG}"
  echo "Filtered log: ${FILTERED_LOG}"
}
trap cleanup EXIT

sudo fs_usage -w -f filesys "${PROCESS_NAME}" \
  | tee "${RAW_LOG}" \
  | grep -E --line-buffered -i "${FILTER_REGEX}" \
  | tee "${FILTERED_LOG}"
