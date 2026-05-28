#!/usr/bin/env bash
set -euo pipefail

CONTAINER="${1:-/Users/michalwitkowski/Library/Containers/769CB1D2-EC10-4142-A5D6-1354CD879091}"
ROOT="$CONTAINER/Data/Documents"
UE_LOG="$ROOT/FortniteGame/Saved/Logs/FortniteGame.log"
TRACE_LOG="$ROOT/FnMacTweak-trace.log"
JOINFLOW_LOG="$ROOT/FnMacTweak-joinflow.log"
UENET_FLIGHT_LOG="$ROOT/FnMacTweak-uenet-flight.log"
NETWORK_DIR="$ROOT/FnMacTweak-network"

if [[ ! -f "$UE_LOG" ]]; then
  echo "Missing UE log: $UE_LOG" >&2
  exit 1
fi

echo "== Kick =="
rg -n "Welcomed by server|OldPhase =|MatchStartMissedTime|ClientWasKicked|KickPlayerPakFileViolation|NMT_CloseReason" "$UE_LOG" | tail -n 20 || true

echo
echo "== Deferred encrypted paks =="
rg -n "Deferring mount of pak|Successfully mounted deferred pak file|Registered encryption key .*remain pending" "$UE_LOG" | tail -n 80 || true

echo
echo "== Pak/key warnings =="
rg -n "Encryption GUID could not be parsed|LogPakFile: (Warning|Error)|failed|missing|PakFile.*Violation" "$UE_LOG" | tail -n 80 || true

echo
echo "== ClientJoin / matchmaking timeline =="
rg -n "ClientJoin\\(|\\[RequestSession\\]|ObtainTicket|ConnectToMatchmakingService|HandleStatusUpdateMessage|HandlePlayMessage|Find Single Session|QuerySessionEncryptionKey|QueryUserSessionIdTokens|JoinInternetSession|JoinSessionUrl request complete|Contentbeacon RequestConnection|Welcomed by server|ClientWasKicked|KickPlayerPakFileViolation" "$UE_LOG" | tail -n 180 || true

if [[ -f "$TRACE_LOG" ]]; then
  echo
  echo "== FnMacTweak network events =="
  rg -n "network event .*PlayerKicked|network event .*InstallBundleManager|network event .*PatchCheck|network event .*MapLoadingScreenComplete|network event .*Disconnect|network event payload name=.*(PlayerKicked|InstallBundleManager|PatchCheck|Disconnect)" "$TRACE_LOG" | tail -n 120 || true

  echo
  echo "== FnMacTweak network responses =="
  rg -n "network response kind=.*(matchmaking|session|reservation|patch|manifest|content|mcp|fngw|launcher|datarouter|receipt|storekit|marketplace)|network response dumped" "$TRACE_LOG" | tail -n 120 || true

  echo
  echo "== Platform probes near run =="
  rg -n "platform .*HW_|platform .*sysctl|platform .*isProxy|NSBundle appStoreReceiptURL|receipt-mask|StoreKit|MarketplaceKit|SKStorefront|NSLocale" "$TRACE_LOG" | tail -n 120 || true

  echo
  echo "== Content inventory snapshots =="
  rg -n "content inventory reason=|content inventory snapshot dumped" "$TRACE_LOG" | tail -n 40 || true

  echo
  echo "== Missing pak signatures/backups =="
  rg -n "fs .*FAIL.*pakchunk.*\\.(sig|backup)|fs pak sidecar|plugin\\.backup" "$TRACE_LOG" | tail -n 120 || true
fi

if [[ -f "$JOINFLOW_LOG" ]]; then
  echo
  echo "== FnMacTweak join-flow HTTP/WSS =="
  rg -n "http request|http response|websocket" "$JOINFLOW_LOG" | tail -n 160 || true

  echo
  echo "== FnMacTweak join-flow Unreal sockets =="
  rg -n "socket (connect|send|recv|sendto|recvfrom)" "$JOINFLOW_LOG" | tail -n 200 || true
fi

if [[ -f "$UENET_FLIGHT_LOG" ]]; then
  echo
  echo "== FnMacTweak UE net flight snapshots =="
  rg -n "snapshot reason=|snapshot skipped" "$UENET_FLIGHT_LOG" | tail -n 80 || true
fi

if [[ -d "$NETWORK_DIR" ]]; then
  echo
  echo "== Network kick payloads =="
  rg -n "Core\\.PlayerKicked|KickPlayerPakFileViolation|Core\\.Disconnect|PatchCheck\\.PatchCheckComplete|InstallBundleManager" "$NETWORK_DIR" | tail -n 80 || true

  if command -v jq >/dev/null 2>&1; then
    DATAROUTER_GLOB="$NETWORK_DIR/[0-9][0-9][0-9][0-9]-datarouter.ol.epicgames.com.json"

    echo
    echo "== Datarouter suspect-field scan =="
    rg -n -i "cydia|substrate|jail|tamper|dyld|dylib|library|module|receipt|storekit|marketplace|integrity|proxy|debug|hook|inject|frida|devicecheck|attest|risk|cheat|unauthor|violation" $DATAROUTER_GLOB || true

    echo
    echo "== Datarouter event names =="
    jq -r '.Events[]? | .EventName' $DATAROUTER_GLOB 2>/dev/null | sort | uniq -c | sort -nr | head -n 120 || true

    echo
    echo "== Datarouter top-level keys =="
    jq -r '.Events[]? | keys[]' $DATAROUTER_GLOB 2>/dev/null | sort | uniq -c | sort -nr | head -n 160 || true

    echo
    echo "== Datarouter join/auth/install highlights =="
    jq -r '.Events[]?
      | select(.EventName == "ClientJoin"
          or .EventName == "Athena.SessionTokenResult"
          or .EventName == "EOSAuth.ConnectRefreshLoginResult"
          or .EventName == "Core.PlayerLogin"
          or .EventName == "AutoLogin"
          or (.EventName | test("InstallBundleManager|EarlyStartupPatcher|InstallFunnel|IAX|IadCas|DataAssetDirectory")))
      | [
          .EventName,
          (.DateOffset // ""),
          (.GameSessionID // ""),
          (.Result // .Status // .ErrorCode // .Reason // ""),
          (.MarketSource // ""),
          (.InstallStateAtLaunch // .InstallState // ""),
          (.DeviceType // .CPU // ""),
          (.OS // "")
        ] | @tsv' $DATAROUTER_GLOB 2>/dev/null | tail -n 160 || true

    echo
    echo "== Datarouter ClientJoin nodes =="
    jq -r '.Events[]?
      | select(.EventName == "ClientJoin")
      | "ClientJoin " + (.Status // "") + " joinId=" + (.JoinId // "") + " session=" + (.SessionAttributes.SessionId // .GameSessionID // "")
        + "\n"
        + ((.Nodes // {}) | to_entries
          | map("  " + .key + " status=" + (.value.Status // "") + " duration=" + ((.value.Duration // 0) | tostring))
          | join("\n"))' $DATAROUTER_GLOB 2>/dev/null | tail -n 120 || true
  fi

  echo
  echo "== UE net flight recorder files =="
  find "$NETWORK_DIR" -maxdepth 1 -name 'uenet-flight-*.json' -print | sort | tail -n 12 || true

  if command -v jq >/dev/null 2>&1; then
    echo
    echo "== Latest UE net flight packet tail =="
    latest_flight="$(find "$NETWORK_DIR" -maxdepth 1 -name 'uenet-flight-*.json' -print | sort | tail -n 1 || true)"
    if [[ -n "${latest_flight:-}" ]]; then
      echo "$latest_flight"
      jq -r '.packets[-40:][]?
        | [
            (.ageSeconds | tostring),
            (.seq | tostring),
            .op,
            .peer,
            (.result | tostring),
            .hash,
            .hex
          ] | @tsv' "$latest_flight" 2>/dev/null || true
    fi
  fi

  echo
  echo "== Content snapshot files =="
  find "$NETWORK_DIR" -maxdepth 1 -name 'content-snapshot-*.json' -print | sort | tail -n 8 || true

  echo
  echo "== Response dump files =="
  find "$NETWORK_DIR" -maxdepth 1 -name 'response-*' -print | sort | tail -n 20 || true
fi
