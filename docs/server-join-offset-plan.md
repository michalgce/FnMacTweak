# Plan: Static Offsets + Fortnite Server-Connected Trigger

Date: 2026-05-29

## Summary

First build a static IPA/Mach-O scanner and save candidate offsets as
`image_offset`. Runtime work is only for validation during join/warmup. The
"server connected" moment is detected by tailing
`Documents/FortniteGame/Saved/Logs/FortniteGame.log`. The first runtime
iteration writes diagnostic snapshots and does not freeze or stop the game.

## Key Changes

- Add `tools/scan_fortnite_offsets.py`.
  - Input: IPA path.
  - Default output: `out/fortnite-ios-40.41-offset-candidates.json`.
  - Parse Mach-O UUID, `cryptid`, segments, sections, and
    `LC_FUNCTION_STARTS`.
  - Detect ARM64 `ADRP + ADD` string xrefs.
  - Emit candidates for `PacketHandler`, `PendingNetGame`, `NetConnection`,
    `ControlChannel`, `UWorld::SendChallengeControlMessage`, `JoinSession`,
    `ProcessEvent`, `StaticFindObject`, `GEngine`, `GWorld`, `GObjects`, and
    `GNames/FNamePool`.
  - For the main executable, store offsets as `vmaddr - 0x100000000`.

- Add runtime diagnostics as an opt-in module.
  - Files: `src/ServerJoinDiagnostics.h` and `src/ServerJoinDiagnostics.m`.
  - Entrypoint: `FnServerJoinDiagnosticsInstall(void)`.
  - Activation: `SERVER_JOIN_DIAGNOSTICS=1` at build time.
  - Log file: `Documents/FnMacTweak-server-join.log`.
  - Flush after each line.

- Runtime diagnostics log:
  - dyld image inventory, main header, main slide, and EOSSDK header.
  - computed runtime addresses for static candidates.
  - ring buffer of recent socket/EOS events.
  - fishhook wrappers for `connect`, `send`, `sendto`, `recv`, and `recvfrom`.
  - fishhook wrappers for `EOS_Auth_Login`, `EOS_Connect_Login`, and
    `EOS_EResult_ToString`.

- Add focused static data xref tooling.
  - File: `tools/find_macho_data_xrefs.py`.
  - Input: IPA path and one or more main-executable image offsets.
  - Output: JSON xrefs with function image offset, instruction image offset,
    target section, and ADR/ADRP access details.
  - First target: `0x13affac0`, the `BroadcastNetworkFailure` data probe that
    changed between `server_connected_detected` and `post_kick_detected`.

- Add a Fortnite log watchdog.
  - Relative path in Documents:
    `FortniteGame/Saved/Logs/FortniteGame.log`.
  - Primary trigger: `Welcomed by server`.
  - Secondary join signals: `JoinInternetSession`,
    `JoinSessionUrl request complete`, `Contentbeacon RequestConnection`,
    `OldPhase =`, and `MatchStartMissedTime`.
  - Post-failure signals: `ClientWasKicked`, `KickPlayerPakFileViolation`,
    and `NMT_CloseReason`.
  - After the primary trigger, write an immediate snapshot marked
    `server_connected_detected`.
  - Start a 150 ms read-only sampler for the `0x13affac0` broadcast-failure
    data probe after `Welcomed by server`; log changes only.
  - On the first post-failure signal, force a final sample, write
    `post_kick_detected`, then stop the sampler.

## Runtime Snapshot Behavior

- Snapshot v1 does not stop the process.
- After `Welcomed by server`, write:
  - last 200 lines of the Fortnite log.
  - last 200 lines of the diagnostics ring buffer.
  - dyld base/slide and computed runtime addresses.
  - socket fd to peer/port map.
  - latest EOS results and socket errno values.
  - if known later: read-only sanity checks for `GEngine`, `UWorld`, and
    `NetDriver`.
- After kick/freeze-back-to-lobby signals, write a second snapshot marked
  `post_kick_detected`.
- Future freeze behavior remains a separate explicit mode and is not
  implemented in this iteration.

## Test Plan

- Run:

```sh
python3 tools/scan_fortnite_offsets.py \
  /Users/michalwitkowski/Downloads/com.epicgames.FortniteGame_40.41_und3fined.ipa \
  -o out/fortnite-ios-40.41-offset-candidates.json
```

- The JSON should include the main binary UUID, `cryptid: 0`, `__TEXT vmaddr`,
  EOSSDK exports, and known candidates:
  - `0x0d70a10`
  - `0x03697208`
  - `0x036d5470`
  - `0x036d6834`
  - `0x03668a78`
  - `0x036d5b44`
- Normal build without diagnostics should pass.
- Build with `SERVER_JOIN_DIAGNOSTICS=1` should pass.
- Runtime diagnostics log should show slide and computed runtime addresses.
- During join/warmup, the log should contain `server_connected_detected` or
  clearly report that the Fortnite log was not found.
- After kick/failure, the log should contain `post_kick_detected` with recent
  Unreal Engine log lines.

## Assumptions

- Frida is out.
- Static offsets come from the IPA, not from a live process.
- Lobby is not sufficient for validating `UWorld`/`NetDriver`.
- The first runtime iteration writes snapshots instead of freezing.
- If true freezing is needed later, it should be a separate opt-in mode after
  snapshot/flush, not the diagnostics default.

## Iteration 2: Pak/Manifest File Trace

After reproducing `KickPlayerPakFileViolation` even with `GFP_BRRoot`
redownloaded through FnMacAssistant, do not keep cycling content downloads as
the main path. The current priority is observing the runtime file checks around
the exact failure.

- Build the diagnostics dylib with a filtered file trace.
  - Hook `open`, `openat`, `close`, `stat`, `lstat`, `access`, `rename`,
    `unlink`, and `mmap`.
  - Only log paths containing `GFP_BRRoot`, `pakchunk50`, `.udi`,
    `AssetRegistry`, `ManifestArchive`, or `Full.ini`.
  - Keep function probes disabled by default.
- On the next server-join attempt, compare the file trace against the UE log
  timestamps for:
  - `Invalid AssetRegistry in .../GFP_BRRoot/.../pakchunk50-iosclient.pak`
  - `Welcomed by server`
  - `ClientWasKicked`
  - `KickPlayerPakFileViolation`
- Use `tools/verify_install_bundle.py --bundle GFP_BRRoot` before/after the run
  to detect manifest versus installed-file drift.
- Treat missing `.udi` as an observation target, not a conclusion, because
  other installed bundles also omit `.udi` after successful install.
