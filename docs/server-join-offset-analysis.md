# Fortnite iOS 40.41 Server Join Offset Analysis

Date: 2026-05-29

Related implementation plan:
[`docs/server-join-offset-plan.md`](server-join-offset-plan.md)

Runtime captures:

- [`out/server-join-runtime-capture-2026-05-29.md`](../out/server-join-runtime-capture-2026-05-29.md)
- [`out/server-join-runtime-capture-2026-05-29-data-probe.md`](../out/server-join-runtime-capture-2026-05-29-data-probe.md)
- [`out/server-join-runtime-capture-2026-05-29-live-server.md`](../out/server-join-runtime-capture-2026-05-29-live-server.md)
- [`out/server-join-runtime-capture-2026-05-29-broadcast-path.md`](../out/server-join-runtime-capture-2026-05-29-broadcast-path.md)
- [`out/server-join-runtime-capture-2026-05-29-repeat-attempt-note.md`](../out/server-join-runtime-capture-2026-05-29-repeat-attempt-note.md)
- [`out/server-join-runtime-capture-2026-05-29-kickplayerpak-attempt1.md`](../out/server-join-runtime-capture-2026-05-29-kickplayerpak-attempt1.md)
- [`out/server-join-runtime-capture-2026-05-29-bss-window-kickplayerpak.md`](../out/server-join-runtime-capture-2026-05-29-bss-window-kickplayerpak.md)
- [`out/broadcast-bss-window-analysis-2026-05-29.md`](../out/broadcast-bss-window-analysis-2026-05-29.md)
- [`out/fortnite-ios-40.41-static-context-summary.md`](../out/fortnite-ios-40.41-static-context-summary.md)
- [`out/server-join-runtime-capture-2026-05-29-filetrace-kickplayerpak-ondemand-missing.md`](../out/server-join-runtime-capture-2026-05-29-filetrace-kickplayerpak-ondemand-missing.md)

This note captures the current reverse-engineering plan and first findings for
Fortnite iOS 40.41 running on Apple Silicon macOS as a Mach-O arm64 executable.
It is meant as a continuation point for later offset analysis.

## Goal

Find the iOS/macOS Mach-O equivalents of the useful Fortnite/Unreal offsets
commonly published for Windows builds, but focus first on the server-join
problem rather than a full gameplay/ESP-style offset set.

For the server-join/warmup issue, the first useful targets are:

- Unreal core globals and entry points:
  - `GEngine`
  - `UWorld` / `GWorld`
  - `GObjects`
  - `GNames` / `FNamePool`
  - `StaticFindObject`
  - `StaticLoadObject`
  - `ProcessEvent`
- Network/join path:
  - `NetDriver`
  - `NetConnection`
  - `PacketHandler`
  - `PendingNetGame`
  - `ControlChannel`
  - `UWorld::SendChallengeControlMessage`
  - EOS login/connect/session APIs

The Windows `offsets.json` should be treated as a list of names and concepts,
not as a source of numeric values. The iOS arm64 Mach-O build must be mapped
from scratch.

Reference format inspected:

```json
{
  "offsets": {
    "UWorld": "0x...",
    "GEngine": "0x...",
    "GObjects": "0x...",
    "GNames": "0x...",
    "StaticFindObject": "0x...",
    "StaticLoadObject": "0x...",
    "ProcessEvent": "0x..."
  }
}
```

## Input IPA

Original IPA:

```text
/Users/michalwitkowski/Downloads/com.epicgames.FortniteGame_40.41_und3fined.ipa
```

Patched IPA created earlier:

```text
/Users/michalwitkowski/Downloads/com.epicgames.FortniteGame_40.41_und3fined_patched.ipa
```

Primary executable inside the IPA:

```text
Payload/FortniteClient-IOS-Shipping.app/FortniteClient-IOS-Shipping
```

Frameworks of interest:

```text
Payload/FortniteClient-IOS-Shipping.app/Frameworks/EOSSDK.framework/EOSSDK
Payload/FortniteClient-IOS-Shipping.app/Frameworks/MarketplaceKitWrapper.framework/MarketplaceKitWrapper
```

## Mach-O Facts

Extracted main binary:

```text
/private/tmp/fn-offsets/FortniteClient-IOS-Shipping
```

Observed facts:

```text
file: Mach-O 64-bit executable arm64
size: about 325 MB
PIE: yes
LC_UUID: 933CF069-FE48-3F86-8A57-833BB43727AB
LC_ENCRYPTION_INFO_64 cryptid: 0
```

Important segment layout:

```text
__TEXT vmaddr  = 0x100000000
__TEXT fileoff = 0
__text addr    = 0x100004000
__text offset  = 0x4000
```

This means the main executable offsets should be stored as:

```text
image_offset = vmaddr - 0x100000000
runtime_addr = main_image_header + image_offset
```

Do not store raw file offsets as the final JSON values unless the field is
explicitly named as a file offset.

## ASLR / Slide

For the main executable:

```c
#include <mach-o/dyld.h>

uintptr_t main_header = (uintptr_t)_dyld_get_image_header(0);
intptr_t slide = _dyld_get_image_vmaddr_slide(0);

uintptr_t runtime_addr = main_header + image_offset;
```

Equivalent relationship for this binary:

```text
slide = main_header - 0x100000000
runtime_addr = 0x100000000 + slide + image_offset
runtime_addr = main_header + image_offset
```

For `EOSSDK.framework/EOSSDK`, `__TEXT vmaddr` is `0x0`, so use that image's
own dyld header:

```text
runtime_addr = eossdk_header + eossdk_offset
```

## Current Static Findings

A simple Mach-O parser plus ARM64 `ADRP + ADD` string xref scan found useful
candidate functions in the main executable. Offsets below are image offsets
relative to `0x100000000`.

```text
PacketHandler processing                 0x0d70a10
Stateless Handshake / NetDriver          0x03697208
PendingNetDriver init failure path       0x036d5470
UPendingNetGame::SetEncryptionKey        0x036d6834
UWorld::SendChallengeControlMessage      0x03668a78
NetConnection::Close / NMT_Failure       0x036d5b44
JoinSessionImpl candidate                0x044b0570
JoinSessionImpl candidate                0x05ce2ff4
```

Strings used as anchors:

```text
Packet failed PacketHandler processing.
Stateless Handshake: NetDriverDefinition
UPendingNetGame::SetEncryptionKey: NetDriver is null.
Error initializing the pending net driver.
UWorld::SendChallengeControlMessage: encryption failure
NetConnection::Close() [%ls] [%ls] [%ls] from NMT_Failure
JoinSessionImpl
```

These are not final semantic labels yet. They are high-confidence regions for
the server-join path and should be validated with focused runtime logging or
deeper static disassembly.

## Broadcast Failure Follow-Up

The current highest-priority data probe is:

```text
BroadcastNetworkFailure bss delegate      0x13affac0
```

Runtime observations from the broadcast-path capture:

```text
server_connected_detected value64 = 0x0
post_kick_detected        value64 = 0x41706109dde6b8b7
```

Static xref scan:

```text
tool: tools/find_macho_data_xrefs.py
output: out/fortnite-ios-40.41-data-xrefs-0x13affac0.json
target section: __DATA,__bss
xref count: 1
```

The single static xref is a read inside `NetworkFailure log path`:

```text
function image_offset     0x038f56e0
ADRP instruction          0x038f570c
load instruction          0x038f5710
access                    load x1, [x24+0xac0], width=8
target                    0x13affac0
```

This means `0x13affac0` is not currently proven as the source of the kick. It is
proven as state read by the network-failure reporting path after the bad close.
The next runtime pass samples this slot every 150 ms from `Welcomed by server`
until the first kick signal, logging only changes plus forced start/stop values.

## Repeat Attempts In One Process

On 2026-05-29, a single game process produced two join attempts:

```text
Attempt 1: 18.157.5.15:9054    -> ClientWasKicked: No reservation in game.
Attempt 2: 35.198.93.248:9028  -> KickPlayerPakFileViolation
```

The second attempt is the useful failure case. Diagnostics are now updated to
create fresh `attempt_N` snapshots for every new `Welcomed by server` after a
previous kick, instead of snapping only once per process.

## EOSSDK Findings

Extracted EOSSDK:

```text
/private/tmp/fn-offsets/EOSSDK
```

Observed facts:

```text
file: Mach-O 64-bit dynamically linked shared library arm64
LC_UUID: 8E5297DA-EFCC-3B92-AB3D-0C279ADA0434
__TEXT vmaddr: 0x0
```

Useful exported function offsets:

```text
EOS_Auth_Login          0x06fc6bc
EOS_Connect_Login       0x06fce1c
EOS_EResult_ToString    0x06320b0
```

These are good first runtime hooks/log points because they are exported by
EOSSDK and do not require discovering hidden Unreal symbols first.

## Static vs Installed Container vs Runtime

Recommended source order:

1. Static IPA / extracted Mach-O
   - Best source for stable image offsets.
   - Not affected by ASLR.
   - Works because `cryptid` is 0.
   - Best for building the first `offsets-ios.json`.

2. Installed app container
   - Useful for logs, saved data, config, and checking whether the installed
     executable differs from the IPA.
   - Not the best primary source for offsets unless the installed binary was
     modified by the installer/resigner.

3. Running process
   - Needed for validation, live pointers, and state-dependent structures.
   - Not ideal as the first source of truth because ASLR and timing/state make
     it more fragile.
   - Frida is out for this project, so runtime work should happen through the
     injected tweak itself or through available Apple tooling if attach is
     permitted.

## Lobby vs Warmup State

Important observation: launching the game into lobby may not initialize or
populate every object needed for the failing server-join path.

Expected behavior:

- Lobby may have a valid engine and game instance but not the same active game
  world state as a match.
- Some network objects may only appear while matchmaking/joining:
  - pending net game
  - active net driver
  - control channel
  - packet handler/encryption handler
  - challenge/encryption control messages
- The warmup transition is likely the first moment where the failing path is
  fully exercised.

Conclusion:

- Static offsets can and should be found without running the process.
- Runtime execution is still needed to confirm which candidates are hit during
  the failing join/warmup flow.
- The runtime instrumentation should be event-driven and log only when the game
  reaches matchmaking/join/warmup, otherwise lobby logs may be misleading.

## Recommended Runtime Instrumentation Without Frida

Use the existing injected tweak as the runtime logger.

First pass hooks/logs:

- dyld image inventory:
  - image name
  - header
  - slide
  - UUID when available
- main executable base:
  - `main_header`
  - computed `runtime_addr` for static candidates above
- network libc calls via fishhook:
  - `connect`
  - `send`
  - `sendto`
  - `recv`
  - `recvfrom`
- EOSSDK exported calls:
  - `EOS_Auth_Login`
  - `EOS_Connect_Login`
  - `EOS_EResult_ToString` for result decoding if practical
- Unreal join-path candidate functions:
  - start with non-invasive logging only if call sites are safe to wrap
  - avoid patching behavior until candidate identity is confirmed

Log destination should be a file in the app Documents container, following the
existing project convention:

```text
FnMacTweak-*.log
```

## Runtime Capture Notes

The first diagnostics build confirmed that the log trigger is usable. The tweak
detected `Welcomed by server`, wrote `server_connected_detected`, then later
detected `KickPlayerPakFileViolation` / `NMT_CloseReason` and wrote
`post_kick_detected`.

The second diagnostics build added read-only probes for data references near the
static network candidates. In that run:

```text
main_header = 0x102ef0000
main_slide  = 0x2ef0000
server      = 18.156.244.12:9064
primary     = Welcomed by server
failure     = KickPlayerPakFileViolation
```

The probed data references were stable between `server_connected_detected` and
`post_kick_detected`. That makes them weak candidates for live `UWorld`,
`GEngine`, `NetDriver`, or `NetConnection` object pointers. They are still
useful as static context, but the next offset iteration should prioritize
stronger Unreal global patterns and call/data-flow around `StaticFindObject`,
`GUObjectArray`, `FNamePool`, and the confirmed network-path functions.

The later live-server run reached active Battle Royale gameplay before the kick.
It confirmed a more precise network failure:

```text
NMT_CloseReason: (Server Disconnect Reasons) 18.157.0.69:9048
 - ControlChannelClose
UNetConnection::SendCloseReason:
 - Result=ControlChannelClose, ErrorContext="ControlChannelClose"
```

This makes `ControlChannelClose`, `UChannel::CleanUp`,
`UNetConnection::SendCloseReason`, and `BroadcastNetworkFailure` the next
highest-value static anchors.

The static close-path pass resolved these immediate candidates:

```text
UChannel::CleanUp close ch0             0x00c97344
UChannel::ReceivedSequencedBunch close  0x00c975a0
UNetConnection::SendCloseReason         0x036647f8
PlayerController channel close context  0x038ef8f8
```

These have been added to the diagnostics dylib for runtime address logging in
the next installed build.

## Static Context Pass

Added `tools/analyze_fortnite_static_context.py`, which reads the candidate JSON
and emits static call/data context for every unique candidate function. It
decodes direct `BL` calls plus local ARM64 `ADR` / `ADRP+ADD` /
`ADRP+LDR/STR` data references.

Expanded anchors found low-confidence contextual candidates for:

```text
FName length guard A              0x006e89a4
FName length guard B              0x006e8b0c
FNameTokenStore::ResolveToken     0x031ddcfc
FUObjectHashTables compaction     0x007b8e80
ProcessEventListeners stat        0x014d6310
ProcessEventQueue main            0x06dfa2ec
ProcessEventQueue get next        0x06dfa680
ProcessEventQueue pop current     0x06dfa884
UObjectArray string context       0x0a4838e4
```

These are not yet final `GNames/FNamePool`, `GObjects`, or
`UObject::ProcessEvent` offsets. They are landmarks for the next pass and have
been added to the diagnostics dylib as runtime-address lines and read-only data
probes.

## Next Static Work

Build a reusable local script, probably under `tools/`, that:

1. Extracts the target Mach-O from the IPA.
2. Parses Mach-O load commands:
   - segments
   - sections
   - `LC_FUNCTION_STARTS`
   - UUID
   - encryption info
3. Finds string anchors.
4. Finds ARM64 xrefs to those strings.
5. Maps xrefs to nearest function starts.
6. Emits a JSON report with:
   - image UUID
   - segment base
   - labels
   - candidate image offsets
   - confidence/source string

Initial anchor groups:

```text
PacketHandler
Stateless Handshake
NetDriver
NetConnection
PendingNetGame
ControlChannel
JoinSession
EOS_Connect
EOS_Auth
UWorld::SendChallengeControlMessage
ProcessEvent
StaticFindObject
StaticLoadObject
GEngine
GWorld
GUObjectArray
FNamePool
```

## Notes / Pitfalls

- `llvm-objdump --start-address/--stop-address` behaved poorly in one attempt
  and started dumping far more than the requested range. Prefer the custom
  parser for bulk discovery, or use a safer disassembly tool later.
- Do not assume Windows offsets or struct layouts match this iOS build.
- Do not trust lobby-only runtime state for the warmup join issue.
- Prefer image offsets over runtime addresses in saved reports.
- Always pair runtime logs with the image UUID and slide.

## Close-Path Runtime Validation

The rebuilt diagnostics dylib was installed and produced a fresh server run.
Report:

- `out/server-join-runtime-capture-2026-05-29-close-path.md`

This run validated the newly added close-path landmarks under ASLR:

```text
main header                              0x1000cc000
main slide                               0x000cc000
UChannel::CleanUp close ch0              0x00c97344 -> 0x100d63344
UChannel::ReceivedSequencedBunch close   0x00c975a0 -> 0x100d635a0
UChannel::Close send close bunch         0x034f2eec -> next runtime run
UNetConnection::SendCloseReason          0x036647f8 -> 0x1037307f8
NMT_CloseReason handler                  0x03664d1c -> next runtime run
NetConnection::Close / NMT_Failure       0x036d5b44 -> 0x1037a1b44
PlayerController channel close context   0x038ef8f8 -> 0x1039bb8f8
BroadcastNetworkFailure main             0x038f4940 -> next runtime run
NetworkFailure log path                  0x038f56e0 -> next runtime run
```

The runtime sequence was:

```text
JoinInternetSession -> HTTP 204
Welcomed by server
Setup -> Warmup
ClientWasKicked
KickPlayerPakFileViolation
NMT_CloseReason
ControlChannelClose
UChannel::ReceivedSequencedBunch
UChannel::CleanUp
UNetConnection::Close
UNetConnection::SendCloseReason
BroadcastNetworkFailure
```

The Fortnite log includes concrete runtime object names in the close path:

```text
GameNetDriver
IpNetDriver_2147482644
IpConnection_2147482644
Athena_PlayerController_C_2147482646
```

Next work should focus on resolving live `UNetConnection`, `GameNetDriver`,
and `PlayerController` pointers read-only around the channel-0 close path.

After widening the static string-xref matcher to whole C-string bounds, the
scanner also recovered:

```text
UChannel::Close send close bunch         0x034f2eec
NMT_CloseReason handler                  0x03664d1c
BroadcastNetworkFailure main             0x038f4940
NetworkFailure log path                  0x038f56e0
```

These were added to runtime diagnostics for the next dylib build.

## Broadcast Failure Runtime Validation

Report:

- `out/server-join-runtime-capture-2026-05-29-broadcast-path.md`

The next installed dylib validated the expanded close/failure path:

```text
main header                              0x1000a8000
main slide                               0x000a8000
UChannel::Close send close bunch         0x034f2eec -> 0x10359aeec
NMT_CloseReason handler                  0x03664d1c -> 0x10370cd1c
BroadcastNetworkFailure main             0x038f4940 -> 0x10399c940
NetworkFailure log path                  0x038f56e0 -> 0x10399d6e0
```

This run also separated normal beacon channel closes from the bad game-server
close:

```text
BeaconNetDriver / IpConnection_2147482646 / FortContentBeaconClientV2
BeaconNetDriver / IpConnection_2147482645 / FortPartyBeaconClient
GameNetDriver   / IpConnection_2147482644 / Athena_PlayerController_C_2147482646
```

New interesting probe:

```text
BroadcastNetworkFailure bss delegate 0x13affac0
server_connected_detected = 0x0
post_kick_detected        = 0x41706109dde6b8b7
```

This `0x13affac0` probe is the highest-priority next runtime/static target.

## KickPlayerPak Attempt 1

Report:

- `out/server-join-runtime-capture-2026-05-29-kickplayerpak-attempt1.md`

The repeated-attempt diagnostics build captured the target failure:

```text
server: 18.157.4.156:9055
Welcomed by server: 11:08:43.866
Setup -> Warmup: 11:08:50.565
MatchStartMissedTime: 11:08:51.641
ClientWasKicked: 11:09:26.591
KickPlayerPakFileViolation: 11:09:26.594
NMT_CloseReason: 11:09:26.683
```

Probe delta between `server_connected_detected_attempt_1` and
`post_kick_detected_attempt_1`:

```text
0x13affac0 BroadcastNetworkFailure bss delegate
  server_connected: 0x0
  kick boundary:    0x4170615df0b5f122

0x13ce3b78 ProcessEventQueue common
  server_connected: 0x2eaa
  post_kick:        0x3a02
```

`0x13affac0` is now confirmed as a stateful failure-window probe. The next
priority is identifying writers or sampling a nearby BSS range before the kick.

## Broadcast BSS Window

Static range scan:

```text
window: 0x13aff800..0x13b00000
output: out/fortnite-ios-40.41-data-xrefs-0x13aff800-0x13b00000.json
xrefs: 327 total, 37 stores
```

There is still no direct static store to `0x13affac0`, but nearby byte/word
stores exist around `0x13affaca`, `0x13affacb`, `0x13affacc`,
`0x13affad8`, `0x13affae8`, `0x13affaf4`, `0x13affaf8`, and
`0x13affb0c`.

Diagnostics now sample 256 qwords from this window every 150 ms during the
server-connected attempt. The next capture should show whether a nearby field
changes before the final `0x13affac0` value appears.

## BSS Window Runtime Result

The BSS window sampler captured a `KickPlayerPakFileViolation` run:

```text
server: 18.156.219.241:9038
Welcomed by server: 11:23:32.319
Setup -> Warmup: 11:23:38.789
MatchStartMissedTime: 11:23:41.661
ClientWasKicked: 11:24:11.873
KickPlayerPakFileViolation: 11:24:11.877
```

Only three offsets changed during sampler ticks:

```text
0x13affb30  changed continuously
0x13affcf0  changed continuously
0x13affac0  changed once at the kick boundary
```

The changed values decode as doubles. `0x13affac0` is likely a timestamp-like
failure state:

```text
0x13affac0  0x0 -> 0x41706195449789bb = 17176916.286997
```

Static writers exist for the continuously changing fields:

```text
0x13affb30 writer fn 0x00f2ad1c
0x13affcf0 writer fn 0x00f2e2c8
```

## BSS Writer Static Follow-up

Follow-up report:

```text
out/bss-window-writer-static-analysis-2026-05-29.md
```

The data-xref scanner now uses `adrp_lookahead=48` with simple register
clobber tracking. That supersedes the earlier "no direct store to
0x13affac0" note.

Confirmed exact xrefs for `0x13affac0`:

```text
0x038f5710  load  0x13affac0
0x038f578c  store 0x13affac0
```

Disassembly shows `0x038f56e0` is a throttled `NetworkFailure: %ls, Error:
'%ls'` log/delegate path. It calls the shared time helper, compares `now -
last_time` against a throttle field, logs the failure, then writes current time
back to `0x13affac0`.

Conclusion:

```text
0x13affac0 is a NetworkFailure/BroadcastNetworkFailure timestamp throttle.
0x13affb30 and 0x13affcf0 are tick/stat timing fields.
These fields are useful markers, not UWorld/NetDriver/root-cause offsets.
```

Next static priority: map callers and argument flow into `0x038f56e0` and
`0x038f4940`, then correlate the callsites with `KickPlayerPakFileViolation`,
`NMT_CloseReason`, `ControlChannelClose`, and `UNetConnection::SendCloseReason`.

## Close/Failure Caller Map

Follow-up report:

```text
out/close-failure-callers-static-analysis-2026-05-29.md
```

New tool:

```text
tools/find_macho_callers.py
```

Direct caller scan results:

```text
0x036647f8  UNetConnection::SendCloseReason        callers: 9
0x03664d1c  NMT_CloseReason handler/log path       callers: 1
0x038f4940  UEngine::BroadcastNetworkFailure main  callers: 6
0x036d5b44  NetConnection::Close candidate         callers: 0
0x038f56e0  NetworkFailure log/delegate path       callers: 0 direct BL
```

Best current close/failure chain:

```text
0x034f4270  UControlChannel::ReceivedBunch control message handler
0x03664d1c  NMT_CloseReason handler/log path
0x036647f8  UNetConnection::SendCloseReason
0x038f4940  UEngine::BroadcastNetworkFailure main
0x038f56e0  NetworkFailure log/delegate timestamp/log path
```

`0x034f4270` is now high-priority because it directly calls the
`NMT_CloseReason` handler and has `UControlChannel::ReceivedBunch` strings for
failed control-channel message handling and `NetConnection::Close()`.

Runtime diagnostics candidate inventory was updated to log ASLR-adjusted
addresses for:

```text
0x034f4270  UControlChannel::ReceivedBunch close reason caller
0x0360bd0c  BroadcastNetworkFailure caller net driver
0x036641cc  BroadcastNetworkFailure caller version mismatch
0x03667734  BroadcastNetworkFailure caller close path
```

## Close Chain Runtime Capture

Follow-up report:

```text
out/server-join-runtime-capture-2026-05-29-close-chain-kickplayerpak.md
```

Archived logs:

```text
out/runtime-logs/2026-05-29-close-chain-kickplayerpak/FnMacTweak-server-join.log
out/runtime-logs/2026-05-29-close-chain-kickplayerpak/FortniteGame.log
```

This run reached warmup and stayed on the server for about 43 seconds after
`Welcomed by server`.

Timeline:

```text
11:52:21.509  Welcomed by server
11:52:28.089  Setup -> Warmup
11:52:29.685  MatchStartMissedTime: 0
11:53:04.721  ClientWasKicked
11:53:04.726  KickPlayerPakFileViolation
11:53:04.787  NMT_CloseReason / ControlChannelClose
11:53:04.788  BroadcastNetworkFailure / NetworkFailure
```

The live log confirms the exact downstream chain:

```text
KickPlayerPakFileViolation
AFortPlayerController Disconnecting: DevReason - Kicked
NMT_CloseReason
ControlChannelClose
UNetConnection::Close
UNetConnection::SendCloseReason
UChannel::Close send close bunch
UEngine::BroadcastNetworkFailure
NetworkFailure
```

Next priority is upstream of `NMT_CloseReason`: locate where
`KickPlayerPakFileViolation` is produced/mapped before the close path consumes
it.

## Function Probe Diagnostics Build

Built a new diagnostics dylib:

```text
packages/FnMacTweak.dylib
```

The build is `arm64/arm64e` and remains read-only: no freeze, no mutation, no
packet changes. It installs `MSHookFunction` probes only when
`SERVER_JOIN_DIAGNOSTICS=1` is compiled in.

Probe targets:

```text
0x034f4270  UControlChannel::ReceivedBunch close reason caller
0x03664d1c  NMT_CloseReason handler
0x036647f8  UNetConnection::SendCloseReason
0x038f4940  UEngine::BroadcastNetworkFailure
```

Expected diagnostic lines:

```text
function_probe installed ...
function_probe hit ...
function_probe arg ...
function_probe backtrace ...
function_probe frame ...
```

On the next kick, these probes should show the first x-register arguments,
LR/caller region, and a short backtrace for the close/failure path. The safest
next read is the `function_probe hit` around `NMT_CloseReason`; if one of the
first arguments previews as `KickPlayerPakFileViolation` or a related FString,
we have the direct object/string path to walk backwards.

## Function Probe No-Hit And Pak Integrity Pivot

Follow-up report:

```text
out/server-join-runtime-capture-2026-05-29-function-probe-nohit-kickplayerpak.md
```

The function-probe runtime reached the server and reproduced the kick, but no
`function_probe hit` lines were produced. `MSHookFunction` reported
`original=0x0` for the raw main-image targets, so this hook strategy is disabled
by default for later diagnostics builds.

Repeated local signal across archived kick runs:

```text
Invalid AssetRegistry in the pak ../../../FortniteGame/PersistentDownloadDir/InstalledBundles/GFP_BRRoot/fortnitegame/content/paks/pakchunk50-iosclient.pak
```

This warning appears before `KickPlayerPakFileViolation` in every archived run
checked so far. It is not proof by itself, but it is the strongest local content
integrity lead.

New static offsets added to runtime inventory:

```text
0x1cf3cd8  Invalid AssetRegistry in pak logger
0x1cf3840  Invalid AssetRegistry in pak caller A
0x1cfba0c  Invalid AssetRegistry in pak caller B
0x00801420  IoStore container signature error
0x008018f4  IoStore container signature caller A
0x0080dec0  IoStore container signature caller B
0x02b580a8  Pak chunk signature error
0x02b6a648  Pak chunk signature caller
0x02b59a28  Pak signing mismatch A
0x02b6bcc0  Pak signing mismatch A caller
0x02b6109c  Pak signing mismatch B
0x02b5ac14  Pak hash mismatch
0x0080f79c  Pak hash mismatch caller A
0x0081020c  Pak hash mismatch caller B
0x00810a48  Pak hash mismatch caller C
0x00810f3c  Pak hash mismatch caller D
```

## Base Paks Copy Test

Follow-up report:

```text
out/server-join-runtime-capture-2026-05-29-base-paks-copy-kickplayerpak.md
```

Friend hint tested: copy these IPA payload files into the container's
`Documents/FortniteGame/Content/Paks`:

```text
global.utoc
pakchunkearly-iosclient.pak
pakchunkearly-iosclient.ucas
pakchunkearly-iosclient.utoc
```

Result: the files mounted from `../../../FortniteGame/Content/Paks`, and the
game also mounted base IPA chunks from that logical path. The server join still
ended with `KickPlayerPakFileViolation`.

Important timeline:

```text
12:29:32.923  Invalid AssetRegistry in GFP_BRRoot/pakchunk50-iosclient.pak
12:29:52.453  Welcomed by server
12:30:32.498  ClientWasKicked
12:30:32.502  KickPlayerPakFileViolation
12:30:32.564  NMT_CloseReason from 18.157.14.98:9040
```

Current suspect bundle:

```text
PersistentDownloadDir/InstalledBundles/GFP_BRRoot/fortnitegame/content/paks/
pakchunk50-iosclient.pak   71631267 bytes
pakchunk50-iosclient.utoc  2320218 bytes
pakchunk50-iosclient.ucas  248305360 bytes
```

`pakchunk50` was not found in the IPA file list, so this looks like downloaded
or persistent install-bundle content. `ChunkDownload/GFP_BRRoot` is empty, and
`InstalledBundles/ManifestArchive.journal` still marks `GFP_BRRoot` as installed
from `HG9Txjx4c_AY-e5iUUKhdj190pxigA.manifest`.

Copying the base files was still useful, but the next practical lead is to
archive and force a clean redownload of `GFP_BRRoot`, not to chase
`GEngine/UWorld` yet.

## FnMacAssistant Redownload Test

Follow-up report:

```text
out/server-join-runtime-capture-2026-05-29-fnmacassistant-redownload-kickplayerpak.md
```

After `GFP_BRRoot` was restored/downloaded through FnMacAssistant, the file set
was present and matched the previous hashes:

```text
pakchunk50-iosclient.pak   71631267 bytes
pakchunk50-iosclient.utoc  2320218 bytes
pakchunk50-iosclient.ucas  248305360 bytes

a494b0b70ac20a7147fe2f5e258ffeea79b97f3dec7a58e8a30ab50c59ff42c4  pak
9814252ba216c2ca9f86b9041a00622423f27de9977f64de0ede34a162d52671  utoc
50bba929afc7872a2147100cf34ae4ac092761e30e30bf45fb2cd3f8453f02f1  ucas
```

The kick still reproduced:

```text
12:43:37.239  Invalid AssetRegistry in GFP_BRRoot/pakchunk50-iosclient.pak
12:43:52.422  Welcomed by server
12:44:35.301  ClientWasKicked
12:44:35.305  KickPlayerPakFileViolation
12:44:35.363  NMT_CloseReason from 18.156.219.241:9067
```

This weakens the idea that `GFP_BRRoot` was simply incomplete or stale. The more
useful next line of investigation is the install-bundle manifest/journal state
and runtime bundle registration versus the mounted file set.

## File Trace Instrumentation

The runtime dylib now includes a narrow file-access trace for the suspected
install-bundle path. It hooks `open`, `openat`, `stat`, `lstat`, `access`,
`rename`, `unlink`, and `mmap`, and only logs paths containing:

```text
GFP_BRRoot
pakchunk50
.udi
AssetRegistry
ManifestArchive
Full.ini
```

The goal is to capture what the game actually reads or maps immediately before:

```text
Invalid AssetRegistry in .../GFP_BRRoot/.../pakchunk50-iosclient.pak
KickPlayerPakFileViolation
```

This should answer whether the failure is caused by:

- a missing sidecar path such as `.udi`;
- stale manifest/journal state;
- a mount/read order problem;
- an internal AssetRegistry validation path that never gets a valid read;
- or a later server-side integrity comparison unrelated to the local bytes.

The helper `tools/verify_install_bundle.py` compares `Full.ini` direct-file
entries with files under `PersistentDownloadDir/InstalledBundles` and
`PersistentDownloadDir/ChunkDownload`.

Current `GFP_BRRoot` verifier result after FnMacAssistant redownload:

```text
installed_ok: 4
missing: 1

missing:
fortnitegame/content/paks/pakchunk50-iosclient.pak.udi
```

The `.udi` absence also appears on other installed bundles, so treat it as a
lead to observe in runtime logs rather than a proven root cause.

## Downloading / EnvironmentDetection Stall

One run with the first file-trace build reached the UI "Downloading" state but
the log did not show active content download work. The relevant UE log lines
were:

```text
LogOnlineDependencies: Event=[dependencies_initialized]:Waiting dependencies=[RuntimeConfig,EnvironmentDetection]
LogOnlineDependencies: Event=[dependency_resolved]:Resolved dependency=[RuntimeConfig], Waiting dependencies=[EnvironmentDetection]
LogFortniteEarlyStartupPatcher: Received Total DownloadSize of 0
LogBackgroundHttpManager: Found 0 temp download files.
LogOnlineDependencies: Event=[wait_timer_update]:Waiting dependencies=[EnvironmentDetection]
```

The diagnostics log also showed hundreds of `file event=close` lines from the
new file-trace hook. That hook is now removed from the runtime dylib because
`close` can be reached by the diagnostics logger itself and can create noisy or
reentrant logging around reused file descriptors.

Archived logs:

```text
out/runtime-logs/2026-05-29-downloading-environment-detection-stall/
```

The rebuilt dylib keeps `open`, `openat`, `stat`, `lstat`, `access`, `rename`,
`unlink`, and `mmap` tracing, but no longer hooks `close`.

## Reapplied IPA Base Paks

On 2026-05-29, the IPA base-pak copy hint was applied again to the active
container:

```text
Documents/FortniteGame/Content/Paks/global.utoc
Documents/FortniteGame/Content/Paks/pakchunkearly-iosclient.pak
Documents/FortniteGame/Content/Paks/pakchunkearly-iosclient.ucas
Documents/FortniteGame/Content/Paks/pakchunkearly-iosclient.utoc
```

Source paths inside the IPA:

```text
Payload/FortniteClient-IOS-Shipping.app/cookeddata/fortnitegame/content/paks/global.utoc
Payload/FortniteClient-IOS-Shipping.app/cookeddata/fortnitegame/content/paks/pakchunkearly-iosclient.pak
Payload/FortniteClient-IOS-Shipping.app/cookeddata/fortnitegame/content/paks/pakchunkearly-iosclient.ucas
Payload/FortniteClient-IOS-Shipping.app/cookeddata/fortnitegame/content/paks/pakchunkearly-iosclient.utoc
```

Hashes in the container match the freshly extracted IPA copies:

```text
e1e16f54bae4e13708b723efb0dfe71620f21d5cdfd502b39a4df35a2fc56fdd  global.utoc
7d88135498ffd7f9066c05cf22e978d16b769920d32c6d19b9c9aac47aeca1b6  pakchunkearly-iosclient.pak
c706d898ba2fc3604cfeaaefd72b28fcd071ae57082af18bb1a8ba72e13c594d  pakchunkearly-iosclient.ucas
f753034047368697478697894c83fc111d5fbf51f9891c2db566c02a3336ead7  pakchunkearly-iosclient.utoc
```

## File Trace KickPlayerPak / Missing On-Demand Bundles

Follow-up report:

```text
out/server-join-runtime-capture-2026-05-29-filetrace-kickplayerpak-ondemand-missing.md
```

Archived logs:

```text
out/runtime-logs/2026-05-29-filetrace-kickplayerpak-ondemand-missing/
```

The no-`close` file-trace dylib reached the server, entered warmup, and then
reproduced `KickPlayerPakFileViolation`:

```text
13:05:19.931  Invalid AssetRegistry in GFP_BRRoot/pakchunk50-iosclient.pak
13:05:48.239  Welcomed by server
13:05:55.632  Setup -> Warmup
13:05:57.678  MatchStartMissedTime: 0
13:06:31.124  ClientWasKicked
13:06:31.127  KickPlayerPakFileViolation
13:06:31.186  NMT_CloseReason from 18.156.239.89:9076
```

New important observation: `GFP_BRRoot` main files were present and stat calls
succeeded, but the runtime checked missing optional/on-demand Battle Royale
bundles immediately around the kick window:

```text
GFP_BRRootOptional
FortniteBROnDemand
FortniteBROnDemandOptional
```

Verifier status:

```text
GFP_BRRoot              installed_ok=4, missing=1 (.pak.udi)
GFP_BRRootOptional      missing=4
FortniteBROnDemand      missing=43
FortniteBROnDemandOptional missing=104
```

Most relevant missing files:

```text
pakchunk50optional-iosclient.{pak,utoc,ucas}
pakchunk50ondemand-iosclient.{pak,utoc,ucas}
pakchunk50ondemandoptional-iosclient.{pak,utoc,ucas}
tagplaceholder_gfp_brrootoptional.txt
```

Current priority:

```text
Install/download GFP_BRRootOptional, FortniteBROnDemand, and
FortniteBROnDemandOptional through FnMacAssistant's game mode/game assets path,
then rerun the same join test and verifier.
```

This is now a stronger lead than chasing `GEngine/UWorld` for the immediate
server-kick problem. The offsets work remains useful after the content state is
known-good, because then runtime `UWorld`, `NetDriver`, and validation data can
be read against a stable install state.

## Socket Backtrace Call Graph Follow-Up

New static report tool:

```text
tools/analyze_socket_backtrace_callgraph.py
```

Default command:

```text
python3 tools/analyze_socket_backtrace_callgraph.py \
  /Users/michalwitkowski/Downloads/com.epicgames.FortniteGame_40.41_und3fined_patched.ipa
```

Outputs:

```text
out/socket-backtrace-callgraph-40.41.json
out/socket-backtrace-callgraph-40.41.md
```

The report maps the `socket_payload_bt` runtime frames from the `seq=5492`
kick attempt back to static function starts and scans direct callers, direct
callees, and nearby strings.

Important mapped frames:

```text
0x42ed3dc -> 0x42ed290  STAT_IpConnection_SendToSocket
0x3666318 -> 0x366610c  UNetConnection::FlushNet
0x0d73b98 -> 0x0d734b8  UNetConnection::Tick
0x0d7ab28 -> 0x0d7aa44  NetDriver TickFlush / NetworkOutgoing
0x0d399e4 -> 0x0d38e30  WorldTickMisc / NetworkIncoming
0x0cd2d54 -> 0x0cd2aec  EngineTickMisc / GameEngineTick
0x081c19c -> 0x081bd30  IOSAppDelegate MainAppThread setup
```

Interpretation:

```text
The socket backtrace identifies the normal UE network flush/send pipeline.
It does not directly identify a pak/content validation function. The packet
bytes captured at sendto are already after the UE packet handler/encryption
boundary, so the next useful runtime logger should move earlier to UChannel /
bunch construction or content-beacon validation.
```

The generated report checks local function strings for terms such as
`ValidateDownloadableContent`, `ContentBeacon`, `Pak`, `InstallBundle`,
`ServerMovePacked`, `CloseReason`, `SendBunch`, and `FlushNet`. In the shallow
direct-BL graph rooted at socket send/flush functions, the interesting local
strings are network pipeline markers (`IpConnection`, `FlushNet`,
`NetworkOutgoing`, `TickFlush`), not content validation markers. This suggests
the validation source is probably connected through an indirect UE path
(`UChannel`, vtable/delegate, or replicated RPC), not through a direct caller
visible from `sendto`.

## Content Beacon / UChannel String Dictionary

New string dictionary tool:

```text
tools/analyze_content_beacon_strings.py
```

Fast first-pass command:

```text
python3 tools/analyze_content_beacon_strings.py \
  /Users/michalwitkowski/Downloads/com.epicgames.FortniteGame_40.41_und3fined_patched.ipa \
  --occurrences-only
```

Outputs:

```text
out/content-beacon-string-xrefs-40.41.json
out/content-beacon-string-xrefs-40.41.md
```

Useful string occurrences in the iOS binary:

```text
FortContentBeaconClientV2                  1
ContentBeacon                            130
DownloadableContent                        3
InstallBundle                            140
PakFile                                   20
ServerMovePacked                           5
UChannel                                  10
UControlChannel                            5
UActorChannel                             37
SendBunch                                  1
ReceivedBunch                             18
ReadyToJoin                               17
AllRequestsComplete                        1
ClientContentReadiness                    12
EClientContentReadinessV2                 12
NMT_CloseReason                            1
```

The readiness enum strings are clustered around:

```text
0xc0b15a8  EClientContentReadinessV2::NotConnected
0xc0b15d0  EClientContentReadinessV2::AwaitingServerResponse
0xc0b1602  EClientContentReadinessV2::GeneratingManifests
0xc0b1631  EClientContentReadinessV2::MountingContent
0xc0b165c  EClientContentReadinessV2::LoadedContent
0xc0b1685  EClientContentReadinessV2::ReadyToJoin
0xc0b16ac  EClientContentReadinessV2::AllRequestsComplete
```

No simple ADR/ADRP code xrefs were found for the readiness enum cluster or
`FortContentBeaconClientV2`, which likely means these names are mostly UE
reflection/metadata strings. However, the unique `SendBunch` string produced a
direct code xref:

```text
SendBunch string offset          0xbd83045
xref function                    0x34f3554
```

`0x34f3554` is now the best runtime-probe candidate for the outgoing bunch
layer. It contains strings such as:

```text
Sending %d Bunches. Channel: %d %ls
OutgoingBunches.Num (...) exceeds reliable threshold (...)
SendBunch: Reliable partial bunch overflows reliable buffer! %ls
```

This is one layer earlier than `UNetConnection::FlushNet` and should be the
next diagnostic target if we want to observe what the client queues before the
encrypted socket send.

## 2026-05-30 Runtime Known-Path Capture

Runtime build added `known_path` classification to `socket_payload_bt`, mapping
main-image stack frames to known UE network offsets. In the server-join test
that ended with `KickPlayerPakFileViolation`, content readiness completed
before the server accepted the travel:

```text
15:49:12.650  EClientContentReadinessV2::ReadyToJoin
15:49:12.650  EClientContentReadinessV2::AllRequestsComplete
15:50:04.766  ClientWasKicked
15:50:04.769  ReasonKey: KickPlayerPakFileViolation
15:50:04.822  NMT_CloseReason: (Server Disconnect Reasons)
15:50:04.822  UChannel::ReceivedSequencedBunch: Bunch.bClose == true. ChIndex == 0
```

The important observation is that the close reason arrives on the game
connection control channel, not on the content beacon connection:

```text
GameNetDriver remote      20.39.233.190:9107
BeaconNetDriver remote    20.39.233.190:15107
Game close first          15:50:04.822
Beacon close later        15:50:04.869, Owner: FortContentBeaconClientV2
```

The last seconds before the kick contain many small outbound game packets
(`43`, `53`, `54`, `81` bytes) and one sampled larger packet:

```text
17:50:03.508  sendto fd=131 result=214 peer=20.39.233.190:9107
```

Its classified backtrace is still only the normal flush path:

```text
Destination protocol check
IpConnection::SendToSocket
UNetConnection::FlushNet
UNetConnection::Tick
NetDriver::TickFlush
WorldTick
GameEngineTick
IOSMainThread
```

No `UChannel::SendBunch` frame appears in these socket backtraces. This means
the socket boundary is too late: by the time `sendto` sees bytes, the relevant
bunch/RPC/control-channel data has already been queued and packetized.

Extra stack frames seen in some larger sends map to:

```text
0x366b3c8 -> function 0x366b304
0x366b81c -> function 0x366b808
```

Those helper frames have no nearby diagnostic strings and only one direct call
each, so they are not currently better anchors than the content-beacon and
control-channel logs.

The current best next diagnostic direction is therefore:

```text
1. Stop relying on MSHookFunction for main-image UE functions; probes install
   but target bytes remain unchanged and originals are null.
2. Find a non-inline / indirect-safe way to observe either:
   - the content beacon readiness message before `AllRequestsComplete`, or
   - inbound control-channel close/NMT_CloseReason contents before shutdown.
3. Treat the server kick as a server-side verdict after travel/content
   validation, not as a local immediate install-bundle failure.
```

## 2026-05-30 Content Beacon Runtime / Metadata Follow-Up

The next runtime with `objc_runtime_dump` confirmed that the visible Objective-C
runtime is mostly system networking (`Network.*`, `NS*`, URL/session classes).
No Fortnite `FortContentBeaconClientV2` or content-beacon gameplay class showed
up as an Objective-C class. Treat `FortContentBeaconClientV2` as a UE UObject /
C++ path, not as an ObjC target for `MSHookMessageEx`.

The live log shows two content beacons:

```text
16:01:11.108  Frontend FortContentBeaconClientV2  isAllowedToLoad:false
16:01:12.207  ReadyToJoin / AllRequestsComplete
16:01:12.307  Disconnecting

16:01:14.131  Welcomed by game server
16:01:15.467  VKPlay FortContentBeaconClientV2  isAllowedToLoad:true
16:01:18.040  ReadyToJoin / AllRequestsComplete

16:02:04.300  KickPlayerPakFileViolation
16:02:04.389  NMT_CloseReason / ControlChannelClose
```

This makes the beacon state itself look healthy for the actual map: the map
beacon is allowed to load and reaches `AllRequestsComplete`. The kick happens
about 46 seconds later on the game connection.

Useful content-beacon metadata strings are clustered around `0xc0b0700` to
`0xc0b3f00`. These are likely UE reflection names for RPCs/properties/enums:

```text
0xc0b0748  EServerContentReadinessV2
0xc0b0794  bActiveOnServer
0xc0b07a4  ContentBeaconClientReplicatedModule
0xc0b07c8  ContentMessage
0xc0b0880  ClientNotifyDisconnect
0xc0b0929  ClientModuleId
0xc0b0956  ClientOnContentModuleAdded
0xc0b0971  ClientOnContentModuleRemoved
0xc0b09c2  bInShouldErrorOnAdditionalContentFailure
0xc0b09eb  bInHostRequiresAdditionalContent
0xc0b0a27  ClientOnInitializeSettings
0xc0b0a42  InClientReadiness
0xc0b0a54  ClientSetClientReadiness
0xc0b0a6d  OnClientReadinessChanged
0xc0b0a86  OnRep_ClientAdditionalContentBundles
0xc0b0aab  ServerAckModuleUpdate
0xc0b0ac1  ServerBeginDisconnect
0xc0b0ad7  ServerFinishDisconnect
0xc0b0b03  ServerOnClientError
0xc0b0b44  ServerOnLocalModuleProgressUpdate
0xc0b0b66  ServerOnLocalModuleStateChanged
0xc0b0bc0  bInIsAllowedToLoad
0xc0b0bd3  ServerRegisterClient
0xc0b0c2f  bIsClientInSync
0xc0b0c3f  bIsGeneratingManifests
0xc0b0fdf  ContentBeaconHostObjectV2
0xc0b1fb9  FortContentBeaconClientV2
```

Relevant enums nearby:

```text
EClientContentReadinessV2:
  ReadyToJoin, AllRequestsComplete, Disconnecting

EContentBeaconErrorCode:
  FailedToBuildManifestClient
  FailedToInstallModule
  UnauthorizedClient
  ClientCancelledDownload
  BundleManagerDownloadError
  BundleManagerDiskspaceError

EContentBeaconErrorResponse:
  DisconnectClient
  CancelRequest
  Shutdown
```

Next precise target: locate UE functions/RPC handlers for
`ServerRegisterClient`, `ClientSetClientReadiness`, `ServerAckModuleUpdate`, and
`ServerOnClientError`. Those are much closer to the semantic content-validation
messages than `sendto`, whose payload is already packetized/encrypted.

## 2026-05-30 Content Beacon Metadata Tool

Added `tools/analyze_content_beacon_metadata.py`.

Outputs:

- `out/content-beacon-metadata-40.41.json`
- `out/content-beacon-metadata-40.41.md`

Default mode is intentionally fast and metadata-first. It finds target
ContentBeacon strings, groups adjacent UE reflection names into clusters, and
can optionally run heavier xref scans with flags.

Current result against:

```text
/Users/michalwitkowski/Downloads/com.epicgames.FortniteGame_40.41_und3fined_patched.ipa
```

The relevant names resolve to three compact `__TEXT,__cstring` clusters:

```text
0xc0b06ae..0xc0b0cbf  63 strings
0xc0b19d5..0xc0b1ad5   9 strings
0xc0b1f39..0xc0b2039   8 strings
```

Important interpretation:

- The target RPC/property/class names are present as C strings.
- Default metadata scan finds no direct xrefs or plain pointer-table refs.
- That strongly suggests these names are consumed through UE reflection/FName
  metadata rather than simple code references to raw strings.
- Another socket-level hook is not useful here.

The next useful implementation target is a runtime UE-name/function probe:
log candidate `UObject` / `UFunction` names around the ContentBeacon client
and its readiness/error methods, then pick a precise semantic hook from those
runtime-resolved addresses.

## 2026-05-30 Frida Gadget Passive Diagnostics

Frida Gadget works in the IPA only with:

```json
"code_signing": "required"
```

The previous `optional` mode crashed during Gadget initialization with:

```text
CODESIGNING Invalid Page
sys_icache_invalidate -> FridaGadget.dylib
Memory Tag 255 r-x/rwx
```

So use Frida as a passive runtime reader, not as a code hooker. Avoid:

```text
Interceptor.attach
Interceptor.replace
Memory.patchCode
```

Safe operations confirmed:

- attach to `Gadget`
- enumerate modules/imports/threads
- read strings and memory ranges
- map static image offsets to runtime addresses
- small `Memory.scanSync` runs

Added tools:

- `tools/frida_gadget_safe_probe.py`
- `tools/frida_lobby_metadata_probe.py`
- `tools/frida_offset_window_probe.py`

Latest stable lobby probe:

```text
out/frida-offset-window-probe-lobby.json
```

Runtime base for that run:

```text
FortniteClient-IOS-Shipping base = 0x104724000
```

Confirmed runtime strings:

```text
0xbf5050d  EActivePreTravelSetupStepsMask::WaitingForDownloadableContent
0xbf5058a  EActivePreTravelSetupStepsMask::WaitingForContentBeaconDisconnect
0xbf505cc  EActivePreTravelSetupStepsMask::WaitingForSecondContentBeacon

0xbf52254  EMatchmakingV2Fork_ContentBeacon::Begin
0xbf522a3  EMatchmakingV2Fork_ContentBeacon::Completed
0xbf522cf  EMatchmakingV2Fork_ContentBeacon::Failed
0xbf52394  EMatchmakingV2Fork_ContentBeacon::V2_OnContentBeaconErrorFailed
0xbf52415  EMatchmakingV2Fork_ContentBeacon::V2_OnClientReadinessChangedFailed
0xbf52459  EMatchmakingV2Fork_ContentBeacon::V2_OnClientReadinessChangedSuccess
0xbf5249e  EMatchmakingV2Fork_ContentBeacon::V2_CancelRequested
0xbf52593  EMatchmakingV2Fork_ContentBeacon::V1_ReadinessCallback
0xbf5266b  EMatchmakingV2Fork_ContentBeacon::V1_TravelToSessionTimeout
0xbf526a7  EMatchmakingV2Fork_ContentBeacon::V1_ReadinessCallbackFailed

0xbf50c41  EMatchmakingErrorV2::ContentBeaconError
0xbf50c69  EMatchmakingErrorV2::HostFailedToGenerateDownloadableContent
0xbf50ccf  EMatchmakingErrorV2::FailedToAcquireContent
0xbf50d8a  EMatchmakingErrorV2::FailedToConnectToContentBeacon
0xbf50dbe  EMatchmakingErrorV2::FailedToAcquireServerInitializationState
0xbf50f20  EMatchmakingErrorV2::ContentGatingCheckFailed
```

Important implication:

The previous beacon logs looked healthy (`isAllowedToLoad:true`,
`ReadyToJoin`, `AllRequestsComplete`), but the runtime metadata shows a richer
matchmaking/pre-travel state machine around ContentBeacon. The next static
target is the xref/call context around the `EMatchmakingV2Fork_ContentBeacon`
and `EActivePreTravelSetupStepsMask` clusters, not another socket-level probe.

## 2026-05-30 Live Join With Pre-Kick Checkpoints

Test with diagnostic dylib hash:

```text
3d021e7e2afa70beba468bd81577e00d351fd586e6c3eb437deec069e50b4ceb
```

Observed sequence:

```text
16:45:41.695  Contentbeacon RequestConnection Frontend
16:45:42.630  Frontend beacon OnConnected isAllowedToLoad:false
16:45:42.695  HostRequiresAdditionalContent:true
16:45:52.557  Mounted GameCustom plugin.utoc/plugin.pak
16:45:53.059  Client readiness ReadyToJoin
16:45:53.059  Client readiness AllRequestsComplete
16:46:17.067  IoStoreOnDemand Installer: InstallCount=105, AvgCacheHitPct=100.00
16:46:29.090  ClientWasKicked
16:46:29.096  ReasonKey: KickPlayerPakFileViolation
16:46:29.176  NMT_CloseReason / ControlChannelClose
```

Important interpretation:

- ContentBeacon/download phase completed successfully for this run.
- `GameCustom/InstalledBundles/cc3402b0-4758-4aaa-bb93-b2d361396dc5/plugin`
  mounted before gameplay.
- The on-demand installer saw 105 installs with 100% cache hits and no HTTP
  install errors.
- The kick happened later in active gameplay/minigame transition, not while
  generating manifests or downloading content.
- The server disconnect still reports only the generic
  `KickPlayerPakFileViolation` reason.

The diagnostics log also shows repeated `ENOENT` probes for optional mode
bundles such as:

```text
GFP_BlitzRootOptional/pakchunk35optional-iosclient.*
GFP_JunoRootOptional/pakchunk60optional-iosclient.*
GFP_SparksOptional/pakchunk80optional-iosclient.*
FortniteBROptional/pakchunk40optional-iosclient.*
GFP_BRRootOptional/pakchunk50optional-iosclient.*
```

These optional bundle misses are recorded as background context only. The next
diagnostics build should pivot to method-level evidence: capture the call stack
that emits `ClientWasKicked`, `KickPlayerPakFileViolation`, `NMT_CloseReason`,
and related readiness/error markers.

## 2026-05-30 Kick Reason Log-Write Backtrace Probe

Added a narrow `write()` hook that watches only writes to
`FortniteGame/Saved/Logs/FortniteGame.log`. When the written chunk contains a
method/reason marker, the tweak records the emitting stack:

```text
ClientWasKicked
KickPlayerPakFileViolation
NMT_CloseReason
ControlChannelClose
ServerOnClientError
ClientNotifyDisconnect
ClientSetClientReadiness
ReasonKey
NetworkErrors_KickPlayerPakFileViolation
```

Expected diagnostic lines:

```text
fortnite_log_write ...
fortnite_log_write_bt ...
fortnite_log_write_bt_frame ...
```

This avoids another file/bundle pass and should identify the runtime method path
that produces or records the kick/close reason.

## 2026-05-30 Frida Gadget Passive Join Capture

Frida Gadget works only with `code_signing=required` for this IPA. Treat it as a
passive runtime reader: no `Interceptor.attach`, no patching, and no code-page
writes.

Latest capture:

```text
out/frida-server-join-20s-capture-2.json
```

Observed join sequence:

```text
17:43:38.440  Welcomed by server with ?ValidateDownloadableContentDuringTravel
17:43:40.491  ContentBeacon connected isAllowedToLoad:true
17:43:40.565  HostRequiresAdditionalContent:true, NeedsToDownloadAdditionalContent:true
17:43:43.920  Mounted GameCustom plugin.utoc/plugin.pak
17:43:44.024  LogFilePackageStore Updated: NewPackages=106
17:43:44.565  Client readiness ReadyToJoin
17:43:44.565  Client readiness AllRequestsComplete
17:43:45.007  TravelCompleted
17:43:47.926  Missing dependent package 7E28834A4FFA6658
17:43:48.365  Missing dependent package EDCF033E3E527418
17:44:17.526  ClientWasKicked
17:44:17.548  ReasonKey: KickPlayerPakFileViolation
```

This makes the failure look post-download and post-travel. The ContentBeacon
path reaches `AllRequestsComplete`; the first hard failure is package
resolution/replication after the plugin and package store update.

Local package-id scans:

```text
out/package-id-scan-2026-05-30.json
out/package-id-scan-small-all-ext-2026-05-30.json
```

Results:

```text
7E28834A4FFA6658   no local hit in scanned .pak/.utoc/.ucas/.manifest/.json/.ini/.uondemandtoc paths
EDCF033E3E527418   appears as little-endian bytes inside several .ucas files, but not as a registered .utoc package entry
26EFC9FE072D05C    appears in GFP_CreativeRoot pakchunk13-iosclient.utoc and pakchunk13-iosclient_s7.ucas
```

Relevant earlier mount context:

```text
GFP_CreativeRoot pakchunk13-iosclient.utoc mounted
LogFort: Warning: Invalid AssetRegistry in pakchunk13-iosclient.pak
```

Current interpretation:

- `7E28834A4FFA6658` is the strongest missing dependency candidate because it
  does not appear locally even in on-demand TOCs.
- `EDCF033E3E527418` appears inside content data, but the loader still reports
  it as a missing dependent package, so it may be referenced by serialized data
  without a corresponding package-store entry.
- The next diagnostic should hook or sample closer to package resolution:
  `LoadPackage`, `FPackageStore`, `LogFilePackageStore`, or the callsite that
  formats `dependent package None (...) was not available`.

## 2026-05-30 Async Package Error Static Anchors

The exact missing-dependent-package text is UTF-16 in the main executable, not
ASCII:

```text
0xc712e90  While trying to load package {MissingPackage}, a dependent package {DependentPackage} ({DependentPackageId}) was not available. Additional explanatory information follows:
0xc7130d6  While trying to load package {MissingPackage}, a dependent package {DependentPackage} ({DependentPackageId}) was not available. No additional explanation was available.
```

Static xrefs:

```text
0x007dc06c  formats AsyncLoading_SkippedPackage_* / dependent package error
0x007dce28  formats StartBundleIoRequests: FailedRead
0x007cb620  imports packages and registers 0x007dc06c as GetExplanationForUnavailablePackage callback
0x007c9a7c  registers 0x007dce28 failed-read callback
0x007cbf14  direct caller of 0x007cb620
0x007c9240  direct caller of 0x007c9a7c
```

Key nearby strings:

```text
0x0c70fdcc  GetExplanationForUnavailablePackage
0x0c70fbea  ImportPackages: SkipPackage: %s (0x%s) %s (0x%s) - Skipping imported package %s (0x%s) because it or one of its dependencies is not installed
0x0c70fd06  ImportPackages: SkipPackage: %s (0x%s) %s (0x%s) - Skipping non mounted imported package %s (0x%s)
0x0c713228  StartBundleIoRequests: FailedRead: %s (0x%s) %s (0x%s) - Failed reading chunk for package: %s
```

Saved reports:

```text
out/async-skipped-package-multixrefs-40.41.json
out/async-skipped-package-functionptr-xrefs-40.41.json
out/async-callback-registrar-callers-40.41.json
out/async-callback-registrar-static-context-40.41.json
```

Interpretation:

- `LoadErrors` alone is too broad; one xref led to unrelated `ChaosCache`
  struct load failures.
- The package-kick path is now anchored around async package import/resolution,
  not socket send, ContentBeacon, or background download completion.
- The next runtime capture should look for `ImportPackages: SkipPackage`,
  `StartBundleIoRequests: FailedRead`, and the two missing package IDs in
  `FnMacTweak-server-join.log`.

## 2026-05-30 Targeted mmap Package-ID Probe

The broad VM package scanner did not find `7E28834A4FFA6658` during the first
post-lobby scan, even though static ZIP scanning found the same little-endian
ID inside:

```text
Payload/FortniteClient-IOS-Shipping.app/cookeddata/fortnitegame/content/paks/pakchunk30-iosclient_s3.ucas
```

Added a narrower runtime probe in the `mmap` hook:

```text
mmap_package_hit id=... order=... file_offset=... address=... path="..."
mmap_package_scan path="..." offset=... len=... scanned=... hits_7e=...
```

It only scans readable mappings for `pakchunk30-iosclient`, `pakchunk13-iosclient`,
and `global.umeta`, so it should answer a more precise question on the next
server join: does the game actually map the chunk containing the missing
package-id bytes, and at what file offset?

### Runtime Capture Result

In the 2026-05-30 server join capture, the kick happened after these package
load errors:

```text
19:55:16.696 LoadErrors 7E28834A4FFA6658
19:55:16.696 LoadErrors EDCF033E3E527418
19:55:52.811 ClientWasKicked
19:55:52.814 KickPlayerPakFileViolation
19:55:52.874 NMT_CloseReason / ControlChannelClose
```

The new `mmap_package_hit` probe only found:

```text
26EFC9FE072D05C in InstalledBundles/GFP_CreativeRoot/.../pakchunk13-iosclient.utoc
file_offset=1966236
```

It did not find `7E28834A4FFA6658` or `EDCF033E3E527418` in any scanned mapped
range.

`pakchunk30-iosclient` was still present and mounted:

```text
LogIoDispatcher: Mounted container '../../../FortniteGame/Content/Paks/pakchunk30-iosclient.utoc'
LogFilePackageStore: Mounting container: Id=68c3b621aece3bac, Order=3, NumPackages=147404
```

Runtime opened and mmaped `pakchunk30-iosclient_s3.ucas`, but the capture showed
mappings around `165 MB` before the load errors and around `171-175 MB` after
the kick. The static ZIP scan had found `7E28834A4FFA6658` near `179.3 MB`.

Current interpretation:

- This is not simply "file missing on disk"; `pakchunk30` is mounted and its
  `_s3.ucas` payload is readable.
- The loader reports `package None` / `package root unknown` before it reaches
  the `_s3.ucas` region containing `7E288...`.
- The next diagnostic should hook closer to the async package-store/import
  resolver around `0x007cb620`, `0x007cbf14`, and `0x007dc06c`, ideally with
  Frida `onEnter`/`onLeave` first so we do not risk corrupting return values in
  the tweak.

## 2026-05-30 Async Probe Runtime Result

Built a diagnostics dylib with `SERVER_JOIN_FUNCTION_PROBES=1` and narrowed the
probe set to the async package resolver anchors:

```text
0x007dc06c  AsyncLoading skipped-package reporter
0x007dce28  AsyncLoading failed-read reporter
0x007cb620  AsyncLoading ImportPackages registrar
0x007cbf14  AsyncLoading ImportPackages caller
0x007c9a7c  AsyncLoading failed-read registrar
```

The run reproduced the same package errors and kick:

```text
20:07:24.039  LoadErrors 7E28834A4FFA6658
20:07:24.039  LoadErrors EDCF033E3E527418
20:07:56.741  KickPlayerPakFileViolation
20:07:56.859  NMT_CloseReason / ControlChannelClose
20:08:01.084  NetworkErrors_KickPlayerPakFileViolation UI error
```

The probes did not actually patch the target functions. `MSHookFunction`
returned no trampoline and left the target bytes unchanged:

```text
function_probe installed ... original=0x0 changed=0
function_probe warning ... reason=target_bytes_unchanged|missing_original
```

This matches the earlier Frida `Interceptor.attach` failure
(`not permitted by code-signing policy`). We should stop treating main-image
instruction hooks as a reliable diagnostic route for this IPA. Fishhook-style C
symbol hooks and read-only Frida/memory/file observation remain viable.

### Package-ID Location Comparison

`tools/scan_package_ids.py` now supports both filesystem roots and IPA/ZIP
archives. The combined read-only scan was saved to:

```text
out/current-ipa-and-installed-package-id-scan.json
```

Result summary:

```text
7E28834A4FFA6658
  IPA only:
  Payload/.../pakchunk30-iosclient_s3.ucas
  offsets 179282272, 179481080, 181123341

EDCF033E3E527418
  IPA pakchunk30-iosclient_s3.ucas offset 180392512
  InstalledBundles UCAS payload hits:
    GFP_BlitzRoot pakchunk35-iosclient_s6.ucas
    GFP_BRCosmetics pakchunk100-iosclient_s4.ucas
    FortniteBR pakchunk40-iosclient_s3.ucas
    CosmeticPreInstall pakchunk32-iosclient_s10.ucas
  No observed `.utoc` hit in the current scan.

26EFC9FE072D05C
  Control positive:
  InstalledBundles/GFP_CreativeRoot/.../pakchunk13-iosclient.utoc
  file_offset=1966236
```

Interpretation:

- `7E288...` is not currently provided by any downloaded installed bundle.
- `EDCF...` appears inside serialized UCAS payloads, but not as an observed
  package-store/TOC entry.
- The positive `26EFC...` `.utoc` hit confirms that the scanner can see actual
  TOC/package-store entries when they are present.
- The current best hypothesis is a package-store/import-resolution mismatch:
  content references package IDs that are present as serialized references, but
  at least one required dependency lacks a visible mounted TOC entry at runtime.

Next efficient diagnostic:

1. Use read-only/static tooling to map which container owns the importer package
   that references `7E288...`.
2. Compare `pakchunk30-iosclient.utoc` and installed bundle `.utoc` package-id
   coverage, instead of trying to hook main-image UE functions.
3. Keep runtime logging focused on mount order, `.utoc` registration, and
   `LoadErrors` timing.

### 2026-05-30 Runtime TOC Coverage Capture

Built a new diagnostics dylib that scans every mapped `.utoc` for the suspect
package IDs and increases the mmap scan window to 256 MB.

The run reproduced the kick:

```text
20:19:30.105  Mounted GameCustom plugin.utoc
              Id=7b96eda7eef94a08 Order=1000 NumPackages=106
20:19:30.156  LogFilePackageStore Updated:
              NewPackages=106 OldPackages=950834 TotalPackages=950940
20:19:33.038  LoadErrors 7E28834A4FFA6658
20:19:33.038  LoadErrors EDCF033E3E527418
20:20:05.951  ReasonKey: KickPlayerPakFileViolation
20:20:06.104  NMT_CloseReason / ControlChannelClose
20:20:08.593  Unmounting GameCustom plugin
20:20:08.637  LogFilePackageStore Updated:
              NewPackages=0 OldPackages=950834 TotalPackages=950834
```

The new runtime TOC scan found only the known control package:

```text
mmap_package_hit id=26EFC9FE072D05C
path=.../InstalledBundles/GFP_CreativeRoot/.../pakchunk13-iosclient.utoc
file_offset=1966236

mmap_package_scan ... hits_7e=0 hits_ed=0 hits_26=1
```

No runtime `.utoc` mapping produced a hit for `7E28834A4FFA6658` or
`EDCF033E3E527418`.

Updated interpretation:

- The custom server/plugin content mounts correctly enough to add 106 package
  store entries.
- The failing package IDs are still not visible as package-store entries in any
  observed `.utoc`.
- `26EFC...` proves the runtime scanner catches real TOC entries when present.
- The server-side pak violation follows the missing package-store state by
  roughly 33 seconds in this run.

Next most useful step is not another code hook. It is to identify the custom
map/plugin package that imports `7E288...` and then determine which missing
container/TOC should define that package ID.

### 2026-05-30 Missing Install Bundle Check

Read-only verification against the current `PersistentDownloadDir/InstalledBundles`
state shows that the BR optional/on-demand bundles known by `Full.ini` are not
installed locally:

```text
FortniteBROnDemand          missing: 43 files
FortniteBROnDemandOptional  missing: 104 files
FortniteBROptional          missing: 4 files
```

`FortniteBROptional` is small and specifically expects:

```text
fortnitegame/content/paks/pakchunk40optional-iosclient.pak
fortnitegame/content/paks/pakchunk40optional-iosclient.ucas
fortnitegame/content/paks/pakchunk40optional-iosclient.utoc
fortnitegame/content/defaulttags/tagplaceholder_fortnitebroptional.txt
```

The current diagnostics dylib was also updated to scan mapped
`.uondemandtoc` paths in addition to `.utoc`, `.ucas`, and `.umeta`.

Interpretation:

- This is no longer just a vague "optional name" clue. The manifest has concrete
  bundle sections and the local install state is missing them.
- The runtime failure still points at package-store visibility: the game mounts
  the custom plugin, then fails to resolve package IDs before the server kick.
- Next practical test is to let FnMacAssistant install only the missing BR
  optional/on-demand bundles, or to direct-install them from manifest URLs into
  the game-expected bundle paths, then re-run the same join capture.

### 2026-05-30 Join Retest With `.uondemandtoc` Runtime Scan

Fresh diagnostics build:

```text
packages/FnMacTweak.dylib
sha256=9a6c458c054bdf3711ec82c7c1cb7b27ee403d25d6bb26c27160cd4ab6d104ea
```

Observed timeline:

```text
20:50:25.614  Loading TOC from file '../../../FortniteGame/Content/Paks/global.uondemandtoc'
20:50:26.331  Loading TOC from file '.../GFP_BRCosmeticsInstallOnDemand/.../pakchunk100iad-iosclient.uondemandtoc'
20:50:26.633  Loading TOC from file '.../GFP_BRCosmeticsInstallOnDemandFat/.../pakchunk100fatiad-iosclient.uondemandtoc'
20:50:32.014  transient LoadErrors: 7E288..., 26EFC...
20:50:35.376  Mounted GFP_CreativeRoot pakchunk13-iosclient.utoc
20:50:35.292  mmap_package_hit id=26EFC9FE072D05C in GFP_CreativeRoot pakchunk13-iosclient.utoc
20:50:52.434  Mounted GameCustom plugin.utoc, NumPackages=106
20:50:52.495  Package store total: 950940
20:50:55.669  LoadErrors: 7E28834A4FFA6658 and EDCF033E3E527418
20:50:57.048  LoadErrors: EDCF033E3E527418
20:51:27.283  IoStoreOnDemand Stats: Streaming Error=0, Install Error=0
20:51:41.000  KickPlayerPakFileViolation
20:51:45.670  Unmounting GameCustom plugin
20:51:47.367  LoadErrors: 7E28834A4FFA6658 while returning to lobby
```

The `.uondemandtoc` hook is useful: it proves the game opens and mmaps installed
on-demand TOCs from `Data/Documents/FortniteGame/PersistentDownloadDir`.

Important distinction:

- `26EFC...` was a transient early missing package before `GFP_CreativeRoot`
  finished mounting. It is later found in `pakchunk13-iosclient.utoc`, so it is
  not the root cause.
- `7E288...` and `EDCF...` still fail after `GameCustom` is mounted and after
  the package store reaches `950940` packages.
- `IoStoreOnDemand` reports no HTTP/install errors at the kick point, so the
  client is not actively failing a network fetch for those packages. It simply
  does not have a visible package-store owner for them.

This strongly supports the missing optional/on-demand bundle hypothesis over a
Frida/runtime-hook hypothesis.

### 2026-05-30 Battle Royale Control Test

Joined regular Battle Royale:

```text
20:54:40.184  Welcomed by server
              Level: /Hera_Map/Maps/Hera_Terrain
              VerseURI=/Fortnite.com/GameFeatures/BRRoot
```

Immediately after server join, the client probed missing bundle paths under both
`ChunkDownload` and `InstalledBundles`:

```text
PersistentDownloadDir/ChunkDownload/FortniteBROnDemand/...
PersistentDownloadDir/InstalledBundles/FortniteBROnDemand/...
PersistentDownloadDir/ChunkDownload/FortniteBROnDemandOptional/...
PersistentDownloadDir/InstalledBundles/FortniteBROnDemandOptional/...
PersistentDownloadDir/ChunkDownload/FortniteBROptional/...
PersistentDownloadDir/InstalledBundles/FortniteBROptional/...
PersistentDownloadDir/ChunkDownload/GFP_BRRootOptional/...
PersistentDownloadDir/InstalledBundles/GFP_BRRootOptional/...
```

Concrete missing examples:

```text
FortniteBROnDemand/.../pakchunk30ondemand-iosclient.pak
FortniteBROnDemand/.../pakchunk20ondemand-iosclient.utoc
FortniteBROnDemandOptional/.../pakchunk60ondemandoptional-iosclient.ucas
FortniteBROptional/.../pakchunk40optional-iosclient.{pak,ucas,utoc}
GFP_BRRootOptional/.../pakchunk50optional-iosclient.{pak,ucas,utoc}
```

Interpretation:

- This is not only a custom map issue. Regular BR also asks for the same
  optional/on-demand bundle families.
- The client is not inventing these paths; they match the manifest bundle names
  and verifier output.
- The next repair test should install/download the missing BR optional/on-demand
  bundles into their expected `PersistentDownloadDir` bundle locations, then
  re-run regular BR first and custom server second.
