# UE Net Kick Baseline - 2026-05-23

## First Attempt

- UE kick time: `2026-05-23 16:37:27.127 UTC`
- UE reason: `KickPlayerPakFileViolation`
- Close reason: `NMT_CloseReason` from `18.157.4.24:9008` at `16:37:27.189 UTC`
- Main snapshot: `FnMacTweak-network/uenet-flight-010-network-event-Core-PlayerKicked.json`
- Snapshot reason: `network-event-Core.PlayerKicked`
- Captured incoming packets: `256`
- Sequence window: `1581..1836`
- Time window before kick event: about `7.24s`
- Last packet: `seq=1836`, `len=118`, `hash=0xf4520f80702ab634`, `age=0.093s`, peer `18.157.4.24:9008`

## Last 12 Packets

| seq | age(s) | len | hash |
| --- | ---: | ---: | --- |
| 1825 | 0.372 | 84 | `0x860535beaa640ee8` |
| 1826 | 0.364 | 297 | `0x0a4c7d7dce2ad112` |
| 1827 | 0.330 | 596 | `0x8e6319f15999cfc6` |
| 1828 | 0.297 | 178 | `0x3a2ab56768c43413` |
| 1829 | 0.272 | 81 | `0x8564b3e97beebf57` |
| 1830 | 0.264 | 272 | `0x43df48e11cb45991` |
| 1831 | 0.231 | 445 | `0x6a998db7fc3e3631` |
| 1832 | 0.206 | 81 | `0xd525d0f4dcc6e821` |
| 1833 | 0.197 | 273 | `0xb44d8ff1cc50f89f` |
| 1834 | 0.156 | 562 | `0x8f2e6c1a90ced21b` |
| 1835 | 0.126 | 276 | `0x197192580eca5c2b` |
| 1836 | 0.093 | 118 | `0xf4520f80702ab634` |

## Content Snapshot Notes

- Snapshot reason seen: `PatchCheck.PatchCheckComplete`
- Counts: `pak=45`, `ucas=96`, `utoc=43`, `sig=5`
- GameCustom counts: `pak=5`, `ucas=5`, `utoc=5`, `sig=5`
- Missing `.sig` examples include:
  - `InstalledBundles/GFP_BlitzRoot/fortnitegame/content/paks/pakchunk35-iosclient.pak`
  - `InstalledBundles/StartupOptional/fortnitegame/content/paks/pakchunk0ondemandoptional-iosclient.pak`
  - `InstalledBundles/StartupOptional/fortnitegame/content/paks/pakchunk0optional-iosclient.pak`
  - `InstalledBundles/GFP_Sparks/fortnitegame/content/paks/pakchunk80-iosclient.pak`
  - `InstalledBundles/GFP_BRRoot/fortnitegame/content/paks/pakchunk50-iosclient.pak`
  - `InstalledBundles/GFP_BRCosmetics/fortnitegame/content/paks/pakchunk100-iosclient.pak`
  - `InstalledBundles/GFP_BRCosmeticsInstallOnDemand/fortnitegame/content/paks/pakchunk100iad-iosclient.pak`

## UE Decode Hook Status

- `FnMacTweak-uenet-decoded.log` shows all attempted UE symbol hooks missed.
- Installed UE decode hooks: `0/7`
- Current useful network data source is the socket-level flight recorder.

## Second Attempt

- UE welcome time: `2026-05-23 16:39:33.604 UTC`
- UE kick time: `2026-05-23 16:40:11.807 UTC`
- UE reason: `KickPlayerPakFileViolation`
- Close reason: `NMT_CloseReason` from `18.157.0.225:9027` at `16:40:11.871 UTC`
- Main snapshot: `FnMacTweak-network/uenet-flight-020-network-event-Core-PlayerKicked.json`
- Snapshot reason: `network-event-Core.PlayerKicked`
- Captured incoming packets: `256`
- Sequence window: `3371..3626`
- Time window before kick event: about `6.90s`
- Last packet: `seq=3626`, `len=136`, `hash=0x359c8d45f8a980c0`, `age=0.097s`, peer `18.157.0.225:9027`

## Second Attempt Last 20 Packet Lengths

`82,276,207,399,466,411,295,241,143,222,214,263,201,243,203,291,94,691,170,136`

## Initial Comparison

- Shared kick reason across both attempts: `KickPlayerPakFileViolation`.
- Shared timing shape: kick snapshot happens about `0.09s` after the last recorded incoming game-net packet.
- Different server endpoint: first `18.157.4.24:9008`, second `18.157.0.225:9027`.
- Different final packet length/hash:
  - attempt 1: `len=118`, `hash=0xf4520f80702ab634`
  - attempt 2: `len=136`, `hash=0x359c8d45f8a980c0`
- Different final 20 length sequence, so there is no obvious fixed-size or fixed-hash final packet signature at socket level.
- Content snapshot did not refresh after attempt 2 because snapshot limit was already reached; latest content snapshot still shows `45 pak` and only `5 sig`, with multiple missing `.sig` examples outside `GameCustom`.
