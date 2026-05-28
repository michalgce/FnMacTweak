# Fortnite 40.40.1 v11 static IPA patch

This note documents the known-working static launch patch built during the
Fortnite 40.40.1 macOS sideload debugging session.

## Build command

```bash
python3 tools/build_fortnite_40401_v11_ipa.py \
  /Users/michalwitkowski/Downloads/com.epicgames.FortniteGame_40.40.1_und3fined.ipa
```

Default output:

```text
out/com.epicgames.FortniteGame_40.40.1_und3fined_macos_fixed_v11_v10_exitwrapper_ret.ipa
```

## Important behavior

- This profile is based on the original 40.40.1 IPA.
- It patches the early launch exits that caused immediate voluntary process
  termination.
- It patches the MarketplaceKitWrapper launch crash path.
- It sets `UISupportsTrueScreenSizeOnMac = true`.
- It intentionally does not apply the asset downloader `201 -> 200` patch.
- It does not inject `FnMacTweak.dylib`.

## Patch list

### `Payload/FortniteClient-IOS-Shipping.app/FortniteClient-IOS-Shipping`

| File offset | Original | Patched | Purpose |
|---:|---|---|---|
| `0x029B6E1C` | `ffc300d1` | `c0035fd6` | `FPlatformMisc::RequestExit -> ret` |
| `0x029B6EB8` | `ffc300d1` | `c0035fd6` | `FPlatformMisc::RequestExitWithStatus -> ret` |
| `0x0BC6662F` | `6973694f534170704f6e4d616300` | `697350726f787900000000000000` | `__objc_methname isiOSAppOnMac -> isProxy` |
| `0x0BEE51EC` | `6973694f534170704f6e4d616300` | `697350726f787900000000000000` | `__cstring isiOSAppOnMac -> isProxy` |
| `0x0BEE5219` | `69734d6163436174616c79737441707000` | `697350726f787900000000000000000000` | `__cstring isMacCatalystApp -> isProxy` |
| `0x0429FE3C` | `ffc301d1` | `c0035fd6` | `UnrealLaunchDaemon/directlaunch function entry -> ret` |
| `0x00685E2C` | `00008052` | `c0035fd6` | `exit(0) wrapper -> ret` |

### `Payload/FortniteClient-IOS-Shipping.app/Frameworks/MarketplaceKitWrapper.framework/MarketplaceKitWrapper`

| File offset | Original | Patched | Purpose |
|---:|---|---|---|
| `0x65A4` | `40040036` | `22000014` | force `getCurrent` fallback |
| `0x7B24` | `80040036` | `24000014` | force secondary fallback branch |
| `0x999C` | `a0180036` | `c5000014` | force tertiary fallback branch |

## LLDB finding that led to v11

After v10, the app still exited voluntarily. LLDB attach showed:

```text
GameThread
_Exit
FortniteClient-IOS-Shipping + 0x0066fabc
```

The callsite at `0x10066FABC` called a small wrapper at `0x100685E2C`.
That wrapper started with:

```text
100685e2c: 52800000  mov w0, #0
100685e30: ...       branch to exit path
```

The v11 patch changes the first instruction bytes at file offset `0x00685E2C`
from `00008052` to `c0035fd6` (`ret`), making that exit path return instead of
terminating the process.
