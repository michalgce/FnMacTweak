# Building FnMacTweak.dylib

This project uses Theos. The build output needed for Sideloadly tweak injection
is:

```text
packages/FnMacTweak.dylib
```

The Debian package produced by Theos is not needed for the current workflow.

## Prerequisites

The current local setup uses:

```text
THEOS=/private/tmp/theos
CLANG_MODULE_CACHE_PATH=/private/tmp/clang-module-cache
```

If Theos is missing, install it before building:

```sh
git clone --recursive https://github.com/theos/theos.git /private/tmp/theos
```

Xcode command line tools must also be available:

```sh
xcode-select -p
```

## Normal Dylib Build

From the repository root:

```sh
CLANG_MODULE_CACHE_PATH=/private/tmp/clang-module-cache \
THEOS=/private/tmp/theos \
make package FINALPACKAGE=1
```

The `Makefile` has an `after-package` step that copies the built dylib here:

```text
packages/FnMacTweak.dylib
```

## Server Join Diagnostics Build

Use this for the current Fortnite server-join / pak-validation investigation:

```sh
CLANG_MODULE_CACHE_PATH=/private/tmp/clang-module-cache \
THEOS=/private/tmp/theos \
SERVER_JOIN_DIAGNOSTICS=1 \
make package FINALPACKAGE=1
```

This enables `src/ServerJoinDiagnostics.m` and writes runtime diagnostics to:

```text
Documents/FnMacTweak-server-join.log
```

Inside the active Fortnite container, the matching Fortnite log is:

```text
Documents/FortniteGame/Saved/Logs/FortniteGame.log
```

## Function Probes

Function probes are disabled by default because raw main-image hooks were noisy
and did not produce useful hits in the current setup.

Only enable them for a focused experiment:

```sh
CLANG_MODULE_CACHE_PATH=/private/tmp/clang-module-cache \
THEOS=/private/tmp/theos \
SERVER_JOIN_DIAGNOSTICS=1 \
SERVER_JOIN_FUNCTION_PROBES=1 \
make package FINALPACKAGE=1
```

## Clean Rebuild

When switching build flags, do a clean rebuild:

```sh
CLANG_MODULE_CACHE_PATH=/private/tmp/clang-module-cache \
THEOS=/private/tmp/theos \
make clean
```

Then run the desired build command again.

## Verify Output

After building:

```sh
ls -lh packages/FnMacTweak.dylib
file packages/FnMacTweak.dylib
```

Expected architecture:

```text
arm64
arm64e
```

Optional cleanup, because Sideloadly only needs the dylib:

```sh
rm -f packages/com.yourcompany.fnmactweak_3.0.0_iphoneos-arm.deb
```

## Current Workflow

1. Build `packages/FnMacTweak.dylib`.
2. Inject that dylib into the IPA with Sideloadly.
3. Install/run the IPA.
4. For diagnostics builds, inspect:

```text
FnMacTweak-server-join.log
FortniteGame/Saved/Logs/FortniteGame.log
```

## Optional BackgroundHttp Success Patch

The runtime `bWasSuccess` patch is intentionally disabled in the tweak because
modifying Fortnite's signed `__TEXT` page in memory can trigger macOS
`Code Signature Invalid` kills. If the Objective-C diagnostics show:

```text
DownloadId ... finished with status code 200 and path '...tmp'
LogBackgroundHttpRequest: ... bWasSuccess:0 ...
```

then patch the Fortnite executable before the final IPA signing step instead.
The patch changes two validated Fortnite 40.41 instructions. First, image
offset `0x0199aefc` changes from:

```text
cset w20, lo
```

to:

```text
mov w20, #1
```

Second, image offset `0x0199afc8` changes from:

```text
eor w1, w20, #1
```

to:

```text
mov w1, #1
```

The first instruction fixes the local/logged `bWasSuccess` value. The second
instruction makes the success value propagate to the next callback; without it
the log can show `bWasSuccess:1` while `InstallBundleSourceBPS` still enters
the failed chunk path.

If `bWasSuccess:1` is present and the temp-file path exists, but BPS still logs
`Failed to download Chunk`, the same patcher also neutralizes the validated
Fortnite 40.41 branch at image offset `0x026ec15c`:

```text
b.hi failed-chunk path
```

to:

```text
nop
```

This is a targeted test patch for the post-download temp-file validation path.

Validate first:

```sh
python3 tools/patch_background_http_success.py \
  /path/to/Payload/FortniteClient-IOS-Shipping.app/FortniteClient-IOS-Shipping \
  --dry-run
```

Apply before signing/injecting:

```sh
python3 tools/patch_background_http_success.py \
  /path/to/Payload/FortniteClient-IOS-Shipping.app/FortniteClient-IOS-Shipping
```

The tool checks the Mach-O UUID and original instruction, writes a sibling
`.background-http-success.bak` backup, and refuses to patch unexpected builds.
