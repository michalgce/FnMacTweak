#!/usr/bin/env python3
"""Build the Fortnite 40.40.1 v11 static Mac launch patch IPA.

This reproduces:
out/com.epicgames.FortniteGame_40.40.1_und3fined_macos_fixed_v11_v10_exitwrapper_ret.ipa

The v11 profile intentionally does not apply the asset downloader 201->200
patch. It only removes the early launch exits and the MarketplaceKit crash.
"""

from __future__ import annotations

import argparse
import plistlib
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


MAIN_EXECUTABLE = "Payload/FortniteClient-IOS-Shipping.app/FortniteClient-IOS-Shipping"
MARKETPLACE = (
    "Payload/FortniteClient-IOS-Shipping.app/Frameworks/"
    "MarketplaceKitWrapper.framework/MarketplaceKitWrapper"
)
INFO_PLIST = "Payload/FortniteClient-IOS-Shipping.app/Info.plist"


@dataclass(frozen=True)
class Patch:
    target: str
    offset: int
    original: bytes
    patched: bytes
    label: str


PATCHES = [
    Patch(
        MARKETPLACE,
        0x65A4,
        bytes.fromhex("40040036"),
        bytes.fromhex("22000014"),
        "MarketplaceKitWrapper getCurrent fallback force",
    ),
    Patch(
        MARKETPLACE,
        0x7B24,
        bytes.fromhex("80040036"),
        bytes.fromhex("24000014"),
        "MarketplaceKitWrapper secondary fallback branch",
    ),
    Patch(
        MARKETPLACE,
        0x999C,
        bytes.fromhex("a0180036"),
        bytes.fromhex("c5000014"),
        "MarketplaceKitWrapper tertiary fallback branch",
    ),
    Patch(
        MAIN_EXECUTABLE,
        0x029B6E1C,
        bytes.fromhex("ffc300d1"),
        bytes.fromhex("c0035fd6"),
        "FPlatformMisc::RequestExit -> ret",
    ),
    Patch(
        MAIN_EXECUTABLE,
        0x029B6EB8,
        bytes.fromhex("ffc300d1"),
        bytes.fromhex("c0035fd6"),
        "FPlatformMisc::RequestExitWithStatus -> ret",
    ),
    Patch(
        MAIN_EXECUTABLE,
        0x0BC6662F,
        bytes.fromhex("6973694f534170704f6e4d616300"),
        bytes.fromhex("697350726f787900000000000000"),
        "__objc_methname isiOSAppOnMac -> isProxy",
    ),
    Patch(
        MAIN_EXECUTABLE,
        0x0BEE51EC,
        bytes.fromhex("6973694f534170704f6e4d616300"),
        bytes.fromhex("697350726f787900000000000000"),
        "__cstring isiOSAppOnMac -> isProxy",
    ),
    Patch(
        MAIN_EXECUTABLE,
        0x0BEE5219,
        bytes.fromhex("69734d6163436174616c79737441707000"),
        bytes.fromhex("697350726f787900000000000000000000"),
        "__cstring isMacCatalystApp -> isProxy",
    ),
    Patch(
        MAIN_EXECUTABLE,
        0x0429FE3C,
        bytes.fromhex("ffc301d1"),
        bytes.fromhex("c0035fd6"),
        "UnrealLaunchDaemon/directlaunch function entry -> ret",
    ),
    Patch(
        MAIN_EXECUTABLE,
        0x00685E2C,
        bytes.fromhex("00008052"),
        bytes.fromhex("c0035fd6"),
        "exit(0) wrapper -> ret",
    ),
]


def copy_zip_info(info: zipfile.ZipInfo) -> zipfile.ZipInfo:
    copied = zipfile.ZipInfo(info.filename, info.date_time)
    copied.comment = info.comment
    copied.extra = info.extra
    copied.internal_attr = info.internal_attr
    copied.external_attr = info.external_attr
    copied.create_system = info.create_system
    copied.create_version = info.create_version
    copied.extract_version = info.extract_version
    copied.flag_bits = info.flag_bits
    copied.volume = info.volume
    copied.compress_type = info.compress_type
    return copied


def apply_patches(data: bytes, patches: Iterable[Patch], strict: bool) -> bytes:
    patched = bytearray(data)
    for patch in patches:
        current = bytes(patched[patch.offset : patch.offset + len(patch.original)])
        if current == patch.patched:
            print(f"[OK]    {patch.target} 0x{patch.offset:x} {patch.label}: already patched")
            continue
        if current != patch.original:
            message = (
                f"{patch.target} 0x{patch.offset:x} {patch.label}: expected "
                f"{patch.original.hex()} or {patch.patched.hex()}, got {current.hex()}"
            )
            if strict:
                raise RuntimeError(message)
            print(f"[WARN]  {message}")
            continue
        patched[patch.offset : patch.offset + len(patch.original)] = patch.patched
        print(
            f"[PATCH] {patch.target} 0x{patch.offset:x} {patch.label}: "
            f"{patch.original.hex()} -> {patch.patched.hex()}"
        )
    return bytes(patched)


def patch_info_plist(data: bytes) -> bytes:
    plist = plistlib.loads(data)
    if plist.get("UISupportsTrueScreenSizeOnMac") is True:
        print("[OK]    Info.plist UISupportsTrueScreenSizeOnMac: already true")
        return data
    plist["UISupportsTrueScreenSizeOnMac"] = True
    fmt = plistlib.FMT_BINARY if data.startswith(b"bplist00") else plistlib.FMT_XML
    print("[PATCH] Info.plist UISupportsTrueScreenSizeOnMac: set true")
    return plistlib.dumps(plist, fmt=fmt, sort_keys=False)


def build(input_ipa: Path, output_ipa: Path, strict: bool) -> None:
    if output_ipa.exists():
        raise FileExistsError(output_ipa)
    output_ipa.parent.mkdir(parents=True, exist_ok=True)

    patches_by_target: dict[str, list[Patch]] = {}
    for patch in PATCHES:
        patches_by_target.setdefault(patch.target, []).append(patch)

    with zipfile.ZipFile(input_ipa, "r") as zin, zipfile.ZipFile(output_ipa, "w") as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename in patches_by_target:
                data = apply_patches(data, patches_by_target[info.filename], strict)
            elif info.filename == INFO_PLIST:
                data = patch_info_plist(data)
            zout.writestr(copy_zip_info(info), data)

    print(output_ipa)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("input_ipa", type=Path)
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("out/com.epicgames.FortniteGame_40.40.1_und3fined_macos_fixed_v11_v10_exitwrapper_ret.ipa"),
    )
    parser.add_argument("--no-strict", action="store_true")
    args = parser.parse_args()
    build(args.input_ipa, args.output, strict=not args.no_strict)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
