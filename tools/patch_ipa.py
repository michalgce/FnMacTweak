#!/usr/bin/env python3
"""Patch the known Fortnite 40.41 Mac compatibility bytes inside an IPA.

IPA files are ZIP archives. This script rewrites the input IPA to a new IPA,
patches only the configured files, copies every other ZIP member as-is, and
never overwrites the original input file.
"""

from __future__ import annotations

import argparse
import plistlib
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


TEXT_VMADDR = 0x4000
TEXT_FILEOFF = 0x4000

MAIN_EXECUTABLE_TARGET = (
    "Payload/FortniteClient-IOS-Shipping.app/FortniteClient-IOS-Shipping"
)
MARKETPLACE_TARGET = (
    "Payload/FortniteClient-IOS-Shipping.app/Frameworks/"
    "MarketplaceKitWrapper.framework/MarketplaceKitWrapper"
)
INFO_PLIST_TARGET = "Payload/FortniteClient-IOS-Shipping.app/Info.plist"
PROVISION_TARGET = "Payload/FortniteClient-IOS-Shipping.app/embedded.mobileprovision"

PROVISION_ENTITLEMENTS = (
    "com.apple.developer.kernel.extended-virtual-addressing",
    "com.apple.developer.kernel.increased-memory-limit",
)

MARKETPLACE_PATCHES = {
    0x65A4: ("40040036", "22000014", "getCurrent fallback force"),
    0x7B24: ("80040036", "24000014", "force secondary fallback branch"),
    0x999C: ("a0180036", "c5000014", "force tertiary fallback branch"),
}

MAIN_EXECUTABLE_PATCHES = {
    0x029BBAC0: (
        "ffc300d1",
        "c0035fd6",
        "FPlatformMisc::RequestExit -> ret",
    ),
    0x029BBB5C: (
        "ffc300d1",
        "c0035fd6",
        "FPlatformMisc::RequestExitWithStatus -> ret",
    ),
    0x0BC7A1E7: (
        "6973694f534170704f6e4d616300",
        "697350726f787900000000000000",
        "__objc_methname isiOSAppOnMac -> isProxy",
    ),
    0x0BEF8D9C: (
        "6973694f534170704f6e4d616300",
        "697350726f787900000000000000",
        "__cstring isiOSAppOnMac -> isProxy",
    ),
    0x0BEF8DC9: (
        "69734d6163436174616c79737441707000",
        "697350726f787900000000000000000000",
        "__cstring isMacCatalystApp -> isProxy",
    ),
    0x0081948C: (
        "22198052",
        "02198052",
        "IOS background download success status 201 -> 200",
    ),
    0x042A4530: (
        "ffc301d1",
        "c0035fd6",
        "UnrealLaunchDaemon directlaunch callback -> ret",
    ),
    0x00685E2C: (
        "00008052",
        "c0035fd6",
        "exit(0) wrapper -> ret",
    ),
}


@dataclass(frozen=True)
class Patch:
    va: int
    original: bytes
    patched: bytes
    label: str

    @property
    def file_offset(self) -> int:
        return TEXT_FILEOFF + (self.va - TEXT_VMADDR)


@dataclass
class PatchStats:
    applied: int = 0
    already_patched: int = 0
    unexpected: int = 0


def parse_hex_bytes(value: str, field_name: str) -> bytes:
    compact = value.replace(" ", "").replace("_", "").strip()
    if len(compact) % 2:
        raise ValueError(f"{field_name} must contain an even number of hex digits")
    try:
        return bytes.fromhex(compact)
    except ValueError as exc:
        raise ValueError(f"{field_name} is not valid hex: {value!r}") from exc


def normalize_patch(va: int, original_hex: str, patched_hex: str, label: str) -> Patch:
    original = parse_hex_bytes(original_hex, "original")
    patched = parse_hex_bytes(patched_hex, "patched")
    if len(original) != len(patched):
        raise ValueError(
            f"patch at 0x{va:x} has different lengths: "
            f"{len(original)} original bytes vs {len(patched)} patched bytes"
        )
    return Patch(va=va, original=original, patched=patched, label=label)


def build_patch_plan() -> dict[str, list[Patch]]:
    return {
        MAIN_EXECUTABLE_TARGET: [
            normalize_patch(va, original_hex, patched_hex, label)
            for va, (original_hex, patched_hex, label) in MAIN_EXECUTABLE_PATCHES.items()
        ],
        MARKETPLACE_TARGET: [
            normalize_patch(va, original_hex, patched_hex, label)
            for va, (original_hex, patched_hex, label) in MARKETPLACE_PATCHES.items()
        ],
    }


def copy_zip_info(info: zipfile.ZipInfo) -> zipfile.ZipInfo:
    copied = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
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
    if hasattr(info, "_compresslevel"):
        copied._compresslevel = info._compresslevel
    return copied


def apply_patches(data: bytes, patches: Iterable[Patch]) -> tuple[bytes, PatchStats]:
    patched_data = bytearray(data)
    stats = PatchStats()

    for patch in sorted(patches, key=lambda item: item.va):
        start = patch.file_offset
        end = start + len(patch.original)
        if start < 0 or end > len(patched_data):
            print(
                f"[ERROR] 0x{patch.va:x} {patch.label}: offset 0x{start:x} is outside target file",
                file=sys.stderr,
            )
            stats.unexpected += 1
            continue

        current = bytes(patched_data[start:end])
        if current == patch.patched:
            print(f"[OK]    0x{patch.va:x} {patch.label}: already patched")
            stats.already_patched += 1
        elif current == patch.original:
            patched_data[start:end] = patch.patched
            print(
                f"[PATCH] 0x{patch.va:x} {patch.label}: "
                f"{patch.original.hex()} -> {patch.patched.hex()}"
            )
            stats.applied += 1
        else:
            print(
                f"[WARN]  0x{patch.va:x} {patch.label}: expected "
                f"{patch.original.hex()} or {patch.patched.hex()}, got {current.hex()}",
                file=sys.stderr,
            )
            stats.unexpected += 1

    return bytes(patched_data), stats


def patch_info_plist(data: bytes) -> tuple[bytes, PatchStats]:
    stats = PatchStats()
    plist = plistlib.loads(data)

    if plist.get("UISupportsTrueScreenSizeOnMac") is True:
        print("[OK]    Info.plist UISupportsTrueScreenSizeOnMac: already true")
        stats.already_patched += 1
        return data, stats

    plist["UISupportsTrueScreenSizeOnMac"] = True
    fmt = plistlib.FMT_BINARY if data.startswith(b"bplist00") else plistlib.FMT_XML
    print("[PATCH] Info.plist UISupportsTrueScreenSizeOnMac: set true")
    stats.applied += 1
    return plistlib.dumps(plist, fmt=fmt, sort_keys=False), stats


def patch_embedded_mobileprovision(data: bytes) -> tuple[bytes, PatchStats]:
    stats = PatchStats()

    xml_start = data.find(b"<?xml")
    xml_end_marker = b"</plist>"
    xml_end = data.rfind(xml_end_marker)
    if xml_start < 0 or xml_end < 0:
        print(
            "[WARN]  embedded.mobileprovision: could not locate XML plist section",
            file=sys.stderr,
        )
        stats.unexpected += 1
        return data, stats

    xml_end += len(xml_end_marker)
    try:
        xml = data[xml_start:xml_end].decode("utf-8")
    except UnicodeDecodeError:
        print(
            "[WARN]  embedded.mobileprovision: XML plist is not valid UTF-8",
            file=sys.stderr,
        )
        stats.unexpected += 1
        return data, stats

    if all(key in xml for key in PROVISION_ENTITLEMENTS):
        print("[OK]    embedded.mobileprovision kernel entitlements: already present")
        stats.already_patched += 1
        return data, stats

    entitlements_key = xml.find("<key>Entitlements</key>")
    if entitlements_key < 0:
        print(
            "[WARN]  embedded.mobileprovision: Entitlements key not found",
            file=sys.stderr,
        )
        stats.unexpected += 1
        return data, stats

    dict_open = xml.find("<dict>", entitlements_key)
    dict_close = xml.find("</dict>", dict_open)
    if dict_open < 0 or dict_close < 0:
        print(
            "[WARN]  embedded.mobileprovision: Entitlements dict not found",
            file=sys.stderr,
        )
        stats.unexpected += 1
        return data, stats

    patch = "".join(
        f"\n\t\t<key>{key}</key>\n\t\t<true/>" for key in PROVISION_ENTITLEMENTS if key not in xml
    )
    patched_xml = xml[:dict_close] + patch + xml[dict_close:]
    patched_data = data[:xml_start] + patched_xml.encode("utf-8") + data[xml_end:]
    print("[PATCH] embedded.mobileprovision: add kernel memory entitlements")
    stats.applied += 1
    return patched_data, stats


def make_default_output_path(input_path: Path) -> Path:
    return input_path.with_name(f"{input_path.stem}_patched{input_path.suffix}")


def patch_ipa(input_path: Path, output_path: Path, strict: bool) -> PatchStats:
    if not input_path.is_file():
        raise FileNotFoundError(input_path)
    if input_path.resolve() == output_path.resolve():
        raise ValueError("output path must be different from input path")

    patch_plan = build_patch_plan()
    expected_targets = set(patch_plan)
    expected_targets.add(INFO_PLIST_TARGET)
    targets_seen: set[str] = set()
    total_stats = PatchStats()

    with zipfile.ZipFile(input_path, "r") as z_in:
        with zipfile.ZipFile(output_path, "w") as z_out:
            for info in z_in.infolist():
                data = z_in.read(info.filename)
                out_info = copy_zip_info(info)

                if info.filename in patch_plan:
                    targets_seen.add(info.filename)
                    print(f"Target: {info.filename}")
                    data, stats = apply_patches(data, patch_plan[info.filename])
                    total_stats.applied += stats.applied
                    total_stats.already_patched += stats.already_patched
                    total_stats.unexpected += stats.unexpected

                if info.filename == INFO_PLIST_TARGET:
                    targets_seen.add(INFO_PLIST_TARGET)
                    print(f"Target: {INFO_PLIST_TARGET}")
                    data, stats = patch_info_plist(data)
                    total_stats.applied += stats.applied
                    total_stats.already_patched += stats.already_patched
                    total_stats.unexpected += stats.unexpected

                if info.filename == PROVISION_TARGET:
                    targets_seen.add(PROVISION_TARGET)
                    print(f"Target: {PROVISION_TARGET}")
                    data, stats = patch_embedded_mobileprovision(data)
                    total_stats.applied += stats.applied
                    total_stats.already_patched += stats.already_patched
                    total_stats.unexpected += stats.unexpected

                z_out.writestr(out_info, data)

            z_out.comment = z_in.comment

    if PROVISION_TARGET not in targets_seen:
        print(
            "[INFO]  embedded.mobileprovision not present in IPA; "
            "sideload tools usually create it during install"
        )

    missing_targets = expected_targets - targets_seen
    if missing_targets:
        try:
            output_path.unlink()
        except FileNotFoundError:
            pass
        raise RuntimeError(f"target file(s) not found in IPA: {', '.join(sorted(missing_targets))}")

    if strict and total_stats.unexpected:
        try:
            output_path.unlink()
        except FileNotFoundError:
            pass
        raise RuntimeError("strict mode refused to write an IPA with unexpected bytes")

    return total_stats


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Patch known Fortnite 40.41 Mac compatibility bytes inside an IPA."
    )
    parser.add_argument("input_ipa", type=Path, help="input .ipa file")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="output .ipa path; defaults to INPUT_STEM_patched.ipa",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="fail if any configured patch does not match original or patched bytes",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    input_path = args.input_ipa
    output_path = args.output or make_default_output_path(input_path)

    try:
        stats = patch_ipa(input_path=input_path, output_path=output_path, strict=args.strict)
    except Exception as exc:
        print(f"patch_ipa.py: error: {exc}", file=sys.stderr)
        return 1

    print(
        f"Saved: {output_path} "
        f"(applied={stats.applied}, already_patched={stats.already_patched}, "
        f"unexpected={stats.unexpected})"
    )
    if stats.unexpected:
        print("Review warnings above; the IPA version may not match this patch set.", file=sys.stderr)
    return 0 if not args.strict or stats.unexpected == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
