#!/usr/bin/env python3
from __future__ import annotations

import argparse
import shutil
import struct
import sys
from pathlib import Path


MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B

MAIN_IMAGE_OFFSET_BASE = 0x100000000
EXPECTED_UUID = "933CF069-FE48-3F86-8A57-833BB43727AB"

PATCHES = [
    {
        "name": "background_http_success_register",
        "image_offset": 0x0199AEFC,
        "expected": 0x1A9F27F4,     # cset w20, lo
        "replacement": 0x52800034,  # mov w20, #1
    },
    {
        "name": "background_http_success_callback",
        "image_offset": 0x0199AFC8,
        "expected": 0x52000281,     # eor w1, w20, #1
        "replacement": 0x52800021,  # mov w1, #1
    },
    {
        "name": "bps_accept_downloaded_temp_file",
        "image_offset": 0x026EC15C,
        "expected": 0x54001648,     # b.hi failed-chunk path
        "replacement": 0xD503201F,  # nop
    },
]


def read_u32(data: bytes, offset: int, endian: str = "<") -> int:
    return struct.unpack_from(f"{endian}I", data, offset)[0]


def format_uuid(raw: bytes) -> str:
    parts = (
        raw[0:4].hex(),
        raw[4:6].hex(),
        raw[6:8].hex(),
        raw[8:10].hex(),
        raw[10:16].hex(),
    )
    return "-".join(parts).upper()


def iter_slices(data: bytes) -> list[tuple[int, int]]:
    magic = read_u32(data, 0, ">")
    if magic in (FAT_MAGIC, FAT_CIGAM):
        endian = ">" if magic == FAT_MAGIC else "<"
        count = read_u32(data, 4, endian)
        slices: list[tuple[int, int]] = []
        for index in range(count):
            entry = 8 + index * 20
            offset = read_u32(data, entry + 8, endian)
            size = read_u32(data, entry + 12, endian)
            slices.append((offset, size))
        return slices
    return [(0, len(data))]


def find_patch_file_offsets(data: bytes, slice_offset: int) -> tuple[dict[int, int], str]:
    if read_u32(data, slice_offset) != MH_MAGIC_64:
        raise ValueError(f"slice at 0x{slice_offset:x} is not a little-endian Mach-O 64 binary")

    ncmds = read_u32(data, slice_offset + 16)
    command_offset = slice_offset + 32
    uuid = "<unknown>"
    patch_file_offsets: dict[int, int] = {}

    for _ in range(ncmds):
        cmd = read_u32(data, command_offset)
        cmdsize = read_u32(data, command_offset + 4)
        if cmd == LC_UUID:
            uuid = format_uuid(data[command_offset + 8:command_offset + 24])
        elif cmd == LC_SEGMENT_64:
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                "<QQQQ", data, command_offset + 24
            )
            for patch in PATCHES:
                patch_vmaddr = MAIN_IMAGE_OFFSET_BASE + patch["image_offset"]
                if vmaddr <= patch_vmaddr < vmaddr + vmsize:
                    relative = patch_vmaddr - vmaddr
                    if relative >= filesize:
                        raise ValueError(
                            f"{patch['name']} maps outside segment file range"
                        )
                    patch_file_offsets[patch["image_offset"]] = (
                        slice_offset + fileoff + relative
                    )
        command_offset += cmdsize

    if uuid != EXPECTED_UUID:
        raise ValueError(
            f"unexpected Mach-O UUID {uuid}; expected Fortnite 40.41 {EXPECTED_UUID}"
        )
    missing = [
        f"0x{patch['image_offset']:x}"
        for patch in PATCHES
        if patch["image_offset"] not in patch_file_offsets
    ]
    if missing:
        raise ValueError(
            "could not map background HTTP success patch offsets: "
            + ", ".join(missing)
        )
    return patch_file_offsets, uuid


def patch_binary(path: Path, dry_run: bool) -> int:
    data = bytearray(path.read_bytes())
    patched = 0

    for slice_offset, _size in iter_slices(data):
        patch_offsets, uuid = find_patch_file_offsets(data, slice_offset)
        slice_changed = False
        for patch in PATCHES:
            patch_offset = patch_offsets[patch["image_offset"]]
            original = struct.unpack_from("<I", data, patch_offset)[0]
            if original == patch["replacement"]:
                print(
                    f"{path}: already patched {patch['name']} "
                    f"slice=0x{slice_offset:x} uuid={uuid}"
                )
                continue
            if original != patch["expected"]:
                raise ValueError(
                    f"{path}: unexpected instruction for {patch['name']} "
                    f"at file offset 0x{patch_offset:x}: 0x{original:08x}, "
                    f"expected 0x{patch['expected']:08x}"
                )
            print(
                f"{path}: patch {patch['name']} slice=0x{slice_offset:x} "
                f"uuid={uuid} fileoff=0x{patch_offset:x} "
                f"0x{original:08x}->0x{patch['replacement']:08x}"
            )
            if not dry_run:
                struct.pack_into("<I", data, patch_offset, patch["replacement"])
            slice_changed = True
        if slice_changed:
            patched += 1

    if not dry_run and patched:
        backup = path.with_suffix(path.suffix + ".background-http-success.bak")
        if not backup.exists():
            shutil.copy2(path, backup)
            print(f"{path}: backup written to {backup}")
        path.write_bytes(data)
        print(f"{path}: wrote patched binary")

    return patched


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Patch Fortnite 40.41 BackgroundHttp success propagation before code signing."
        )
    )
    parser.add_argument("binary", type=Path, help="Path to FortniteClient-IOS-Shipping")
    parser.add_argument("--dry-run", action="store_true", help="Validate and print patch only")
    args = parser.parse_args()

    try:
        patched = patch_binary(args.binary, args.dry_run)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.dry_run:
        print(f"dry-run complete; patchable slices: {patched}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
