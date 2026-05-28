#!/usr/bin/env python3
"""Inject Frida Gadget into an IPA by adding an LC_LOAD_DYLIB command.

This intentionally does not sign the IPA. Use Sideloadly or another signer
after injection so the app, frameworks, and embedded Gadget are signed together.
"""

from __future__ import annotations

import argparse
import json
import plistlib
import struct
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path


MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
LC_LOAD_DYLIB = 0xC

APP_PREFIX = "Payload/FortniteClient-IOS-Shipping.app/"
EXECUTABLE = APP_PREFIX + "FortniteClient-IOS-Shipping"
INFO_PLIST = APP_PREFIX + "Info.plist"
FRAMEWORKS_PREFIX = APP_PREFIX + "Frameworks/"
GADGET_MEMBER = FRAMEWORKS_PREFIX + "FridaGadget.dylib"
GADGET_CONFIG_MEMBER = FRAMEWORKS_PREFIX + "FridaGadget.config"
GADGET_LOAD_PATH = "@executable_path/Frameworks/FridaGadget.dylib"


@dataclass
class MachOHeader:
    header_offset: int
    ncmds: int
    sizeofcmds: int
    commands_offset: int
    commands_end: int
    first_section_offset: int


def align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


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


def parse_thin_macho_header(data: bytes, header_offset: int = 0) -> MachOHeader:
    if len(data) < header_offset + 32:
        raise ValueError("file is too small for a Mach-O 64 header")

    magic = struct.unpack_from("<I", data, header_offset)[0]
    if magic != MH_MAGIC_64:
        raise ValueError(f"expected MH_MAGIC_64 at 0x{header_offset:x}, got 0x{magic:x}")

    _magic, _cputype, _cpusubtype, _filetype, ncmds, sizeofcmds, _flags, _reserved = (
        struct.unpack_from("<IiiIIIII", data, header_offset)
    )
    commands_offset = header_offset + 32
    commands_end = commands_offset + sizeofcmds
    if commands_end > len(data):
        raise ValueError("load commands extend past end of file")

    cursor = commands_offset
    first_section_offset: int | None = None
    for index in range(ncmds):
        if cursor + 8 > len(data):
            raise ValueError(f"load command {index} header is out of range")
        cmd, cmdsize = struct.unpack_from("<II", data, cursor)
        if cmdsize < 8 or cursor + cmdsize > len(data):
            raise ValueError(f"load command {index} has invalid size {cmdsize}")
        if cmd == 0x19:  # LC_SEGMENT_64
            if cursor + 72 > len(data):
                raise ValueError(f"LC_SEGMENT_64 command {index} is truncated")
            fileoff, filesize = struct.unpack_from("<QQ", data, cursor + 40)
            if fileoff and filesize:
                candidate = int(fileoff)
                first_section_offset = (
                    candidate if first_section_offset is None else min(first_section_offset, candidate)
                )
        cursor += cmdsize

    if cursor != commands_end:
        raise ValueError("load command sizes do not match sizeofcmds")
    if first_section_offset is None:
        raise ValueError("could not find first file-backed segment")

    return MachOHeader(
        header_offset=header_offset,
        ncmds=ncmds,
        sizeofcmds=sizeofcmds,
        commands_offset=commands_offset,
        commands_end=commands_end,
        first_section_offset=first_section_offset,
    )


def has_load_dylib(data: bytes, header: MachOHeader, dylib_path: str) -> bool:
    expected = dylib_path.encode() + b"\0"
    cursor = header.commands_offset
    for _ in range(header.ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, cursor)
        if cmd == LC_LOAD_DYLIB and cmdsize >= 24:
            name_offset = struct.unpack_from("<I", data, cursor + 8)[0]
            start = cursor + name_offset
            end = cursor + cmdsize
            if start < end and data[start:end].split(b"\0", 1)[0] + b"\0" == expected:
                return True
        cursor += cmdsize
    return False


def add_load_dylib(data: bytes, dylib_path: str) -> tuple[bytes, bool]:
    header = parse_thin_macho_header(data)
    if has_load_dylib(data, header, dylib_path):
        return data, False

    name = dylib_path.encode("utf-8") + b"\0"
    cmdsize = align(24 + len(name), 8)
    free_space = header.first_section_offset - header.commands_end
    if free_space < cmdsize:
        raise ValueError(
            f"not enough Mach-O header padding: need {cmdsize} bytes, have {free_space}"
        )

    command = bytearray(cmdsize)
    struct.pack_into("<IIIIII", command, 0, LC_LOAD_DYLIB, cmdsize, 24, 2, 0, 0)
    command[24:24 + len(name)] = name

    patched = bytearray(data)
    patched[header.commands_end:header.commands_end + cmdsize] = command
    struct.pack_into("<II", patched, header.header_offset + 16, header.ncmds + 1, header.sizeofcmds + cmdsize)
    return bytes(patched), True


def gadget_config(code_signing: str, on_load: str, runtime: str) -> bytes:
    payload = {
        "runtime": runtime,
        "code_signing": code_signing,
        "interaction": {
            "type": "listen",
            "address": "127.0.0.1",
            "port": 27042,
            "on_load": on_load,
        }
    }
    return json.dumps(payload, indent=2).encode("utf-8") + b"\n"


def patch_info_plist(data: bytes, bundle_id: str | None = None) -> bytes:
    plist = plistlib.loads(data)
    if bundle_id:
        plist["CFBundleIdentifier"] = bundle_id
    plist["UISupportsTrueScreenSizeOnMac"] = True
    fmt = plistlib.FMT_BINARY if data.startswith(b"bplist00") else plistlib.FMT_XML
    return plistlib.dumps(plist, fmt=fmt, sort_keys=False)


def inject(
    input_ipa: Path,
    output_ipa: Path,
    gadget: Path,
    code_signing: str,
    on_load: str,
    runtime: str,
    bundle_id: str | None,
) -> None:
    if input_ipa.resolve() == output_ipa.resolve():
        raise ValueError("output IPA must be different from input IPA")
    if not input_ipa.is_file():
        raise FileNotFoundError(input_ipa)
    if not gadget.is_file():
        raise FileNotFoundError(gadget)

    seen_executable = False
    seen_info = False
    added_load_command = False

    with zipfile.ZipFile(input_ipa, "r") as z_in, zipfile.ZipFile(output_ipa, "w") as z_out:
        existing_names = set(z_in.namelist())
        for info in z_in.infolist():
            data = z_in.read(info.filename)
            out_info = copy_zip_info(info)

            if info.filename == EXECUTABLE:
                seen_executable = True
                data, added_load_command = add_load_dylib(data, GADGET_LOAD_PATH)
                if added_load_command:
                    out_info.external_attr = (0o755 << 16)
                    print(f"[PATCH] added LC_LOAD_DYLIB {GADGET_LOAD_PATH}")
                else:
                    print(f"[OK]    LC_LOAD_DYLIB already present: {GADGET_LOAD_PATH}")

            if info.filename == INFO_PLIST:
                seen_info = True
                data = patch_info_plist(data, bundle_id)
                print("[OK]    Info.plist UISupportsTrueScreenSizeOnMac=true")
                if bundle_id:
                    print(f"[OK]    Info.plist CFBundleIdentifier={bundle_id}")

            if info.filename not in {GADGET_MEMBER, GADGET_CONFIG_MEMBER}:
                z_out.writestr(out_info, data)

        if not seen_executable:
            raise RuntimeError(f"missing executable in IPA: {EXECUTABLE}")
        if not seen_info:
            raise RuntimeError(f"missing Info.plist in IPA: {INFO_PLIST}")

        gadget_info = zipfile.ZipInfo(GADGET_MEMBER)
        gadget_info.external_attr = 0o755 << 16
        gadget_info.compress_type = zipfile.ZIP_DEFLATED
        z_out.writestr(gadget_info, gadget.read_bytes())
        print(f"[ADD]   {GADGET_MEMBER}")

        config_info = zipfile.ZipInfo(GADGET_CONFIG_MEMBER)
        config_info.external_attr = 0o644 << 16
        config_info.compress_type = zipfile.ZIP_DEFLATED
        z_out.writestr(config_info, gadget_config(code_signing, on_load, runtime))
        print(f"[ADD]   {GADGET_CONFIG_MEMBER}")

        z_out.comment = z_in.comment

    print(f"Saved: {output_ipa}")
    if added_load_command or GADGET_MEMBER not in existing_names:
        print("Next: sign/install this IPA so FridaGadget.dylib is signed with the app.")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inject Frida Gadget into a Fortnite IPA.")
    parser.add_argument("input_ipa", type=Path)
    parser.add_argument("-o", "--output", type=Path, required=True)
    parser.add_argument(
        "--gadget",
        type=Path,
        default=Path("frida/frida-gadget-arm64.dylib"),
        help="Frida Gadget dylib to embed",
    )
    parser.add_argument(
        "--code-signing",
        choices=("optional", "required"),
        default="required",
        help=(
            "Frida Gadget code_signing mode. Use required on jailed iOS/iOS-on-Mac "
            "when optional crashes with CODESIGNING Invalid Page."
        ),
    )
    parser.add_argument(
        "--on-load",
        choices=("resume", "wait"),
        default="resume",
        help=(
            "Frida Gadget listen-mode startup behavior. Use wait to pause the "
            "app until a Frida client attaches and loads scripts."
        ),
    )
    parser.add_argument(
        "--runtime",
        choices=("qjs", "v8"),
        default="qjs",
        help="Frida JavaScript runtime. qjs avoids V8 JIT and is safer with strict code signing.",
    )
    parser.add_argument(
        "--bundle-id",
        help=(
            "Optional CFBundleIdentifier to write into Info.plist. This must match "
            "the suffix of application-identifier in the signing entitlements."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        inject(args.input_ipa, args.output, args.gadget, args.code_signing, args.on_load, args.runtime, args.bundle_id)
    except Exception as exc:
        print(f"inject_frida_gadget_ipa.py: error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
