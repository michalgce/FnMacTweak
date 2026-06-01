#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from analyze_fortnite_static_context import decode_bl, load_main_macho, section_for_vm
from scan_fortnite_offsets import MAIN_IMAGE_OFFSET_BASE, MachO64, hx


DEFAULT_OUTPUT = Path("out/fortnite-ios-40.41-callers.json")


def insn_at(macho: MachO64, file_offset: int) -> Optional[int]:
    if file_offset < 0 or file_offset + 4 > len(macho.data):
        return None
    return struct.unpack_from("<I", macho.data, file_offset)[0]


def scan_callers(macho: MachO64, target_offsets: Sequence[int]) -> List[Dict[str, Any]]:
    text = macho.section("__TEXT", "__text")
    if not text:
        return []

    targets = {MAIN_IMAGE_OFFSET_BASE + offset: offset for offset in target_offsets}
    start_file = text.offset
    end_file = min(text.offset + text.size, len(macho.data))
    callers: List[Dict[str, Any]] = []

    file_offset = start_file
    while file_offset + 4 <= end_file:
        pc = macho.file_to_vm(file_offset)
        if pc is None:
            file_offset += 4
            continue

        insn = insn_at(macho, file_offset)
        if insn is None:
            break

        target_vmaddr = decode_bl(insn, pc)
        if target_vmaddr in targets:
            caller_function = macho.function_for_vm(pc) or pc
            callers.append(
                {
                    "target_vmaddr": hx(target_vmaddr),
                    "target_image_offset": hx(macho.image_offset(target_vmaddr)),
                    "target_image_offset_value": macho.image_offset(target_vmaddr),
                    "target_region": section_for_vm(macho, target_vmaddr),
                    "call_instruction_vmaddr": hx(pc),
                    "call_instruction_image_offset": hx(macho.image_offset(pc)),
                    "call_instruction_image_offset_value": macho.image_offset(pc),
                    "caller_function_vmaddr": hx(caller_function),
                    "caller_function_image_offset": hx(macho.image_offset(caller_function)),
                    "caller_function_image_offset_value": macho.image_offset(caller_function),
                    "caller_region": section_for_vm(macho, caller_function),
                }
            )

        file_offset += 4

    callers.sort(
        key=lambda item: (
            item["target_image_offset_value"],
            item["caller_function_image_offset_value"],
            item["call_instruction_image_offset_value"],
        )
    )
    return callers


def build_report(args: argparse.Namespace) -> Dict[str, Any]:
    ipa_path = Path(args.ipa).expanduser()
    macho = load_main_macho(ipa_path)
    target_offsets = [int(value, 0) for value in args.target]
    callers = scan_callers(macho, target_offsets)

    return {
        "schema": "fortnite-ios-callers-v1",
        "input_ipa": str(ipa_path),
        "main_uuid": macho.uuid,
        "main_cryptid": macho.cryptid,
        "image_offset_base": hx(MAIN_IMAGE_OFFSET_BASE),
        "targets": [
            {
                "image_offset": hx(offset),
                "image_offset_value": offset,
                "vmaddr": hx(MAIN_IMAGE_OFFSET_BASE + offset),
                "region": section_for_vm(macho, MAIN_IMAGE_OFFSET_BASE + offset),
            }
            for offset in target_offsets
        ],
        "callers": callers,
        "notes": [
            "This scan finds direct ARM64 BL callsites only.",
            "Indirect calls through vtables, function pointers, and branches are not resolved.",
            "Runtime address is dyld main header plus image_offset for the main executable.",
        ],
    }


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Find direct ARM64 BL callers for main-executable image offsets."
    )
    parser.add_argument("ipa", help="Path to the Fortnite IPA")
    parser.add_argument(
        "--target",
        action="append",
        required=True,
        help="Target main-executable image offset, e.g. 0x038f56e0. Repeatable.",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=str(DEFAULT_OUTPUT),
        help=f"Output JSON path (default: {DEFAULT_OUTPUT})",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    report = build_report(args)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"wrote {output}")
    print(f"targets: {len(report['targets'])}")
    print(f"callers: {len(report['callers'])}")
    print(f"main uuid: {report['main_uuid']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
