#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from analyze_fortnite_static_context import (
    decode_bl,
    decode_load_store_unsigned,
    function_end,
    section_for_vm,
)
from scan_fortnite_offsets import (
    MAIN_IMAGE_OFFSET_BASE,
    MachO64,
    decode_add_imm,
    decode_adr,
    decode_adrp,
    hx,
)
from analyze_fortnite_static_context import load_main_macho


DEFAULT_OUTPUT = Path("out/fortnite-ios-40.41-data-xrefs.json")


def insn_at(macho: MachO64, file_offset: int) -> Optional[int]:
    if file_offset < 0 or file_offset + 4 > len(macho.data):
        return None
    return struct.unpack_from("<I", macho.data, file_offset)[0]


def access_covers_target(access_vmaddr: int, width: int, target_vmaddr: int) -> bool:
    return access_vmaddr <= target_vmaddr < access_vmaddr + max(width, 1)


def access_overlaps_range(
    access_vmaddr: int,
    width: int,
    range_start: int,
    range_end: int,
) -> bool:
    return access_vmaddr < range_end and access_vmaddr + max(width, 1) > range_start


def make_xref(
    macho: MachO64,
    kind: str,
    instruction_vmaddr: int,
    target_vmaddr: int,
    matched_vmaddr: int,
    detail: str,
    adrp_vmaddr: Optional[int] = None,
) -> Dict[str, Any]:
    function_vmaddr = macho.function_for_vm(instruction_vmaddr)
    return {
        "kind": kind,
        "detail": detail,
        "instruction_vmaddr": hx(instruction_vmaddr),
        "instruction_image_offset": hx(macho.image_offset(instruction_vmaddr)),
        "instruction_image_offset_value": macho.image_offset(instruction_vmaddr),
        "function_vmaddr": hx(function_vmaddr),
        "function_image_offset": hx(macho.image_offset(function_vmaddr)),
        "function_image_offset_value": macho.image_offset(function_vmaddr),
        "adrp_vmaddr": hx(adrp_vmaddr),
        "adrp_image_offset": hx(macho.image_offset(adrp_vmaddr)),
        "matched_vmaddr": hx(matched_vmaddr),
        "matched_image_offset": hx(macho.image_offset(matched_vmaddr)),
        "target_vmaddr": hx(target_vmaddr),
        "target_image_offset": hx(macho.image_offset(target_vmaddr)),
        "target_section": section_for_vm(macho, target_vmaddr),
    }


def scan_adrp_window_for_range(
    macho: MachO64,
    adrp_file_offset: int,
    adrp_pc: int,
    reg: int,
    page: int,
    range_start_vmaddr: int,
    range_end_vmaddr: int,
    function_file_end: int,
    max_lookahead: int,
) -> List[Dict[str, Any]]:
    refs: List[Dict[str, Any]] = []
    derived_regs: Dict[int, int] = {reg: page}

    for index in range(1, max_lookahead + 1):
        file_offset = adrp_file_offset + index * 4
        if file_offset + 4 > function_file_end:
            break

        pc = adrp_pc + index * 4
        insn = insn_at(macho, file_offset)
        if insn is None:
            break

        if decode_bl(insn, pc) is not None:
            for volatile_reg in range(19):
                derived_regs.pop(volatile_reg, None)
            continue

        add = decode_add_imm(insn)
        if add:
            rd, rn, imm = add
            base = derived_regs.get(rn)
            if base is not None:
                matched = base + imm
                derived_regs[rd] = matched
                if range_start_vmaddr <= matched < range_end_vmaddr:
                    refs.append(
                        make_xref(
                            macho,
                            "ADRP+ADD",
                            pc,
                            range_start_vmaddr,
                            matched,
                            f"x{rd}=x{rn}+0x{imm:x}",
                            adrp_pc,
                        )
                    )
            else:
                derived_regs.pop(rd, None)
            continue

        load_store = decode_load_store_unsigned(insn)
        if load_store:
            access, rn, rt, imm, width = load_store
            base = derived_regs.get(rn)
            if base is not None:
                matched = base + imm
                if access_overlaps_range(
                    matched,
                    width,
                    range_start_vmaddr,
                    range_end_vmaddr,
                ):
                    refs.append(
                        make_xref(
                            macho,
                            f"ADRP+{access.upper()}",
                            pc,
                            range_start_vmaddr,
                            matched,
                            f"{access} x{rt}, [x{rn}+0x{imm:x}], width={width}",
                            adrp_pc,
                        )
                    )
            if access == "load":
                derived_regs.pop(rt, None)

    return refs


def scan_range_xrefs(
    macho: MachO64,
    range_start_vmaddr: int,
    range_end_vmaddr: int,
    max_lookahead: int,
    max_function_bytes: int,
) -> List[Dict[str, Any]]:
    text = macho.section("__TEXT", "__text")
    if not text:
        return []

    start_file = text.offset
    end_file = min(text.offset + text.size, len(macho.data))
    refs: List[Dict[str, Any]] = []
    seen: set[Tuple[str, int, int]] = set()
    target_pages = set(
        range(
            range_start_vmaddr & ~0xFFF,
            ((range_end_vmaddr - 1) & ~0xFFF) + 0x1000,
            0x1000,
        )
    )

    file_offset = start_file
    while file_offset + 4 <= end_file:
        pc = macho.file_to_vm(file_offset)
        if pc is None:
            file_offset += 4
            continue

        insn = insn_at(macho, file_offset)
        if insn is None:
            break

        adr = decode_adr(insn, pc)
        if adr:
            reg, matched = adr
            if range_start_vmaddr <= matched < range_end_vmaddr:
                ref = make_xref(
                    macho,
                    "ADR",
                    pc,
                    range_start_vmaddr,
                    matched,
                    f"x{reg}=pc+imm",
                )
                key = (
                    ref["kind"],
                    ref["instruction_image_offset_value"],
                    ref["matched_image_offset"],
                )
                if key not in seen:
                    seen.add(key)
                    refs.append(ref)

        adrp = decode_adrp(insn, pc)
        if adrp:
            reg, page = adrp
            if page not in target_pages:
                file_offset += 4
                continue
            function_vmaddr = macho.function_for_vm(pc) or pc
            function_file_end = macho.vm_to_file(
                function_end(macho, function_vmaddr, max_function_bytes)
            )
            if function_file_end is None:
                function_file_end = min(file_offset + max_function_bytes, end_file)
            for ref in scan_adrp_window_for_range(
                macho,
                file_offset,
                pc,
                reg,
                page,
                range_start_vmaddr,
                range_end_vmaddr,
                min(function_file_end, end_file),
                max_lookahead,
            ):
                key = (
                    ref["kind"],
                    ref["instruction_image_offset_value"],
                    ref["matched_image_offset"],
                )
                if key not in seen:
                    seen.add(key)
                    refs.append(ref)

        file_offset += 4

    return refs


def scan_target_xrefs(
    macho: MachO64,
    target_vmaddr: int,
    max_lookahead: int,
    max_function_bytes: int,
) -> List[Dict[str, Any]]:
    return scan_range_xrefs(
        macho,
        target_vmaddr,
        target_vmaddr + 1,
        max_lookahead,
        max_function_bytes,
    )


def build_report(args: argparse.Namespace) -> Dict[str, Any]:
    ipa_path = Path(args.ipa).expanduser()
    macho = load_main_macho(ipa_path)
    ranges: List[Tuple[int, int, str]] = []
    for value in args.image_offset or []:
        image_offset = int(value, 0)
        ranges.append((image_offset, image_offset + 1, "point"))
    if args.range_start is not None:
        range_start = int(args.range_start, 0)
        range_size = int(args.range_size, 0)
        ranges.append((range_start, range_start + range_size, "range"))

    xrefs: List[Dict[str, Any]] = []

    for range_start, range_end, range_kind in ranges:
        range_start_vmaddr = MAIN_IMAGE_OFFSET_BASE + range_start
        range_end_vmaddr = MAIN_IMAGE_OFFSET_BASE + range_end
        target_refs = scan_range_xrefs(
            macho,
            range_start_vmaddr,
            range_end_vmaddr,
            args.max_lookahead,
            args.max_function_bytes,
        )
        for ref in target_refs:
            ref["requested_kind"] = range_kind
            ref["requested_image_offset"] = hx(range_start)
            ref["requested_image_offset_value"] = range_start
            ref["requested_range_end_image_offset"] = hx(range_end)
            ref["requested_range_end_image_offset_value"] = range_end
        xrefs.extend(target_refs)

    xrefs.sort(
        key=lambda ref: (
            ref["requested_image_offset_value"],
            ref["function_image_offset_value"] or 0,
            ref["instruction_image_offset_value"] or 0,
            ref["kind"],
        )
    )

    return {
        "schema": "fortnite-ios-data-xrefs-v1",
        "input_ipa": str(ipa_path),
        "main_uuid": macho.uuid,
        "main_cryptid": macho.cryptid,
        "image_offset_base": hx(MAIN_IMAGE_OFFSET_BASE),
        "max_lookahead": args.max_lookahead,
        "max_function_bytes": hx(args.max_function_bytes),
        "targets": [
            {
                "kind": range_kind,
                "image_offset": hx(range_start),
                "image_offset_value": range_start,
                "range_end_image_offset": hx(range_end),
                "range_end_image_offset_value": range_end,
                "vmaddr": hx(MAIN_IMAGE_OFFSET_BASE + range_start),
                "range_end_vmaddr": hx(MAIN_IMAGE_OFFSET_BASE + range_end),
                "section": section_for_vm(
                    macho,
                    MAIN_IMAGE_OFFSET_BASE + range_start,
                ),
            }
            for range_start, range_end, range_kind in ranges
        ],
        "xrefs": xrefs,
        "notes": [
            "This is a static scan over __TEXT,__text.",
            "It resolves ADR and local ADRP+ADD/LDR/STR unsigned-immediate windows.",
            "Runtime address is dyld main header plus image_offset for the main executable.",
        ],
    }


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Find static ARM64 data xrefs to image offsets in Fortnite Mach-O."
    )
    parser.add_argument("ipa", help="Path to the Fortnite IPA")
    parser.add_argument(
        "--image-offset",
        action="append",
        help="Target main-executable image offset, e.g. 0x13affac0. Repeatable.",
    )
    parser.add_argument(
        "--range-start",
        help="Start image offset for a range scan, e.g. 0x13aff800.",
    )
    parser.add_argument(
        "--range-size",
        default="0x800",
        help="Range size for --range-start (default: 0x800).",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=str(DEFAULT_OUTPUT),
        help=f"Output JSON path (default: {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--max-lookahead",
        type=int,
        default=48,
        help="Instruction lookahead after ADRP (default: 48)",
    )
    parser.add_argument(
        "--max-function-bytes",
        type=lambda value: int(value, 0),
        default=0x8000,
        help="Maximum function window used to bound ADRP lookahead (default: 0x8000)",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    if not args.image_offset and args.range_start is None:
        raise SystemExit("provide --image-offset or --range-start")
    report = build_report(args)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"wrote {output}")
    print(f"targets: {len(report['targets'])}")
    print(f"xrefs: {len(report['xrefs'])}")
    print(f"main uuid: {report['main_uuid']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
