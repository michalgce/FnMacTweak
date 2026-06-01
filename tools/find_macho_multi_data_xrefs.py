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
    load_main_macho,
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


def insn_at(macho: MachO64, file_offset: int) -> Optional[int]:
    if file_offset < 0 or file_offset + 4 > len(macho.data):
        return None
    return struct.unpack_from("<I", macho.data, file_offset)[0]


def make_xref(
    macho: MachO64,
    target_name: str,
    target_start: int,
    target_end: int,
    kind: str,
    instruction_vmaddr: int,
    matched_vmaddr: int,
    detail: str,
    adrp_vmaddr: Optional[int] = None,
) -> Dict[str, Any]:
    function_vmaddr = macho.function_for_vm(instruction_vmaddr)
    return {
        "target_name": target_name,
        "target_vmaddr": hx(target_start),
        "target_image_offset": hx(macho.image_offset(target_start)),
        "target_image_offset_value": macho.image_offset(target_start),
        "target_end_vmaddr": hx(target_end),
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
        "target_section": section_for_vm(macho, target_start),
    }


def overlaps(value: int, width: int, start: int, end: int) -> bool:
    return value < end and value + max(width, 1) > start


def targets_for_page(
    targets_by_page: Dict[int, List[Tuple[str, int, int]]],
    page: int,
) -> List[Tuple[str, int, int]]:
    return targets_by_page.get(page, [])


def scan(
    macho: MachO64,
    targets: Sequence[Tuple[str, int, int]],
    max_lookahead: int,
    max_function_bytes: int,
) -> List[Dict[str, Any]]:
    text = macho.section("__TEXT", "__text")
    if not text:
        return []

    targets_by_page: Dict[int, List[Tuple[str, int, int]]] = {}
    for name, start, end in targets:
        first_page = start & ~0xFFF
        last_page = (end - 1) & ~0xFFF
        page = first_page
        while page <= last_page:
            targets_by_page.setdefault(page, []).append((name, start, end))
            page += 0x1000

    refs: List[Dict[str, Any]] = []
    seen: set[Tuple[str, int, int, str]] = set()
    start_file = text.offset
    end_file = min(text.offset + text.size, len(macho.data))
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
            for name, start, end in targets_for_page(targets_by_page, matched & ~0xFFF):
                if start <= matched < end:
                    ref = make_xref(
                        macho, name, start, end, "ADR", pc, matched, f"x{reg}=pc+imm"
                    )
                    key = (name, ref["instruction_image_offset_value"], matched, "ADR")
                    if key not in seen:
                        seen.add(key)
                        refs.append(ref)

        adrp = decode_adrp(insn, pc)
        if adrp:
            reg, page = adrp
            page_targets = targets_for_page(targets_by_page, page)
            if not page_targets:
                file_offset += 4
                continue

            function_vmaddr = macho.function_for_vm(pc) or pc
            function_file_end = macho.vm_to_file(
                function_end(macho, function_vmaddr, max_function_bytes)
            )
            if function_file_end is None:
                function_file_end = min(file_offset + max_function_bytes, end_file)

            derived_regs: Dict[int, int] = {reg: page}
            look_file_end = min(function_file_end, end_file)
            for index in range(1, max_lookahead + 1):
                next_file = file_offset + index * 4
                if next_file + 4 > look_file_end:
                    break
                next_pc = pc + index * 4
                next_insn = insn_at(macho, next_file)
                if next_insn is None:
                    break

                if decode_bl(next_insn, next_pc) is not None:
                    for volatile_reg in range(19):
                        derived_regs.pop(volatile_reg, None)
                    continue

                add = decode_add_imm(next_insn)
                if add:
                    rd, rn, imm = add
                    base = derived_regs.get(rn)
                    if base is None:
                        derived_regs.pop(rd, None)
                        continue
                    matched = base + imm
                    derived_regs[rd] = matched
                    for name, start, end in targets_for_page(
                        targets_by_page, matched & ~0xFFF
                    ):
                        if start <= matched < end:
                            ref = make_xref(
                                macho,
                                name,
                                start,
                                end,
                                "ADRP+ADD",
                                next_pc,
                                matched,
                                f"x{rd}=x{rn}+0x{imm:x}",
                                pc,
                            )
                            key = (
                                name,
                                ref["instruction_image_offset_value"],
                                matched,
                                "ADRP+ADD",
                            )
                            if key not in seen:
                                seen.add(key)
                                refs.append(ref)
                    continue

                load_store = decode_load_store_unsigned(next_insn)
                if load_store:
                    access, rn, rt, imm, width = load_store
                    base = derived_regs.get(rn)
                    if base is not None:
                        matched = base + imm
                        for name, start, end in targets_for_page(
                            targets_by_page, matched & ~0xFFF
                        ):
                            if overlaps(matched, width, start, end):
                                ref = make_xref(
                                    macho,
                                    name,
                                    start,
                                    end,
                                    f"ADRP+{access.upper()}",
                                    next_pc,
                                    matched,
                                    f"{access} x{rt}, [x{rn}+0x{imm:x}], width={width}",
                                    pc,
                                )
                                key = (
                                    name,
                                    ref["instruction_image_offset_value"],
                                    matched,
                                    ref["kind"],
                                )
                                if key not in seen:
                                    seen.add(key)
                                    refs.append(ref)
                    if access == "load":
                        derived_regs.pop(rt, None)

        file_offset += 4

    refs.sort(
        key=lambda item: (
            item["target_image_offset_value"],
            item["function_image_offset_value"] or 0,
            item["instruction_image_offset_value"] or 0,
            item["kind"],
        )
    )
    return refs


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Find ARM64 data xrefs to many main-executable image offsets in one pass."
    )
    parser.add_argument("ipa", help="Path to the Fortnite IPA")
    parser.add_argument(
        "--target",
        action="append",
        required=True,
        help="name:image_offset:size, e.g. loaderrors:0xbcf150e:0xa",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="out/fortnite-ios-40.41-multi-data-xrefs.json",
    )
    parser.add_argument("--max-lookahead", type=int, default=96)
    parser.add_argument(
        "--max-function-bytes", type=lambda value: int(value, 0), default=0x10000
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    macho = load_main_macho(Path(args.ipa).expanduser())
    targets: List[Tuple[str, int, int]] = []
    for value in args.target:
        name, offset_text, size_text = value.rsplit(":", 2)
        offset = int(offset_text, 0)
        size = int(size_text, 0)
        start = MAIN_IMAGE_OFFSET_BASE + offset
        targets.append((name, start, start + size))

    refs = scan(macho, targets, args.max_lookahead, args.max_function_bytes)
    report: Dict[str, Any] = {
        "schema": "fortnite-ios-multi-data-xrefs-v1",
        "input_ipa": str(Path(args.ipa).expanduser()),
        "main_uuid": macho.uuid,
        "main_cryptid": macho.cryptid,
        "image_offset_base": hx(MAIN_IMAGE_OFFSET_BASE),
        "targets": [
            {
                "name": name,
                "image_offset": hx(start - MAIN_IMAGE_OFFSET_BASE),
                "image_offset_value": start - MAIN_IMAGE_OFFSET_BASE,
                "size": end - start,
                "section": section_for_vm(macho, start),
            }
            for name, start, end in targets
        ],
        "xrefs": refs,
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"wrote {output}")
    print(f"targets: {len(targets)}")
    print(f"xrefs: {len(refs)}")
    print(f"main uuid: {macho.uuid}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
