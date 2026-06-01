#!/usr/bin/env python3
from __future__ import annotations

import argparse
import bisect
import json
import struct
import sys
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from scan_fortnite_offsets import (
    MAIN_EXECUTABLE,
    MAIN_IMAGE_OFFSET_BASE,
    MachO64,
    decode_add_imm,
    decode_adr,
    decode_adrp,
    hx,
    read_ipa_member,
    sign_extend,
)


DEFAULT_CANDIDATES = Path("out/fortnite-ios-40.41-offset-candidates.json")
DEFAULT_OUTPUT = Path("out/fortnite-ios-40.41-static-context.json")
DEFAULT_MAX_FUNCTION_BYTES = 0x4000
DEFAULT_ADRP_LOOKAHEAD = 48


def decode_bl(insn: int, pc: int) -> Optional[int]:
    if (insn & 0xFC000000) != 0x94000000:
        return None
    imm = sign_extend(insn & 0x03FFFFFF, 26) << 2
    return pc + imm


def decode_load_store_unsigned(insn: int) -> Optional[Tuple[str, int, int, int, int]]:
    if (insn & 0x3B000000) != 0x39000000:
        return None
    size = (insn >> 30) & 0x3
    opc = (insn >> 22) & 0x3
    imm12 = (insn >> 10) & 0xFFF
    rn = (insn >> 5) & 0x1F
    rt = insn & 0x1F
    width = 1 << size
    access = "load" if opc in (1, 2, 3) else "store"
    return access, rn, rt, imm12 * width, width


def section_for_vm(macho: MachO64, vmaddr: int) -> Optional[str]:
    for section in macho.sections:
        if section.addr <= vmaddr < section.addr + section.size:
            return f"{section.segname},{section.sectname}"
    for segment in macho.segments:
        if segment.vmaddr <= vmaddr < segment.vmaddr + segment.vmsize:
            return segment.name
    return None


def is_known_vm(macho: MachO64, vmaddr: int) -> bool:
    return section_for_vm(macho, vmaddr) is not None


def function_end(macho: MachO64, start: int, max_bytes: int) -> int:
    starts = macho.function_starts
    index = bisect.bisect_right(starts, start)
    if index < len(starts):
        return min(starts[index], start + max_bytes)
    return start + max_bytes


def cstring_preview(macho: MachO64, vmaddr: int, limit: int = 96) -> Optional[str]:
    file_offset = macho.vm_to_file(vmaddr)
    if file_offset is None or file_offset >= len(macho.data):
        return None
    raw = macho.data[file_offset : min(file_offset + limit, len(macho.data))]
    if b"\x00" in raw:
        raw = raw.split(b"\x00", 1)[0]
    if len(raw) < 4:
        return None
    printable = sum(1 for b in raw if b in b"\t\r\n" or 0x20 <= b < 0x7F)
    if printable < max(4, int(len(raw) * 0.85)):
        return None
    return raw.decode("utf-8", "replace")


def insn_at(macho: MachO64, file_offset: int) -> Optional[int]:
    if file_offset < 0 or file_offset + 4 > len(macho.data):
        return None
    return struct.unpack_from("<I", macho.data, file_offset)[0]


def make_ref(
    macho: MachO64,
    kind: str,
    instruction_vmaddr: int,
    target: int,
    detail: str,
) -> Optional[Dict[str, Any]]:
    if not is_known_vm(macho, target):
        return None
    preview = cstring_preview(macho, target)
    return {
        "kind": kind,
        "detail": detail,
        "instruction_vmaddr": hx(instruction_vmaddr),
        "instruction_image_offset": hx(macho.image_offset(instruction_vmaddr)),
        "target_vmaddr": hx(target),
        "target_image_offset": hx(macho.image_offset(target)),
        "target_image_offset_value": macho.image_offset(target),
        "target_region": section_for_vm(macho, target),
        "target_string": preview,
    }


def scan_adrp_window(
    macho: MachO64,
    function_file_end: int,
    adrp_file_offset: int,
    adrp_pc: int,
    reg: int,
    page: int,
    max_lookahead: int = DEFAULT_ADRP_LOOKAHEAD,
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
                target = base + imm
                derived_regs[rd] = target
                ref = make_ref(
                    macho,
                    "ADRP+ADD",
                    pc,
                    target,
                    f"x{rd}=x{rn}+0x{imm:x}",
                )
                if ref:
                    refs.append(ref)
            else:
                derived_regs.pop(rd, None)
            continue

        ls = decode_load_store_unsigned(insn)
        if ls:
            access, rn, rt, imm, width = ls
            base = derived_regs.get(rn)
            if base is not None:
                target = base + imm
                ref = make_ref(
                    macho,
                    f"ADRP+{access.upper()}",
                    pc,
                    target,
                    f"{access} x{rt}, [x{rn}+0x{imm:x}], width={width}",
                )
                if ref:
                    refs.append(ref)
            if access == "load":
                derived_regs.pop(rt, None)

    return refs


def scan_function_context(
    macho: MachO64,
    function_vmaddr: int,
    max_bytes: int,
) -> Dict[str, Any]:
    start = function_vmaddr
    end = function_end(macho, start, max_bytes)
    start_file = macho.vm_to_file(start)
    end_file = macho.vm_to_file(end)
    if start_file is None:
        return {"error": "function start has no file offset"}
    if end_file is None:
        end_file = min(start_file + max_bytes, len(macho.data))

    calls: List[Dict[str, Any]] = []
    data_refs: List[Dict[str, Any]] = []
    seen_refs: set[Tuple[str, int, int]] = set()

    file_offset = start_file
    while file_offset + 4 <= end_file:
        pc = macho.file_to_vm(file_offset)
        if pc is None:
            file_offset += 4
            continue
        insn = insn_at(macho, file_offset)
        if insn is None:
            break

        call_target = decode_bl(insn, pc)
        if call_target is not None:
            calls.append(
                {
                    "instruction_vmaddr": hx(pc),
                    "instruction_image_offset": hx(macho.image_offset(pc)),
                    "target_vmaddr": hx(call_target),
                    "target_image_offset": hx(macho.image_offset(call_target)),
                    "target_image_offset_value": macho.image_offset(call_target),
                    "target_function_vmaddr": hx(macho.function_for_vm(call_target)),
                    "target_region": section_for_vm(macho, call_target),
                }
            )

        adr = decode_adr(insn, pc)
        if adr:
            _reg, target = adr
            ref = make_ref(macho, "ADR", pc, target, f"x{_reg}=pc+imm")
            if ref:
                key = (ref["kind"], pc, target)
                if key not in seen_refs:
                    seen_refs.add(key)
                    data_refs.append(ref)

        adrp = decode_adrp(insn, pc)
        if adrp:
            reg, page = adrp
            for ref in scan_adrp_window(macho, end_file, file_offset, pc, reg, page):
                key = (
                    ref["kind"],
                    int(ref["instruction_vmaddr"], 16),
                    int(ref["target_vmaddr"], 16),
                )
                if key not in seen_refs:
                    seen_refs.add(key)
                    data_refs.append(ref)

        file_offset += 4

    return {
        "function_vmaddr": hx(start),
        "function_image_offset": hx(macho.image_offset(start)),
        "function_image_offset_value": macho.image_offset(start),
        "scan_end_vmaddr": hx(end),
        "scan_size": hx(end - start),
        "truncated": (end - start) >= max_bytes,
        "calls": calls,
        "data_refs": data_refs,
    }


def load_main_macho(ipa_path: Path) -> MachO64:
    with zipfile.ZipFile(ipa_path, "r") as zf:
        main_name, main_data = read_ipa_member(zf, MAIN_EXECUTABLE)
    return MachO64(main_name, main_data, MAIN_IMAGE_OFFSET_BASE)


def load_candidate_offsets(path: Path) -> List[Dict[str, Any]]:
    report = json.loads(path.read_text())
    by_offset: Dict[int, Dict[str, Any]] = {}
    for candidate in report.get("candidates", []):
        offset = candidate.get("image_offset_value")
        if offset is None:
            continue
        existing = by_offset.setdefault(
            int(offset),
            {
                "image_offset_value": int(offset),
                "image_offset": candidate.get("image_offset"),
                "labels": [],
                "anchors": [],
            },
        )
        label = candidate.get("label")
        if label and label not in existing["labels"]:
            existing["labels"].append(label)
        anchor = candidate.get("anchor")
        if anchor and anchor not in existing["anchors"]:
            existing["anchors"].append(anchor)
    return [by_offset[key] for key in sorted(by_offset)]


def build_report(args: argparse.Namespace) -> Dict[str, Any]:
    ipa_path = Path(args.ipa).expanduser()
    candidates_path = Path(args.candidates).expanduser()
    macho = load_main_macho(ipa_path)
    candidates = load_candidate_offsets(candidates_path)

    contexts: List[Dict[str, Any]] = []
    for candidate in candidates:
        function_vmaddr = MAIN_IMAGE_OFFSET_BASE + candidate["image_offset_value"]
        context = scan_function_context(macho, function_vmaddr, args.max_function_bytes)
        context["labels"] = candidate["labels"]
        context["anchors"] = candidate["anchors"]
        contexts.append(context)

    return {
        "schema": "fortnite-ios-static-context-v1",
        "input_ipa": str(ipa_path),
        "candidate_source": str(candidates_path),
        "main_uuid": macho.uuid,
        "main_cryptid": macho.cryptid,
        "image_offset_base": hx(MAIN_IMAGE_OFFSET_BASE),
        "max_function_bytes": hx(args.max_function_bytes),
        "adrp_lookahead": DEFAULT_ADRP_LOOKAHEAD,
        "contexts": contexts,
        "notes": [
            "Context data is static only and uses image offsets.",
            "Data refs are derived from local ADR/ADRP+ADD/LDR/STR windows.",
            "Calls are direct BL targets; indirect calls are not resolved.",
        ],
    }


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Analyze static call/data context around Fortnite offset candidates."
    )
    parser.add_argument("ipa", help="Path to the Fortnite IPA")
    parser.add_argument(
        "-c",
        "--candidates",
        default=str(DEFAULT_CANDIDATES),
        help=f"Candidate JSON from scan_fortnite_offsets.py (default: {DEFAULT_CANDIDATES})",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=str(DEFAULT_OUTPUT),
        help=f"Output JSON path (default: {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--max-function-bytes",
        type=lambda value: int(value, 0),
        default=DEFAULT_MAX_FUNCTION_BYTES,
        help=f"Maximum bytes to scan per function (default: {DEFAULT_MAX_FUNCTION_BYTES:#x})",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    report = build_report(args)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"wrote {output}")
    print(f"contexts: {len(report['contexts'])}")
    print(f"main uuid: {report['main_uuid']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
