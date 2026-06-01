#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import struct
import sys
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from analyze_fortnite_static_context import (
    cstring_preview,
    decode_bl,
    load_main_macho,
    scan_function_context,
    section_for_vm,
)
from find_macho_callers import scan_callers
from find_macho_data_xrefs import scan_range_xrefs
from scan_fortnite_offsets import MAIN_IMAGE_OFFSET_BASE, MachO64, hx


DEFAULT_IPA = Path(
    "/Users/michalwitkowski/Downloads/"
    "com.epicgames.FortniteGame_40.41_und3fined_patched.ipa"
)
DEFAULT_OUTPUT_JSON = Path("out/socket-backtrace-callgraph-40.41.json")
DEFAULT_OUTPUT_MD = Path("out/socket-backtrace-callgraph-40.41.md")

DEFAULT_OFFSETS: Tuple[Tuple[int, str], ...] = (
    (0x42ED290, "STAT_IpConnection_SendToSocket"),
    (0x366610C, "UNetConnection::FlushNet"),
    (0x0D734B8, "UNetConnection::Tick"),
    (0x0D7AA44, "NetDriver TickFlush / NetworkOutgoing"),
)

DEFAULT_BACKTRACE_OFFSETS: Tuple[int, ...] = (
    0x2B4F660,
    0x42ED3DC,
    0x3666318,
    0x0D73B98,
    0x129A19C,
    0x0D7AB28,
    0x0D7D148,
    0x0D832C4,
    0x08FB04C,
    0x0D399E4,
    0x0CD2D54,
    0x1D10C90,
    0x127BA38,
    0x081C19C,
)

INTEREST_TERMS: Tuple[str, ...] = (
    "ValidateDownloadableContent",
    "ContentBeacon",
    "Pak",
    "InstallBundle",
    "ServerMovePacked",
    "CloseReason",
    "SendBunch",
    "FlushNet",
    "IpConnection",
    "NetworkOutgoing",
    "TickFlush",
    "ControlChannel",
)


def insn_at(macho: MachO64, file_offset: int) -> Optional[int]:
    if file_offset < 0 or file_offset + 4 > len(macho.data):
        return None
    return struct.unpack_from("<I", macho.data, file_offset)[0]


def normalize_function_offset(macho: MachO64, image_offset: int) -> int:
    vmaddr = MAIN_IMAGE_OFFSET_BASE + image_offset
    function_vmaddr = macho.function_for_vm(vmaddr) or vmaddr
    normalized = macho.image_offset(function_vmaddr)
    if normalized is None:
        return image_offset
    return normalized


def function_bounds(macho: MachO64, function_offset: int) -> Tuple[int, int]:
    function_vmaddr = MAIN_IMAGE_OFFSET_BASE + function_offset
    starts = macho.function_starts
    end_vmaddr = function_vmaddr
    if starts:
        import bisect

        index = bisect.bisect_right(starts, function_vmaddr)
        if index < len(starts):
            end_vmaddr = starts[index]
    if end_vmaddr <= function_vmaddr:
        end_vmaddr = function_vmaddr + 0x1000
    return function_vmaddr, end_vmaddr


def direct_callees(macho: MachO64, function_offset: int) -> List[Dict[str, Any]]:
    function_vmaddr, end_vmaddr = function_bounds(macho, function_offset)
    start_file = macho.vm_to_file(function_vmaddr)
    end_file = macho.vm_to_file(end_vmaddr)
    if start_file is None:
        return []
    if end_file is None:
        end_file = start_file + min(end_vmaddr - function_vmaddr, 0x20000)

    callees: List[Dict[str, Any]] = []
    cursor = start_file
    while cursor + 4 <= end_file:
        pc = macho.file_to_vm(cursor)
        insn = insn_at(macho, cursor)
        if pc is None or insn is None:
            cursor += 4
            continue
        target = decode_bl(insn, pc)
        if target is not None:
            target_fn = macho.function_for_vm(target) or target
            callees.append(
                {
                    "call_instruction_image_offset": hx(macho.image_offset(pc)),
                    "target_image_offset": hx(macho.image_offset(target)),
                    "target_image_offset_value": macho.image_offset(target),
                    "target_function_image_offset": hx(macho.image_offset(target_fn)),
                    "target_function_image_offset_value": macho.image_offset(target_fn),
                    "target_region": section_for_vm(macho, target),
                }
            )
        cursor += 4
    return callees


def unique_call_targets(callees: Iterable[Dict[str, Any]]) -> List[int]:
    seen: Set[int] = set()
    result: List[int] = []
    for callee in callees:
        value = callee.get("target_function_image_offset_value")
        if value is None or value in seen:
            continue
        seen.add(value)
        result.append(int(value))
    return result


def strings_for_function(
    macho: MachO64,
    function_offset: int,
    max_function_bytes: int,
) -> List[Dict[str, Any]]:
    context = scan_function_context(
        macho,
        MAIN_IMAGE_OFFSET_BASE + function_offset,
        max_function_bytes,
    )
    records: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str]] = set()
    for ref in context.get("data_refs", []):
        text = ref.get("target_string")
        if not text:
            continue
        key = (ref.get("instruction_image_offset") or "", text)
        if key in seen:
            continue
        seen.add(key)
        records.append(
            {
                "instruction_image_offset": ref.get("instruction_image_offset"),
                "target_image_offset": ref.get("target_image_offset"),
                "text": text,
                "interest_terms": [
                    term for term in INTEREST_TERMS if term.lower() in text.lower()
                ],
            }
        )
    return records


def interest_string_xrefs(
    macho: MachO64,
    max_lookahead: int,
    max_function_bytes: int,
    max_occurrences_per_term: int,
) -> List[Dict[str, Any]]:
    if max_occurrences_per_term <= 0:
        return []

    records: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, int, int]] = set()
    for term in INTEREST_TERMS:
        needle = term.encode("utf-8")
        cursor = 0
        occurrences = 0
        while True:
            file_offset = macho.data.find(needle, cursor)
            if file_offset < 0:
                break
            cursor = file_offset + 1
            occurrences += 1
            if occurrences > max_occurrences_per_term:
                break
            vmaddr = macho.file_to_vm(file_offset)
            if vmaddr is None:
                continue
            refs = scan_range_xrefs(
                macho,
                vmaddr,
                vmaddr + len(needle),
                max_lookahead,
                max_function_bytes,
            )
            for ref in refs:
                fn_offset = ref.get("function_image_offset_value")
                insn_offset = ref.get("instruction_image_offset_value")
                if fn_offset is None or insn_offset is None:
                    continue
                key = (term, int(fn_offset), int(insn_offset))
                if key in seen:
                    continue
                seen.add(key)
                preview = cstring_preview(macho, vmaddr, 180) or term
                records.append(
                    {
                        "term": term,
                        "preview": preview,
                        "string_image_offset": hx(macho.image_offset(vmaddr)),
                        "function_image_offset": ref.get("function_image_offset"),
                        "function_image_offset_value": fn_offset,
                        "instruction_image_offset": ref.get(
                            "instruction_image_offset"
                        ),
                        "kind": ref.get("kind"),
                        "detail": ref.get("detail"),
                    }
                )
    records.sort(
        key=lambda item: (
            item["term"].lower(),
            item["function_image_offset_value"],
            item["instruction_image_offset"],
        )
    )
    return records


def build_call_graph(
    macho: MachO64,
    root_offsets: Sequence[int],
    depth: int,
) -> Dict[str, Any]:
    visited: Set[int] = set()
    edges: List[Dict[str, Any]] = []
    nodes: Dict[int, Dict[str, Any]] = {}
    queue: deque[Tuple[int, int]] = deque((offset, 0) for offset in root_offsets)

    while queue:
        function_offset, level = queue.popleft()
        if function_offset in visited or level > depth:
            continue
        visited.add(function_offset)
        callees = direct_callees(macho, function_offset)
        nodes[function_offset] = {
            "function_image_offset": hx(function_offset),
            "function_image_offset_value": function_offset,
            "level": level,
            "section": section_for_vm(macho, MAIN_IMAGE_OFFSET_BASE + function_offset),
            "callee_count": len(callees),
        }
        for callee in callees:
            target = callee.get("target_function_image_offset_value")
            if target is None:
                continue
            target = int(target)
            edges.append(
                {
                    "source": hx(function_offset),
                    "target": hx(target),
                    "call_instruction": callee.get("call_instruction_image_offset"),
                }
            )
            if level < depth and target not in visited:
                queue.append((target, level + 1))

    return {
        "nodes": [nodes[key] for key in sorted(nodes)],
        "edges": edges,
    }


def build_report(args: argparse.Namespace) -> Dict[str, Any]:
    ipa_path = Path(args.ipa).expanduser()
    macho = load_main_macho(ipa_path)
    requested = [(int(value, 0), "custom") for value in args.offset]
    roots = requested or list(DEFAULT_OFFSETS)
    backtrace_offsets = [int(value, 0) for value in args.backtrace_offset]
    if not backtrace_offsets:
        backtrace_offsets = list(DEFAULT_BACKTRACE_OFFSETS)

    root_function_offsets = [
        normalize_function_offset(macho, offset) for offset, _label in roots
    ]
    backtrace_functions = [
        normalize_function_offset(macho, offset) for offset in backtrace_offsets
    ]
    all_function_offsets = sorted(set(root_function_offsets + backtrace_functions))
    callers = scan_callers(macho, all_function_offsets)
    callers_by_target: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
    for caller in callers:
        callers_by_target[int(caller["target_image_offset_value"])].append(caller)

    functions: List[Dict[str, Any]] = []
    label_by_function: Dict[int, List[str]] = defaultdict(list)
    for offset, label in roots:
        label_by_function[normalize_function_offset(macho, offset)].append(label)
    for offset in backtrace_offsets:
        label_by_function[normalize_function_offset(macho, offset)].append(
            f"runtime_backtrace:0x{offset:x}"
        )

    for function_offset in all_function_offsets:
        callees = direct_callees(macho, function_offset)
        strings = strings_for_function(macho, function_offset, args.max_function_bytes)
        interesting_strings = [
            item for item in strings if item.get("interest_terms")
        ]
        caller_records = callers_by_target.get(function_offset, [])
        functions.append(
            {
                "function_image_offset": hx(function_offset),
                "function_image_offset_value": function_offset,
                "labels": sorted(set(label_by_function.get(function_offset, []))),
                "section": section_for_vm(
                    macho,
                    MAIN_IMAGE_OFFSET_BASE + function_offset,
                ),
                "direct_callee_count": len(callees),
                "direct_callee_function_offsets": [
                    hx(value) for value in unique_call_targets(callees)
                ],
                "direct_callers": caller_records[: args.max_callers],
                "direct_caller_count": len(caller_records),
                "strings": strings,
                "interesting_strings": interesting_strings,
            }
        )

    interesting_xrefs = interest_string_xrefs(
        macho,
        args.max_lookahead,
        args.max_function_bytes,
        args.max_interest_occurrences,
    )
    interesting_functions = {
        int(item["function_image_offset_value"]) for item in interesting_xrefs
    }
    graph = build_call_graph(macho, root_function_offsets, args.depth)
    graph_functions = {
        int(node["function_image_offset_value"]) for node in graph["nodes"]
    }

    return {
        "schema": "fortnite-ios-socket-backtrace-callgraph-v1",
        "input_ipa": str(ipa_path),
        "main_uuid": macho.uuid,
        "main_cryptid": macho.cryptid,
        "image_offset_base": hx(MAIN_IMAGE_OFFSET_BASE),
        "root_offsets": [
            {
                "requested_image_offset": hx(offset),
                "label": label,
                "function_image_offset": hx(normalize_function_offset(macho, offset)),
            }
            for offset, label in roots
        ],
        "backtrace_offsets": [
            {
                "image_offset": hx(offset),
                "function_image_offset": hx(normalize_function_offset(macho, offset)),
            }
            for offset in backtrace_offsets
        ],
        "functions": functions,
        "interest_terms": list(INTEREST_TERMS),
        "interest_string_xrefs": interesting_xrefs,
        "interest_functions_in_graph": [
            hx(value) for value in sorted(interesting_functions & graph_functions)
        ],
        "call_graph": graph,
        "notes": [
            "This report is static only; it does not modify the IPA.",
            "Direct callers/callees are ARM64 BL calls only.",
            "Indirect calls through vtables, delegates, blocks, or function pointers are not resolved.",
            "Runtime addresses from socket_payload_bt map to image offsets by subtracting the live main image header.",
        ],
    }


def render_markdown(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("# Socket Backtrace Call Graph")
    lines.append("")
    lines.append(f"IPA: `{report['input_ipa']}`")
    lines.append(f"Main UUID: `{report['main_uuid']}`")
    lines.append("")
    lines.append("## Root Functions")
    lines.append("")
    for root in report["root_offsets"]:
        lines.append(
            f"- `{root['function_image_offset']}` `{root['label']}` "
            f"(requested `{root['requested_image_offset']}`)"
        )
    lines.append("")
    lines.append("## Backtrace Function Map")
    lines.append("")
    for item in report["backtrace_offsets"]:
        lines.append(
            f"- `{item['image_offset']}` -> function `{item['function_image_offset']}`"
        )
    lines.append("")
    lines.append("## Function Summaries")
    lines.append("")
    for fn in report["functions"]:
        labels = ", ".join(fn["labels"]) or "<unlabeled>"
        lines.append(f"### `{fn['function_image_offset']}`")
        lines.append("")
        lines.append(f"- Labels: {labels}")
        lines.append(f"- Direct callees: {fn['direct_callee_count']}")
        lines.append(f"- Direct callers: {fn['direct_caller_count']}")
        for item in fn["interesting_strings"][:12]:
            terms = ", ".join(item["interest_terms"])
            lines.append(
                f"- Interesting string `{terms}` at `{item['instruction_image_offset']}`: "
                f"{item['text']}"
            )
        normal_strings = [
            item for item in fn["strings"] if not item.get("interest_terms")
        ][:5]
        for item in normal_strings:
            lines.append(
                f"- Nearby string at `{item['instruction_image_offset']}`: "
                f"{item['text']}"
            )
        lines.append("")
    lines.append("## Interest String Xrefs")
    lines.append("")
    for item in report["interest_string_xrefs"][:80]:
        lines.append(
            f"- `{item['term']}` in function `{item['function_image_offset']}` "
            f"at `{item['instruction_image_offset']}`: {item['preview']}"
        )
    lines.append("")
    lines.append("## Interpretation")
    lines.append("")
    if report["interest_functions_in_graph"]:
        funcs = ", ".join(f"`{value}`" for value in report["interest_functions_in_graph"])
        lines.append(
            f"Interest-string functions also present in the call graph: {funcs}."
        )
    else:
        lines.append(
            "No interest-string function is directly present in the shallow BL call graph. "
            "The likely connection is indirect through channel/vtable/delegate paths."
        )
    lines.append(
        "The socket backtrace currently identifies the network flush/send pipeline; "
        "the next runtime logger should move one layer earlier, near channel bunch "
        "construction or content-beacon validation, not the encrypted socket boundary."
    )
    lines.append("")
    return "\n".join(lines)


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Build a static caller/callee/string report for socket_payload_bt "
            "Fortnite main-executable offsets."
        )
    )
    parser.add_argument(
        "ipa",
        nargs="?",
        default=str(DEFAULT_IPA),
        help=f"Fortnite IPA path (default: {DEFAULT_IPA})",
    )
    parser.add_argument(
        "--offset",
        action="append",
        default=[],
        help=(
            "Root image offset to analyze. Repeatable. "
            "Defaults to IpConnection/FlushNet/Tick/TickFlush roots."
        ),
    )
    parser.add_argument(
        "--backtrace-offset",
        action="append",
        default=[],
        help="Runtime backtrace image offset to map to function starts. Repeatable.",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=str(DEFAULT_OUTPUT_JSON),
        help=f"JSON output path (default: {DEFAULT_OUTPUT_JSON})",
    )
    parser.add_argument(
        "--markdown-output",
        default=str(DEFAULT_OUTPUT_MD),
        help=f"Markdown output path (default: {DEFAULT_OUTPUT_MD})",
    )
    parser.add_argument(
        "--depth",
        type=int,
        default=1,
        help="Direct BL callee graph depth from roots (default: 1).",
    )
    parser.add_argument(
        "--max-lookahead",
        type=int,
        default=64,
        help="Instruction lookahead after ADRP for xrefs (default: 64).",
    )
    parser.add_argument(
        "--max-function-bytes",
        type=lambda value: int(value, 0),
        default=0x10000,
        help="Maximum bytes to scan per function (default: 0x10000).",
    )
    parser.add_argument(
        "--max-callers",
        type=int,
        default=40,
        help="Maximum direct callers retained per function (default: 40).",
    )
    parser.add_argument(
        "--max-interest-occurrences",
        type=int,
        default=0,
        help=(
            "Maximum raw string occurrences xref-scanned per interest term "
            "(default: 0, disabled because each occurrence scans __TEXT)."
        ),
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    report = build_report(args)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

    markdown_output = Path(args.markdown_output)
    markdown_output.parent.mkdir(parents=True, exist_ok=True)
    markdown_output.write_text(render_markdown(report))

    print(f"wrote {output}")
    print(f"wrote {markdown_output}")
    print(f"functions: {len(report['functions'])}")
    print(f"interest string xrefs: {len(report['interest_string_xrefs'])}")
    print(f"main uuid: {report['main_uuid']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
