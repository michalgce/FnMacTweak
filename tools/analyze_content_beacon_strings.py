#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Sequence, Set, Tuple

from analyze_fortnite_static_context import (
    cstring_preview,
    load_main_macho,
    scan_function_context,
    section_for_vm,
)
from find_macho_data_xrefs import scan_range_xrefs
from scan_fortnite_offsets import MAIN_IMAGE_OFFSET_BASE, hx


DEFAULT_IPA = Path(
    "/Users/michalwitkowski/Downloads/"
    "com.epicgames.FortniteGame_40.41_und3fined_patched.ipa"
)
DEFAULT_OUTPUT_JSON = Path("out/content-beacon-string-xrefs-40.41.json")
DEFAULT_OUTPUT_MD = Path("out/content-beacon-string-xrefs-40.41.md")

DEFAULT_TERMS: Tuple[str, ...] = (
    "FortContentBeaconClientV2",
    "ContentBeacon",
    "DownloadableContent",
    "ValidateDownloadableContentDuringTravel",
    "InstallBundle",
    "PakFile",
    "Pak",
    "ServerMovePacked",
    "UChannel",
    "UControlChannel",
    "UActorChannel",
    "SendBunch",
    "ReceivedBunch",
    "ReadyToJoin",
    "AllRequestsComplete",
    "ClientContentReadiness",
    "EClientContentReadinessV2",
    "CloseReason",
    "NMT_CloseReason",
)

HIGH_PRIORITY_TERMS: Set[str] = {
    "FortContentBeaconClientV2",
    "DownloadableContent",
    "ValidateDownloadableContentDuringTravel",
    "ReadyToJoin",
    "AllRequestsComplete",
    "ClientContentReadiness",
    "EClientContentReadinessV2",
    "SendBunch",
    "ReceivedBunch",
    "NMT_CloseReason",
}


def find_occurrences(data: bytes, needle: bytes) -> List[int]:
    offsets: List[int] = []
    cursor = 0
    while True:
        found = data.find(needle, cursor)
        if found < 0:
            return offsets
        offsets.append(found)
        cursor = found + 1


def occurrence_records(macho: Any, term: str) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for file_offset in find_occurrences(macho.data, term.encode("utf-8")):
        vmaddr = macho.file_to_vm(file_offset)
        records.append(
            {
                "file_offset": hx(file_offset),
                "file_offset_value": file_offset,
                "vmaddr": hx(vmaddr),
                "image_offset": hx(macho.image_offset(vmaddr)),
                "image_offset_value": macho.image_offset(vmaddr),
                "section": section_for_vm(macho, vmaddr) if vmaddr is not None else None,
                "preview": cstring_preview(macho, vmaddr, 220)
                if vmaddr is not None
                else None,
            }
        )
    return records


def selected_occurrences(
    term: str,
    occurrences: List[Dict[str, Any]],
    max_high_priority: int,
    max_normal: int,
) -> List[Dict[str, Any]]:
    limit = max_high_priority if term in HIGH_PRIORITY_TERMS else max_normal
    if limit <= 0:
        return []
    selected: List[Dict[str, Any]] = []
    for item in occurrences:
        if item.get("image_offset_value") is None:
            continue
        selected.append(item)
        if len(selected) >= limit:
            break
    return selected


def context_strings(context: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str]] = set()
    for ref in context.get("data_refs", []):
        text = ref.get("target_string")
        if not text:
            continue
        key = (ref.get("instruction_image_offset") or "", text)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "instruction_image_offset": ref.get("instruction_image_offset"),
                "target_image_offset": ref.get("target_image_offset"),
                "text": text,
            }
        )
    return out


def build_report(args: argparse.Namespace) -> Dict[str, Any]:
    ipa_path = Path(args.ipa).expanduser()
    macho = load_main_macho(ipa_path)
    terms = args.term or list(DEFAULT_TERMS)
    term_reports: List[Dict[str, Any]] = []
    function_map: Dict[int, Dict[str, Any]] = {}

    for term in terms:
        occurrences = occurrence_records(macho, term)
        scanned_occurrences: List[Dict[str, Any]] = []
        if not args.occurrences_only:
            for occurrence in selected_occurrences(
                term,
                occurrences,
                args.max_high_priority_occurrences,
                args.max_normal_occurrences,
            ):
                image_offset = occurrence.get("image_offset_value")
                if image_offset is None:
                    continue
                start = MAIN_IMAGE_OFFSET_BASE + int(image_offset)
                xrefs = scan_range_xrefs(
                    macho,
                    start,
                    start + len(term.encode("utf-8")),
                    args.max_lookahead,
                    args.max_function_bytes,
                )
                occurrence = dict(occurrence)
                occurrence["xrefs"] = xrefs
                scanned_occurrences.append(occurrence)

                for xref in xrefs:
                    fn_offset = xref.get("function_image_offset_value")
                    if fn_offset is None:
                        continue
                    fn_offset = int(fn_offset)
                    info = function_map.setdefault(
                        fn_offset,
                        {
                            "function_image_offset": hx(fn_offset),
                            "function_image_offset_value": fn_offset,
                            "terms": set(),
                            "xref_count": 0,
                            "strings": [],
                        },
                    )
                    info["terms"].add(term)
                    info["xref_count"] += 1

        term_reports.append(
            {
                "term": term,
                "occurrence_count": len(occurrences),
                "occurrences": occurrences,
                "scanned_occurrences": scanned_occurrences,
            }
        )

    for fn_offset, info in function_map.items():
        context = scan_function_context(
            macho,
            MAIN_IMAGE_OFFSET_BASE + fn_offset,
            args.max_function_bytes,
        )
        info["terms"] = sorted(info["terms"])
        info["strings"] = context_strings(context)
        info["direct_call_count"] = len(context.get("calls", []))
        info["direct_calls"] = context.get("calls", [])[: args.max_calls_per_function]

    functions = sorted(
        function_map.values(),
        key=lambda item: (
            -len(item["terms"]),
            -int(item["xref_count"]),
            int(item["function_image_offset_value"]),
        ),
    )

    return {
        "schema": "fortnite-ios-content-beacon-string-xrefs-v1",
        "input_ipa": str(ipa_path),
        "main_uuid": macho.uuid,
        "main_cryptid": macho.cryptid,
        "image_offset_base": hx(MAIN_IMAGE_OFFSET_BASE),
        "terms": term_reports,
        "candidate_functions": functions,
        "notes": [
            "Offsets are main-executable image offsets, not Windows SDK offsets.",
            "Xrefs resolve local ADR/ADRP references to selected string occurrences.",
            "Use candidate_functions as runtime probe candidates, not as final symbols.",
        ],
    }


def render_markdown(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("# Content Beacon String Xrefs")
    lines.append("")
    lines.append(f"IPA: `{report['input_ipa']}`")
    lines.append(f"Main UUID: `{report['main_uuid']}`")
    lines.append("")
    lines.append("## Term Counts")
    lines.append("")
    for term in report["terms"]:
        lines.append(f"- `{term['term']}`: {term['occurrence_count']}")
    lines.append("")
    lines.append("## Candidate Functions")
    lines.append("")
    for fn in report["candidate_functions"][:80]:
        terms = ", ".join(f"`{term}`" for term in fn["terms"])
        lines.append(
            f"### `{fn['function_image_offset']}` "
            f"({len(fn['terms'])} terms, {fn['xref_count']} xrefs)"
        )
        lines.append("")
        lines.append(f"- Terms: {terms}")
        lines.append(f"- Direct calls: {fn['direct_call_count']}")
        for item in fn["strings"][:12]:
            lines.append(
                f"- String at `{item['instruction_image_offset']}`: {item['text']}"
            )
        lines.append("")
    lines.append("## Scanned Occurrences")
    lines.append("")
    for term in report["terms"]:
        scanned = term.get("scanned_occurrences", [])
        if not scanned:
            continue
        lines.append(f"### `{term['term']}`")
        lines.append("")
        for occurrence in scanned:
            lines.append(
                f"- Occurrence `{occurrence['image_offset']}` "
                f"{occurrence.get('preview') or ''}"
            )
            for xref in occurrence.get("xrefs", [])[:10]:
                lines.append(
                    f"  - xref function `{xref.get('function_image_offset')}` "
                    f"instruction `{xref.get('instruction_image_offset')}` "
                    f"{xref.get('kind')}"
                )
        lines.append("")
    return "\n".join(lines)


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Find iOS Fortnite string xrefs for ContentBeacon/readiness terms."
    )
    parser.add_argument(
        "ipa",
        nargs="?",
        default=str(DEFAULT_IPA),
        help=f"Fortnite IPA path (default: {DEFAULT_IPA})",
    )
    parser.add_argument(
        "--term",
        action="append",
        default=[],
        help="Term to scan. Repeatable. Defaults to ContentBeacon/readiness list.",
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
        "--max-high-priority-occurrences",
        type=int,
        default=4,
        help="Occurrences xref-scanned for high-priority terms (default: 4).",
    )
    parser.add_argument(
        "--max-normal-occurrences",
        type=int,
        default=1,
        help="Occurrences xref-scanned for normal terms (default: 1).",
    )
    parser.add_argument(
        "--max-lookahead",
        type=int,
        default=64,
        help="Instruction lookahead after ADRP (default: 64).",
    )
    parser.add_argument(
        "--max-function-bytes",
        type=lambda value: int(value, 0),
        default=0x10000,
        help="Maximum function scan window (default: 0x10000).",
    )
    parser.add_argument(
        "--max-calls-per-function",
        type=int,
        default=40,
        help="Maximum direct calls retained per candidate function (default: 40).",
    )
    parser.add_argument(
        "--occurrences-only",
        action="store_true",
        help="Only count and preview string occurrences; skip expensive xref scans.",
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

    occurrence_count = sum(item["occurrence_count"] for item in report["terms"])
    xref_count = sum(
        len(occurrence.get("xrefs", []))
        for term in report["terms"]
        for occurrence in term.get("scanned_occurrences", [])
    )
    print(f"wrote {output}")
    print(f"wrote {markdown_output}")
    print(f"terms: {len(report['terms'])}")
    print(f"occurrences: {occurrence_count}")
    print(f"xrefs: {xref_count}")
    print(f"candidate functions: {len(report['candidate_functions'])}")
    print(f"main uuid: {report['main_uuid']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
