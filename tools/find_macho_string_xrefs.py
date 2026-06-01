#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Sequence

from analyze_fortnite_static_context import (
    cstring_preview,
    scan_function_context,
    section_for_vm,
)
from find_macho_data_xrefs import scan_range_xrefs
from scan_fortnite_offsets import MAIN_IMAGE_OFFSET_BASE, hx
from analyze_fortnite_static_context import load_main_macho


DEFAULT_OUTPUT = Path("out/fortnite-ios-40.41-string-xrefs.json")


def find_occurrences(data: bytes, needle: bytes) -> List[int]:
    offsets: List[int] = []
    cursor = 0
    while True:
        found = data.find(needle, cursor)
        if found < 0:
            return offsets
        offsets.append(found)
        cursor = found + 1


def build_report(args: argparse.Namespace) -> Dict[str, Any]:
    ipa_path = Path(args.ipa).expanduser()
    macho = load_main_macho(ipa_path)
    strings = args.string or []
    records: List[Dict[str, Any]] = []

    for text in strings:
        needle = text.encode(args.encoding)
        occurrences: List[Dict[str, Any]] = []
        for file_offset in find_occurrences(macho.data, needle):
            vmaddr = macho.file_to_vm(file_offset)
            if vmaddr is None:
                occurrences.append(
                    {
                        "file_offset": hx(file_offset),
                        "vmaddr": None,
                        "image_offset": None,
                        "section": None,
                        "xrefs": [],
                        "contexts": [],
                    }
                )
                continue

            xrefs = scan_range_xrefs(
                macho,
                vmaddr,
                vmaddr + len(needle),
                args.max_lookahead,
                args.max_function_bytes,
            )
            context_by_function: Dict[int, Dict[str, Any]] = {}
            for xref in xrefs:
                function_offset = xref.get("function_image_offset_value")
                if function_offset is None:
                    continue
                function_vmaddr = MAIN_IMAGE_OFFSET_BASE + int(function_offset)
                if function_vmaddr not in context_by_function:
                    context_by_function[function_vmaddr] = scan_function_context(
                        macho,
                        function_vmaddr,
                        args.max_function_bytes,
                    )

            occurrences.append(
                {
                    "file_offset": hx(file_offset),
                    "vmaddr": hx(vmaddr),
                    "image_offset": hx(macho.image_offset(vmaddr)),
                    "image_offset_value": macho.image_offset(vmaddr),
                    "section": section_for_vm(macho, vmaddr),
                    "preview": cstring_preview(macho, vmaddr, 160),
                    "xrefs": xrefs,
                    "contexts": list(context_by_function.values()),
                }
            )

        records.append(
            {
                "string": text,
                "encoding": args.encoding,
                "needle_hex": needle.hex(),
                "occurrences": occurrences,
            }
        )

    return {
        "schema": "fortnite-ios-string-xrefs-v1",
        "input_ipa": str(ipa_path),
        "main_uuid": macho.uuid,
        "main_cryptid": macho.cryptid,
        "image_offset_base": hx(MAIN_IMAGE_OFFSET_BASE),
        "max_lookahead": args.max_lookahead,
        "max_function_bytes": hx(args.max_function_bytes),
        "strings": records,
        "notes": [
            "This is a static scan over the main executable bytes.",
            "It finds raw string occurrences, then resolves ADR and local ADRP+ADD/LDR/STR xrefs to each string range.",
            "Function contexts include direct BL calls and nearby data refs.",
            "Runtime address is dyld main header plus image_offset for the main executable.",
        ],
    }


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Find static ARM64 data xrefs to raw strings in Fortnite Mach-O."
    )
    parser.add_argument("ipa", help="Path to the Fortnite IPA")
    parser.add_argument(
        "--string",
        action="append",
        required=True,
        help="String to search. Repeatable.",
    )
    parser.add_argument(
        "--encoding",
        default="utf-8",
        help="String encoding used for the byte search (default: utf-8)",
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
        default=64,
        help="Instruction lookahead after ADRP (default: 64)",
    )
    parser.add_argument(
        "--max-function-bytes",
        type=lambda value: int(value, 0),
        default=0x10000,
        help="Maximum function window used to bound scans (default: 0x10000)",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    report = build_report(args)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

    occurrence_count = sum(
        len(item["occurrences"]) for item in report["strings"]
    )
    xref_count = sum(
        len(occurrence["xrefs"])
        for item in report["strings"]
        for occurrence in item["occurrences"]
    )
    print(f"wrote {output}")
    print(f"strings: {len(report['strings'])}")
    print(f"occurrences: {occurrence_count}")
    print(f"xrefs: {xref_count}")
    print(f"main uuid: {report['main_uuid']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
