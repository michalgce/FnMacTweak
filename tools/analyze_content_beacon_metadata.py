#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from analyze_fortnite_static_context import cstring_preview, load_main_macho, section_for_vm
from find_macho_data_xrefs import scan_range_xrefs
from scan_fortnite_offsets import MAIN_IMAGE_OFFSET_BASE, MachO64, hx


DEFAULT_IPA = Path(
    "/Users/michalwitkowski/Downloads/"
    "com.epicgames.FortniteGame_40.41_und3fined_patched.ipa"
)
DEFAULT_JSON = Path("out/content-beacon-metadata-40.41.json")
DEFAULT_MD = Path("out/content-beacon-metadata-40.41.md")

DEFAULT_TERMS: Sequence[str] = (
    "FortContentBeaconClientV2",
    "ContentBeaconClientReplicatedModule",
    "EClientContentReadinessV2",
    "EServerContentReadinessV2",
    "EContentBeaconErrorCode",
    "ClientSetClientReadiness",
    "OnClientReadinessChanged",
    "OnRep_ClientAdditionalContentBundles",
    "ServerRegisterClient",
    "ServerAckModuleUpdate",
    "ServerOnClientError",
    "ServerOnLocalModuleProgressUpdate",
    "ServerOnLocalModuleStateChanged",
    "ServerBeginDisconnect",
    "ServerFinishDisconnect",
    "ClientNotifyDisconnect",
    "bInIsAllowedToLoad",
    "bIsClientInSync",
    "bIsGeneratingManifests",
    "bInShouldErrorOnAdditionalContentFailure",
    "bInHostRequiresAdditionalContent",
    "FailedToInstallModule",
    "BundleManagerDownloadError",
    "BundleManagerDiskspaceError",
    "FailedToBuildManifestClient",
    "FailedToRetrieveEncryptionKey",
    "UnauthorizedClient",
)

POINTER_SEGMENTS = {"__DATA", "__DATA_CONST", "__AUTH_CONST", "__TEXT"}
POINTER_SECTIONS = {
    "__auth_ptr",
    "__auth_got",
    "__const",
    "__data",
    "__got",
    "__la_symbol_ptr",
    "__objc_const",
    "__objc_data",
}


def find_cstrings(macho: MachO64, term: str) -> List[Dict[str, Any]]:
    needle = term.encode("utf-8")
    out: List[Dict[str, Any]] = []
    start = 0
    while True:
        index = macho.data.find(needle, start)
        if index < 0:
            break

        before_ok = index == 0 or macho.data[index - 1] == 0
        after_index = index + len(needle)
        after_ok = after_index >= len(macho.data) or macho.data[after_index] == 0
        vmaddr = macho.file_to_vm(index)
        if vmaddr is not None and before_ok and after_ok:
            out.append(
                {
                    "term": term,
                    "vmaddr": hx(vmaddr),
                    "image_offset": hx(macho.image_offset(vmaddr)),
                    "image_offset_value": macho.image_offset(vmaddr),
                    "file_offset": hx(index),
                    "section": section_for_vm(macho, vmaddr),
                    "preview": cstring_preview(macho, vmaddr, 180) or term,
                }
            )
        start = index + 1
    return out


def printable_cstrings_in_range(
    macho: MachO64,
    start_image_offset: int,
    end_image_offset: int,
    min_len: int = 4,
) -> List[Dict[str, Any]]:
    start_vm = MAIN_IMAGE_OFFSET_BASE + start_image_offset
    end_vm = MAIN_IMAGE_OFFSET_BASE + end_image_offset
    start_file = macho.vm_to_file(start_vm)
    end_file = macho.vm_to_file(end_vm)
    if start_file is None or end_file is None:
        return []

    raw = macho.data[start_file:end_file]
    strings: List[Dict[str, Any]] = []
    pos = 0
    while pos < len(raw):
        if raw[pos] == 0:
            pos += 1
            continue
        end = raw.find(b"\x00", pos)
        if end < 0:
            break
        chunk = raw[pos:end]
        if len(chunk) >= min_len:
            printable = sum(1 for b in chunk if b in b"\t\r\n" or 0x20 <= b < 0x7F)
            if printable >= int(len(chunk) * 0.9):
                vmaddr = start_vm + pos
                strings.append(
                    {
                        "vmaddr": hx(vmaddr),
                        "image_offset": hx(macho.image_offset(vmaddr)),
                        "image_offset_value": macho.image_offset(vmaddr),
                        "text": chunk.decode("utf-8", "replace"),
                    }
                )
        pos = end + 1
    return strings


def build_clusters(occurrences: Sequence[Dict[str, Any]], gap: int, pad: int) -> List[Dict[str, Any]]:
    offsets = sorted(
        {
            int(item["image_offset_value"])
            for item in occurrences
            if item.get("image_offset_value") is not None
        }
    )
    if not offsets:
        return []

    ranges: List[Tuple[int, int]] = []
    start = offsets[0]
    end = offsets[0]
    for offset in offsets[1:]:
        if offset - end <= gap:
            end = offset
        else:
            ranges.append((max(0, start - pad), end + pad))
            start = end = offset
    ranges.append((max(0, start - pad), end + pad))

    return [
        {
            "start_image_offset": hx(start),
            "start_image_offset_value": start,
            "end_image_offset": hx(end),
            "end_image_offset_value": end,
            "size": hx(end - start),
        }
        for start, end in ranges
    ]


def pointer_sections(macho: MachO64):
    for section in macho.sections:
        if section.segname in POINTER_SEGMENTS and (
            section.sectname in POINTER_SECTIONS
            or section.segname in {"__DATA", "__DATA_CONST", "__AUTH_CONST"}
        ):
            yield section


def scan_pointer_refs(
    macho: MachO64,
    target_vmaddr: int,
    max_refs: int,
) -> List[Dict[str, Any]]:
    refs: List[Dict[str, Any]] = []
    for section in pointer_sections(macho):
        start = section.offset
        end = min(section.offset + section.size, len(macho.data))
        cursor = start
        while cursor + 8 <= end:
            value = struct.unpack_from("<Q", macho.data, cursor)[0]
            if value == target_vmaddr:
                vmaddr = macho.file_to_vm(cursor)
                refs.append(
                    {
                        "vmaddr": hx(vmaddr),
                        "image_offset": hx(macho.image_offset(vmaddr)),
                        "image_offset_value": macho.image_offset(vmaddr),
                        "file_offset": hx(cursor),
                        "section": f"{section.segname},{section.sectname}",
                    }
                )
                if len(refs) >= max_refs:
                    return refs
            cursor += 8
    return refs


def scan_pointer_refs_many(
    macho: MachO64,
    target_vmaddrs: Sequence[int],
    max_refs_per_target: int,
) -> Dict[int, List[Dict[str, Any]]]:
    target_set = set(target_vmaddrs)
    refs_by_target: Dict[int, List[Dict[str, Any]]] = {target: [] for target in target_set}
    if not target_set:
        return refs_by_target

    complete: set[int] = set()
    for section in pointer_sections(macho):
        start = section.offset
        end = min(section.offset + section.size, len(macho.data))
        cursor = start
        while cursor + 8 <= end:
            value = struct.unpack_from("<Q", macho.data, cursor)[0]
            if value in target_set and value not in complete:
                vmaddr = macho.file_to_vm(cursor)
                refs = refs_by_target[value]
                refs.append(
                    {
                        "vmaddr": hx(vmaddr),
                        "image_offset": hx(macho.image_offset(vmaddr)),
                        "image_offset_value": macho.image_offset(vmaddr),
                        "file_offset": hx(cursor),
                        "section": f"{section.segname},{section.sectname}",
                    }
                )
                if len(refs) >= max_refs_per_target:
                    complete.add(value)
                    if len(complete) == len(target_set):
                        return refs_by_target
            cursor += 8
    return refs_by_target


def compact_xref(ref: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "kind": ref.get("kind"),
        "instruction_image_offset": ref.get("instruction_image_offset"),
        "instruction_image_offset_value": ref.get("instruction_image_offset_value"),
        "function_image_offset": ref.get("function_image_offset"),
        "function_image_offset_value": ref.get("function_image_offset_value"),
        "matched_image_offset": ref.get("matched_image_offset"),
        "target_section": ref.get("target_section"),
        "detail": ref.get("detail"),
    }


def xrefs_for_range(
    macho: MachO64,
    start_vmaddr: int,
    end_vmaddr: int,
    max_lookahead: int,
    max_function_bytes: int,
    max_xrefs: int,
) -> List[Dict[str, Any]]:
    refs = scan_range_xrefs(
        macho,
        start_vmaddr,
        end_vmaddr,
        max_lookahead,
        max_function_bytes,
    )
    refs.sort(
        key=lambda item: (
            item.get("function_image_offset_value") or 0,
            item.get("instruction_image_offset_value") or 0,
            item.get("kind") or "",
        )
    )
    return [compact_xref(ref) for ref in refs[:max_xrefs]]


def build_report(args: argparse.Namespace) -> Dict[str, Any]:
    ipa_path = Path(args.ipa).expanduser()
    macho = load_main_macho(ipa_path)
    terms = list(args.term or DEFAULT_TERMS)

    occurrences: List[Dict[str, Any]] = []
    for term in terms:
        occurrences.extend(find_cstrings(macho, term))

    clusters = build_clusters(occurrences, args.cluster_gap, args.cluster_pad)
    for cluster in clusters:
        strings = printable_cstrings_in_range(
            macho,
            cluster["start_image_offset_value"],
            cluster["end_image_offset_value"],
        )
        cluster["strings"] = strings[: args.max_cluster_strings]
        cluster["string_count"] = len(strings)
        cluster["code_xrefs"] = []
        if args.cluster_xrefs:
            start_vmaddr = MAIN_IMAGE_OFFSET_BASE + cluster["start_image_offset_value"]
            end_vmaddr = MAIN_IMAGE_OFFSET_BASE + cluster["end_image_offset_value"]
            cluster["code_xrefs"] = xrefs_for_range(
                macho,
                start_vmaddr,
                end_vmaddr,
                args.max_lookahead,
                args.max_function_bytes,
                args.max_xrefs,
            )

    targets: List[Dict[str, Any]] = []
    occurrence_vmaddrs = [
        MAIN_IMAGE_OFFSET_BASE + int(occurrence["image_offset_value"])
        for occurrence in occurrences
    ]
    pointer_refs_by_target: Dict[int, List[Dict[str, Any]]] = {}
    if args.pointer_refs:
        pointer_refs_by_target = scan_pointer_refs_many(
            macho,
            occurrence_vmaddrs,
            args.max_pointer_refs,
        )
    for occurrence in occurrences:
        image_offset = int(occurrence["image_offset_value"])
        vmaddr = MAIN_IMAGE_OFFSET_BASE + image_offset
        string_xrefs = []
        if args.per_target_xrefs:
            string_xrefs = xrefs_for_range(
                macho,
                vmaddr,
                vmaddr + max(1, len(occurrence["term"])),
                args.max_lookahead,
                args.max_function_bytes,
                args.max_xrefs,
            )
        pointer_refs = pointer_refs_by_target.get(vmaddr, [])
        pointer_xrefs: List[Dict[str, Any]] = []
        if args.pointer_xrefs:
            for pointer_ref in pointer_refs:
                pointer_vmaddr = MAIN_IMAGE_OFFSET_BASE + pointer_ref["image_offset_value"]
                pointer_xrefs.extend(
                    xrefs_for_range(
                        macho,
                        pointer_vmaddr,
                        pointer_vmaddr + 8,
                        args.max_lookahead,
                        args.max_function_bytes,
                        args.max_xrefs,
                    )
                )
        targets.append(
            {
                **occurrence,
                "direct_code_xrefs": string_xrefs,
                "pointer_refs": pointer_refs,
                "pointer_code_xrefs": pointer_xrefs[: args.max_xrefs],
            }
        )

    return {
        "schema": "fortnite-ios-content-beacon-metadata-v1",
        "input_ipa": str(ipa_path),
        "main_uuid": macho.uuid,
        "main_cryptid": macho.cryptid,
        "image_offset_base": hx(MAIN_IMAGE_OFFSET_BASE),
        "terms": terms,
        "targets": targets,
        "clusters": clusters,
    }


def md_table_row(values: Iterable[Any]) -> str:
    return "| " + " | ".join(str(value) for value in values) + " |"


def write_markdown(report: Dict[str, Any], path: Path) -> None:
    lines: List[str] = [
        "# Content Beacon Metadata Analysis",
        "",
        f"- IPA: `{report['input_ipa']}`",
        f"- Main UUID: `{report['main_uuid']}`",
        f"- cryptid: `{report['main_cryptid']}`",
        "",
        "## Target Terms",
        "",
        md_table_row(["term", "offset", "section", "direct xrefs", "ptr refs", "ptr xrefs"]),
        md_table_row(["---", "---:", "---", "---:", "---:", "---:"]),
    ]
    for target in report["targets"]:
        lines.append(
            md_table_row(
                [
                    f"`{target['term']}`",
                    f"`{target['image_offset']}`",
                    target.get("section"),
                    len(target.get("direct_code_xrefs") or []),
                    len(target.get("pointer_refs") or []),
                    len(target.get("pointer_code_xrefs") or []),
                ]
            )
        )

    lines.extend(["", "## Clusters", ""])
    for index, cluster in enumerate(report["clusters"], 1):
        lines.extend(
            [
                f"### Cluster {index}: `{cluster['start_image_offset']}`..`{cluster['end_image_offset']}`",
                "",
                f"- strings shown: {len(cluster.get('strings') or [])}/{cluster.get('string_count')}",
                f"- code xrefs to cluster: {len(cluster.get('code_xrefs') or [])}",
                "",
            ]
        )
        for ref in cluster.get("code_xrefs") or []:
            lines.append(
                "- xref "
                f"`{ref.get('function_image_offset')}` -> "
                f"`{ref.get('instruction_image_offset')}` "
                f"{ref.get('kind')} {ref.get('detail')}"
            )
        if cluster.get("code_xrefs"):
            lines.append("")
        for item in cluster.get("strings") or []:
            text = item["text"].replace("`", "\\`")
            lines.append(f"- `{item['image_offset']}` `{text}`")
        lines.append("")

    lines.extend(["## Xref Details", ""])
    for target in report["targets"]:
        direct = target.get("direct_code_xrefs") or []
        ptr_refs = target.get("pointer_refs") or []
        ptr_xrefs = target.get("pointer_code_xrefs") or []
        if not direct and not ptr_refs and not ptr_xrefs:
            continue
        lines.extend([f"### `{target['term']}` at `{target['image_offset']}`", ""])
        for ref in direct:
            lines.append(
                "- direct "
                f"`{ref.get('function_image_offset')}` -> "
                f"`{ref.get('instruction_image_offset')}` "
                f"{ref.get('kind')} {ref.get('detail')}"
            )
        for ref in ptr_refs:
            lines.append(
                "- pointer "
                f"`{ref.get('image_offset')}` in `{ref.get('section')}`"
            )
        for ref in ptr_xrefs:
            lines.append(
                "- pointer-xref "
                f"`{ref.get('function_image_offset')}` -> "
                f"`{ref.get('instruction_image_offset')}` "
                f"{ref.get('kind')} {ref.get('detail')}"
            )
        lines.append("")

    lines.extend(
        [
            "## Interpretation",
            "",
            "- Direct code xrefs mean code materializes the string address directly.",
            "- Pointer refs mean the string is likely part of a metadata table; pointer-xrefs are better runtime probe candidates than the raw string.",
            "- Zero xrefs is still useful: it means the name is likely consumed through packed UE reflection/FName data, so the next step should be a runtime UE object/function-name probe rather than another socket hook.",
            "",
        ]
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Analyze Fortnite 40.41 ContentBeacon metadata strings and xrefs."
    )
    parser.add_argument("--ipa", default=str(DEFAULT_IPA))
    parser.add_argument("--term", action="append")
    parser.add_argument("--json", default=str(DEFAULT_JSON))
    parser.add_argument("--md", default=str(DEFAULT_MD))
    parser.add_argument("--cluster-gap", type=lambda value: int(value, 0), default=0x280)
    parser.add_argument("--cluster-pad", type=lambda value: int(value, 0), default=0x80)
    parser.add_argument("--max-cluster-strings", type=int, default=160)
    parser.add_argument("--max-lookahead", type=int, default=96)
    parser.add_argument("--max-function-bytes", type=lambda value: int(value, 0), default=0x5000)
    parser.add_argument("--max-xrefs", type=int, default=24)
    parser.add_argument("--max-pointer-refs", type=int, default=16)
    parser.add_argument("--cluster-xrefs", action="store_true")
    parser.add_argument("--pointer-refs", action="store_true")
    parser.add_argument("--per-target-xrefs", action="store_true")
    parser.add_argument("--pointer-xrefs", action="store_true")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    report = build_report(args)
    json_path = Path(args.json)
    md_path = Path(args.md)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    write_markdown(report, md_path)
    print(f"Wrote {json_path}")
    print(f"Wrote {md_path}")


if __name__ == "__main__":
    main()
