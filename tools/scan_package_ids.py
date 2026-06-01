#!/usr/bin/env python3
"""Read-only scanner for UE package id values in local Fortnite content files."""

from __future__ import annotations

import argparse
import json
import os
import zipfile
from pathlib import Path


DEFAULT_EXTENSIONS = {
    ".pak",
    ".utoc",
    ".uondemandtoc",
    ".ucas",
    ".manifest",
    ".json",
    ".ini",
    ".txt",
    ".sig",
}


def needle_variants(hex_id: str) -> dict[str, bytes]:
    normalized = hex_id.strip().upper().removeprefix("0X")
    value = int(normalized, 16)
    width = max(8, (len(normalized) + 1) // 2)
    return {
        "ascii_upper": normalized.encode("ascii"),
        "ascii_lower": normalized.lower().encode("ascii"),
        "be_bytes": value.to_bytes(width, "big"),
        "le_bytes": value.to_bytes(width, "little"),
    }


def should_scan(path: Path, extensions: set[str]) -> bool:
    return path.is_file() and (not extensions or path.suffix.lower() in extensions)


def scan_bytes(
    label: str,
    data: bytes,
    needles: dict[str, dict[str, bytes]],
    max_hits_per_file: int,
) -> list[dict]:
    hits = []
    for package_id, variants in needles.items():
        for variant_name, needle in variants.items():
            start = 0
            count = 0
            while True:
                pos = data.find(needle, start)
                if pos < 0:
                    break
                hits.append(
                    {
                        "package_id": package_id,
                        "variant": variant_name,
                        "offset": pos,
                    }
                )
                count += 1
                if count >= max_hits_per_file:
                    break
                start = pos + 1
    if not hits:
        return []
    return [
        {
            "path": label,
            "size": len(data),
            "hits": hits,
        }
    ]


def scan_file(path: Path, needles: dict[str, dict[str, bytes]], max_hits_per_file: int) -> list[dict]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        return [{"path": str(path), "error": str(exc)}]

    return scan_bytes(str(path), data, needles, max_hits_per_file)


def scan_zip(
    path: Path,
    extensions: set[str],
    needles: dict[str, dict[str, bytes]],
    max_hits_per_file: int,
    max_file_size: int,
) -> tuple[int, int, list[dict]]:
    scanned = 0
    skipped_size = 0
    results = []
    try:
        archive = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        return 0, 0, [{"path": str(path), "error": str(exc)}]

    with archive:
        for info in archive.infolist():
            member = Path(info.filename)
            if not info.is_dir() and (not extensions or member.suffix.lower() in extensions):
                if max_file_size and info.file_size > max_file_size:
                    skipped_size += 1
                    continue
                scanned += 1
                try:
                    data = archive.read(info)
                except OSError as exc:
                    results.append({"path": f"{path}!{info.filename}", "error": str(exc)})
                    continue
                results.extend(
                    scan_bytes(
                        f"{path}!{info.filename}",
                        data,
                        needles,
                        max_hits_per_file,
                    )
                )
    return scanned, skipped_size, results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("roots", nargs="+", type=Path)
    parser.add_argument("--id", action="append", dest="ids", required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--all-extensions", action="store_true")
    parser.add_argument("--max-file-size", type=int, default=0, help="Skip larger files; 0 means no limit")
    parser.add_argument("--max-hits-per-file", type=int, default=16)
    args = parser.parse_args()

    extensions = set() if args.all_extensions else DEFAULT_EXTENSIONS
    needles = {package_id.upper().removeprefix("0X"): needle_variants(package_id) for package_id in args.ids}

    scanned = 0
    skipped_size = 0
    results = []
    for root in args.roots:
        if root.is_file() and zipfile.is_zipfile(root):
            zip_scanned, zip_skipped, zip_results = scan_zip(
                root,
                extensions,
                needles,
                args.max_hits_per_file,
                args.max_file_size,
            )
            scanned += zip_scanned
            skipped_size += zip_skipped
            results.extend(zip_results)
            continue
        for dirpath, _, filenames in os.walk(root):
            for filename in filenames:
                path = Path(dirpath) / filename
                if not should_scan(path, extensions):
                    continue
                try:
                    size = path.stat().st_size
                except OSError:
                    continue
                if args.max_file_size and size > args.max_file_size:
                    skipped_size += 1
                    continue
                scanned += 1
                results.extend(scan_file(path, needles, args.max_hits_per_file))

    output = {
        "ids": sorted(needles),
        "roots": [str(root) for root in args.roots],
        "extensions": "all" if args.all_extensions else sorted(extensions),
        "scanned_files": scanned,
        "skipped_by_size": skipped_size,
        "matches": results,
    }

    text = json.dumps(output, indent=2, sort_keys=True)
    if args.output:
        args.output.write_text(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
