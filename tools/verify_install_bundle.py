#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, List, Optional


DEFAULT_DOCUMENTS = Path(
    "/Users/michalwitkowski/Library/Containers/"
    "A53AAE18-D882-4EF4-A999-FC135D74A510/Data/Documents"
)


@dataclass(frozen=True)
class DirectFile:
    source: str
    relative_path: str
    installed_size: int
    download_size: int
    hash_hint: str


@dataclass(frozen=True)
class FileStatus:
    relative_path: str
    expected_installed_size: int
    expected_download_size: int
    source: str
    hash_hint: str
    installed_path: str
    installed_exists: bool
    installed_size: Optional[int]
    installed_size_ok: bool
    chunk_path: str
    chunk_exists: bool
    chunk_size: Optional[int]
    chunk_size_ok: bool
    status: str


def read_direct_files(full_ini: Path, manifest_name: str, bundle: str) -> List[DirectFile]:
    section = f"[{manifest_name},{bundle}]"
    direct_files: List[DirectFile] = []
    in_section = False

    for raw_line in full_ini.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            if in_section:
                break
            in_section = line == section
            continue
        if not in_section or not line.startswith("DirectFile="):
            continue

        value = line.split("=", 1)[1].strip()
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            value = value[1:-1]
        try:
            fields = next(csv.reader([value]))
        except csv.Error as exc:
            raise ValueError(f"failed to parse DirectFile line: {line}") from exc
        if len(fields) != 5:
            raise ValueError(f"unexpected DirectFile field count {len(fields)}: {line}")

        source, relative_path, installed_size, download_size, hash_hint = fields
        direct_files.append(
            DirectFile(
                source=source,
                relative_path=relative_path,
                installed_size=int(installed_size),
                download_size=int(download_size),
                hash_hint=hash_hint,
            )
        )

    if not direct_files:
        raise ValueError(f"no DirectFile entries found for section {section} in {full_ini}")
    return direct_files


def size_or_none(path: Path) -> Optional[int]:
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return None


def classify(installed_exists: bool, installed_ok: bool, chunk_exists: bool, chunk_ok: bool) -> str:
    if installed_ok:
        return "installed_ok"
    if installed_exists:
        return "installed_size_mismatch"
    if chunk_ok:
        return "only_in_chunkdownload_ok"
    if chunk_exists:
        return "only_in_chunkdownload_size_mismatch"
    return "missing"


def verify(
    documents: Path,
    full_ini: Path,
    manifest_name: str,
    bundle: str,
) -> List[FileStatus]:
    persistent = documents / "FortniteGame" / "PersistentDownloadDir"
    installed_root = persistent / "InstalledBundles" / bundle
    chunk_root = persistent / "ChunkDownload" / bundle

    statuses: List[FileStatus] = []
    for item in read_direct_files(full_ini, manifest_name, bundle):
        installed_path = installed_root / item.relative_path
        chunk_path = chunk_root / item.relative_path
        installed_size = size_or_none(installed_path)
        chunk_size = size_or_none(chunk_path)
        installed_exists = installed_size is not None
        chunk_exists = chunk_size is not None
        installed_ok = installed_size == item.installed_size
        # Direct-install .udi files can be stored compressed in ChunkDownload.
        chunk_ok = chunk_size in (item.installed_size, item.download_size)
        statuses.append(
            FileStatus(
                relative_path=item.relative_path,
                expected_installed_size=item.installed_size,
                expected_download_size=item.download_size,
                source=item.source,
                hash_hint=item.hash_hint,
                installed_path=str(installed_path),
                installed_exists=installed_exists,
                installed_size=installed_size,
                installed_size_ok=installed_ok,
                chunk_path=str(chunk_path),
                chunk_exists=chunk_exists,
                chunk_size=chunk_size,
                chunk_size_ok=chunk_ok,
                status=classify(installed_exists, installed_ok, chunk_exists, chunk_ok),
            )
        )
    return statuses


def print_text(statuses: Iterable[FileStatus]) -> int:
    counts: dict[str, int] = {}
    rows = list(statuses)
    for row in rows:
        counts[row.status] = counts.get(row.status, 0) + 1

    print("Status summary:")
    for status, count in sorted(counts.items()):
        print(f"  {status}: {count}")
    print()

    for row in rows:
        installed = "missing" if row.installed_size is None else str(row.installed_size)
        chunk = "missing" if row.chunk_size is None else str(row.chunk_size)
        print(row.relative_path)
        print(f"  status: {row.status}")
        print(f"  expected installed/download: {row.expected_installed_size}/{row.expected_download_size}")
        print(f"  installed: {installed}")
        print(f"  chunk: {chunk}")
        print(f"  hash_hint: {row.hash_hint}")
    return 0 if all(row.status == "installed_ok" for row in rows) else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify Fortnite install-bundle DirectFile entries against the app container."
    )
    parser.add_argument(
        "--documents",
        type=Path,
        default=DEFAULT_DOCUMENTS,
        help="Container Data/Documents path.",
    )
    parser.add_argument(
        "--full-ini",
        type=Path,
        help="Path to ManifestCache/<manifest>/Full.ini. Defaults from --documents/--manifest.",
    )
    parser.add_argument(
        "--manifest",
        default="HG9Txjx4c_AY-e5iUUKhdj190pxigA.manifest",
        help="Manifest name used in Full.ini section headers.",
    )
    parser.add_argument("--bundle", default="GFP_BRRoot", help="Bundle name to verify.")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of text.")
    args = parser.parse_args()

    full_ini = args.full_ini
    if full_ini is None:
        manifest_dir = args.manifest.removesuffix(".manifest")
        full_ini = (
            args.documents
            / "FortniteGame"
            / "PersistentDownloadDir"
            / "ManifestCache"
            / manifest_dir
            / "Full.ini"
        )

    statuses = verify(args.documents, full_ini, args.manifest, args.bundle)
    if args.json:
        print(json.dumps([asdict(status) for status in statuses], indent=2, sort_keys=True))
        return 0 if all(row.status == "installed_ok" for row in statuses) else 1
    return print_text(statuses)


if __name__ == "__main__":
    sys.exit(main())
