#!/usr/bin/env python3
import argparse
import configparser
import os
import shutil
import sys
import time
import urllib.request
from pathlib import Path


def parse_direct_file(value):
    parts = value.split(",")
    if len(parts) < 5:
        raise ValueError(f"bad DirectFile value: {value}")
    source, relative, install_size, download_size, hash_value = parts[:5]
    return source, relative, int(install_size), int(download_size), hash_value


def read_sections(full_ini):
    parser = configparser.RawConfigParser(strict=False)
    parser.optionxform = str
    with full_ini.open("r", encoding="utf-8-sig") as f:
        parser.read_file(f)
    return parser


def get_direct_files(parser, manifest_name, bundle):
    section = f"{manifest_name},{bundle}"
    if not parser.has_section(section):
        raise KeyError(f"missing section [{section}]")

    values = []
    for key, value in parser.items(section):
        if key == "DirectFile":
            if isinstance(value, list):
                values.extend(value)
            else:
                values.append(value)

    # configparser with strict=False keeps only the last duplicate key, so parse
    # the section manually to preserve every DirectFile line.
    return values


def read_direct_files_manually(full_ini, manifest_name, bundle):
    header = f"[{manifest_name},{bundle}]"
    files = []
    in_section = False
    with full_ini.open("r", encoding="utf-8-sig") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("[") and line.endswith("]"):
                if in_section:
                    break
                in_section = line == header
                continue
            if in_section and line.startswith("DirectFile="):
                value = line.split("=", 1)[1].strip()
                if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
                    value = value[1:-1]
                files.append(parse_direct_file(value))
    if not files:
        raise KeyError(f"no DirectFile entries for {header}")
    return files


def download_file(base_url, source, target, expected_size, force):
    if target.exists() and target.stat().st_size == expected_size and not force:
        print(f"ok existing {target} ({expected_size} bytes)")
        return

    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    url = base_url.rstrip("/") + "/" + source
    print(f"download {url}")
    with urllib.request.urlopen(url, timeout=120) as response, tmp.open("wb") as out:
        shutil.copyfileobj(response, out)

    actual = tmp.stat().st_size
    if actual != expected_size:
        tmp.unlink(missing_ok=True)
        raise RuntimeError(f"size mismatch for {target}: expected {expected_size}, got {actual}")
    tmp.replace(target)
    print(f"wrote {target} ({actual} bytes)")


def expected_local_size(relative, install_size, download_size):
    # UDI sidecar files are stored locally in their downloaded representation.
    if relative.lower().endswith(".udi"):
        return download_size
    return install_size


def update_journal(journal, manifest_name, bundles):
    if not journal.exists():
        raise FileNotFoundError(journal)

    now = time.strftime("%Y.%m.%d-%H.%M.%S", time.gmtime())
    text = journal.read_text(encoding="utf-8")
    backup = journal.with_suffix(journal.suffix + f".bak-{int(time.time())}")
    backup.write_text(text, encoding="utf-8")

    for bundle in bundles:
        block = (
            f"[{bundle}]\n"
            f"ManifestName={manifest_name}\n"
            f"NextManifestName=\n"
            f"LastUpdateTime={now}\n"
            f"LastAccessTime={now}\n"
            "LastContentBackgroundDownloadType=InstallBundleSourceBPS:ChunkDBs\n"
        )
        marker = f"[{bundle}]"
        start = text.find(marker)
        if start == -1:
            if not text.endswith("\n"):
                text += "\n"
            text += "\n" + block
            continue
        next_start = text.find("\n[", start + 1)
        if next_start == -1:
            text = text[:start] + block
        else:
            text = text[:start] + block + text[next_start + 1 :]

    journal.write_text(text, encoding="utf-8")
    print(f"updated {journal}")
    print(f"backup {backup}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--full-ini", required=True, type=Path)
    parser.add_argument("--installed-bundles", required=True, type=Path)
    parser.add_argument("--journal", required=True, type=Path)
    parser.add_argument("--manifest-name", required=True)
    parser.add_argument("--base-url", default="https://epicgames-download1.akamaized.net")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("bundles", nargs="+")
    args = parser.parse_args()

    for bundle in args.bundles:
        direct_files = read_direct_files_manually(args.full_ini, args.manifest_name, bundle)
        print(f"[{bundle}] {len(direct_files)} files")
        for source, relative, install_size, download_size, _hash_value in direct_files:
            target = args.installed_bundles / bundle / relative
            download_file(
                args.base_url,
                source,
                target,
                expected_local_size(relative, install_size, download_size),
                args.force,
            )

    update_journal(args.journal, args.manifest_name, args.bundles)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
