#!/usr/bin/env python3
import argparse
import datetime as dt
import shutil
from pathlib import Path


DEFAULT_BUNDLES = (
    "FortniteBROptional",
    "GFP_BRRootOptional",
    "GFP_BRCosmeticsOptional",
)


def update_section(lines, section, fields):
    header = f"[{section}]"
    try:
        start = next(i for i, line in enumerate(lines) if line.strip() == header)
    except StopIteration:
        lines.extend(["", header])
        start = len(lines) - 1

    end = len(lines)
    for i in range(start + 1, len(lines)):
        stripped = lines[i].strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            end = i
            break

    replacement = [header] + [f"{key}={value}" for key, value in fields.items()] + [""]
    lines[start:end] = replacement


def copy_tree_no_delete(src, dst):
    copied = []
    for path in sorted(src.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(src)
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
        copied.append(target)
    return copied


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--staging", default=Path("/private/tmp/fn-directinstall-minimal"), type=Path)
    parser.add_argument("--manifest", default="HG9Txjx4c_AY-e5iUUKhdj190pxigA.manifest")
    parser.add_argument("--bundles", nargs="*", default=DEFAULT_BUNDLES)
    args = parser.parse_args()

    installed = args.root / "Data/Documents/FortniteGame/PersistentDownloadDir/InstalledBundles"
    journal = installed / "ManifestArchive.journal"
    if not journal.exists():
        raise SystemExit(f"Missing journal: {journal}")

    now = dt.datetime.now(dt.UTC).strftime("%Y.%m.%d-%H.%M.%S")
    backup = journal.with_suffix(journal.suffix + f".bak-{now}")
    shutil.copy2(journal, backup)

    lines = journal.read_text().splitlines()
    fields = {
        "ManifestName": args.manifest,
        "NextManifestName": "",
        "LastUpdateTime": now,
        "LastAccessTime": now,
        "LastContentBackgroundDownloadType": "InstallBundleSourceBPS:DirectInstall",
    }

    copied_total = 0
    for bundle in args.bundles:
        src = args.staging / bundle
        if not src.exists():
            raise SystemExit(f"Missing staged bundle: {src}")
        copied = copy_tree_no_delete(src, installed / bundle)
        copied_total += len(copied)
        update_section(lines, bundle, fields)
        print(f"{bundle}: copied {len(copied)} files")

    journal.write_text("\n".join(lines) + "\n")
    print(f"journal backup: {backup}")
    print(f"journal updated: {journal}")
    print(f"total copied: {copied_total}")


if __name__ == "__main__":
    main()
