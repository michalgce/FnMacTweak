#!/usr/bin/env python3
import argparse
import collections
import json
import os
from pathlib import Path


DEFAULT_NETWORK_DIR = (
    "/Users/michalwitkowski/Library/Containers/"
    "769CB1D2-EC10-4142-A5D6-1354CD879091/Data/Documents/FnMacTweak-network"
)


def load_snapshot(path):
    with path.open("rb") as handle:
        data = json.load(handle)
    paks = data.get("paks") or []
    if not isinstance(paks, list):
        paks = []
    return data, {str(row.get("path")): row for row in paks if row.get("path")}


def fmt_counts(data):
    counts = data.get("counts") or {}
    game = data.get("gameCustomCounts") or {}
    return (
        f"pak={counts.get('pak', 0)} ucas={counts.get('ucas', 0)} "
        f"utoc={counts.get('utoc', 0)} sig={counts.get('sig', 0)} "
        f"gamecustom={game.get('pak', 0)}/{game.get('ucas', 0)}/"
        f"{game.get('utoc', 0)}/{game.get('sig', 0)}"
    )


def group_name(path):
    parts = Path(path).parts
    if len(parts) >= 2 and parts[0] in {"InstalledBundles", "GameCustom"}:
        return "/".join(parts[:2])
    if parts:
        return parts[0]
    return "(root)"


def print_snapshot(path, data, paks, limit):
    print(f"snapshot={path}")
    print(f"reason={data.get('reason', '')} {fmt_counts(data)}")

    no_sig = sorted(
        (row for row in paks.values() if not row.get("hasSig")),
        key=lambda row: (group_name(str(row.get("path"))), str(row.get("path"))),
    )
    by_group = collections.Counter(group_name(str(row.get("path"))) for row in no_sig)
    print("\n== Pak files without .sig by group ==")
    if not by_group:
        print("(none)")
    for group, count in by_group.most_common():
        print(f"{count:4d}  {group}")

    print("\n== Pak files without .sig examples ==")
    for row in no_sig[:limit]:
        print(f"{row.get('size', 0):12}  {row.get('path')}")
    if len(no_sig) > limit:
        print(f"... {len(no_sig) - limit} more")

    gamecustom = [row for row in paks.values() if "GameCustom" in str(row.get("path"))]
    print("\n== GameCustom pak files ==")
    if not gamecustom:
        print("(none)")
    for row in sorted(gamecustom, key=lambda row: str(row.get("path")))[:limit]:
        sig = "sig" if row.get("hasSig") else "NO-SIG"
        print(f"{row.get('size', 0):12}  {sig:6}  {row.get('path')}")
    if len(gamecustom) > limit:
        print(f"... {len(gamecustom) - limit} more")

    basenames = collections.defaultdict(list)
    for path_name in paks:
        basenames[Path(path_name).name].append(path_name)
    dupes = {name: paths for name, paths in basenames.items() if len(paths) > 1}
    print("\n== Duplicate pak basenames ==")
    if not dupes:
        print("(none)")
    for name, paths in sorted(dupes.items())[:limit]:
        print(name)
        for item in sorted(paths):
            print(f"  {item}")


def print_diff(old_path, old_paks, new_path, new_paks, limit):
    old_set = set(old_paks)
    new_set = set(new_paks)
    added = sorted(new_set - old_set)
    removed = sorted(old_set - new_set)
    changed = sorted(
        path
        for path in old_set & new_set
        if old_paks[path].get("size") != new_paks[path].get("size")
        or old_paks[path].get("hasSig") != new_paks[path].get("hasSig")
    )

    print(f"\n== Diff: {old_path.name} -> {new_path.name} ==")
    print(f"added={len(added)} removed={len(removed)} changed={len(changed)}")
    for label, rows in (("added", added), ("removed", removed), ("changed", changed)):
        if not rows:
            continue
        print(f"\n{label}:")
        for path in rows[:limit]:
            print(f"  {path}")
        if len(rows) > limit:
            print(f"  ... {len(rows) - limit} more")


def main():
    parser = argparse.ArgumentParser(
        description="Analyze FnMacTweak content-snapshot JSON files for PakFileViolation clues."
    )
    parser.add_argument(
        "network_dir",
        nargs="?",
        default=os.environ.get("FN_NETWORK_DIR", DEFAULT_NETWORK_DIR),
        help="FnMacTweak-network directory",
    )
    parser.add_argument("--limit", type=int, default=40)
    args = parser.parse_args()

    network_dir = Path(args.network_dir).expanduser()
    files = sorted(network_dir.glob("content-snapshot-*.json"))
    if not files:
        raise SystemExit(f"No content snapshots found under {network_dir}")

    first_path = files[0]
    latest_path = files[-1]
    first_data, first_paks = load_snapshot(first_path)
    latest_data, latest_paks = load_snapshot(latest_path)

    print(f"files={len(files)} first={first_path.name} latest={latest_path.name}")
    print_snapshot(latest_path, latest_data, latest_paks, args.limit)
    if first_path != latest_path:
        print_diff(first_path, first_paks, latest_path, latest_paks, args.limit)


if __name__ == "__main__":
    raise SystemExit(main())
