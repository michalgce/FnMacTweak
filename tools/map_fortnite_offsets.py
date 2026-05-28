#!/usr/bin/env python3
import argparse
import re
from pathlib import Path


DEFAULT_DOCS = Path(
    "/Users/michalwitkowski/Library/Containers/"
    "769CB1D2-EC10-4142-A5D6-1354CD879091/Data/Documents"
)

KNOWN_RANGES = [
    ("PacketHandler", 0x3367000, 0x3369000),
    ("SocketPath", 0x42E8000, 0x42FC000),
    ("UNetLow", 0x0D70000, 0x0D90000),
    ("AESGCM", 0x8C09000, 0x8C0B000),
    ("NetDriverRPC", 0x3650000, 0x3682000),
    ("SharedNetPath", 0x2B4A000, 0x2B4C000),
]

SEED_LABELS = {
    0x3367AA0: "PacketHandler::Incoming",
    0x3367EE4: "PacketHandler::Outgoing",
    0x8C09EB0: "PacketHandler AESGCM decrypt",
    0x8C0A214: "PacketHandler AESGCM encrypt",
}


def parse_int(value: str) -> int:
    return int(value, 16) if value.lower().startswith("0x") else int(value)


def range_label(offset: int) -> str:
    for label, start, end in KNOWN_RANGES:
        if start <= offset < end:
            return label
    return "unknown"


def load_xrefs(path: Path) -> dict[int, set[str]]:
    labels: dict[int, set[str]] = {}
    for off, label in SEED_LABELS.items():
        labels.setdefault(off, set()).add(label)

    if not path.exists():
        return labels

    pattern = re.compile(r"fortnite-xref label=(.*?) .*?functionOff=0x([0-9a-fA-F]+)")
    for line in path.read_text(errors="replace").splitlines():
        match = pattern.search(line)
        if not match:
            continue
        label = match.group(1)
        function_off = int(match.group(2), 16)
        if function_off:
            labels.setdefault(function_off, set()).add(label)
    return labels


def load_stack_offsets(path: Path) -> list[int]:
    if not path.exists():
        return []
    offsets: set[int] = set()
    for line in path.read_text(errors="replace").splitlines():
        for value in re.findall(r"0x[0-9a-fA-F]+", line):
            off = int(value, 16)
            if 0x1000 <= off <= 0x0D000000:
                offsets.add(off)
    return sorted(offsets)


def nearest_labels(offset: int, labels: dict[int, set[str]], limit: int) -> list[tuple[int, str, int]]:
    rows = []
    for known_off, names in labels.items():
        delta = offset - known_off
        if abs(delta) <= limit:
            rows.append((known_off, " / ".join(sorted(names)), delta))
    return sorted(rows, key=lambda row: (abs(row[2]), row[0]))[:4]


def main() -> int:
    parser = argparse.ArgumentParser(description="Map Fortnite image offsets from FnMacTweak logs.")
    parser.add_argument("offsets", nargs="*", help="Offsets like 0x3661770. If omitted, stack log offsets are used.")
    parser.add_argument("--docs", type=Path, default=DEFAULT_DOCS)
    parser.add_argument("--near", type=lambda value: parse_int(value), default=0x40000)
    args = parser.parse_args()

    ue_events = args.docs / "FnMacTweak-ue-events.log"
    stack_log = args.docs / "FnMacTweak-uenet-stack.log"
    labels = load_xrefs(ue_events)

    if args.offsets:
        offsets = sorted({parse_int(value) for value in args.offsets})
    else:
        offsets = load_stack_offsets(stack_log)

    if not offsets:
        print("No offsets found.")
        return 1

    for off in offsets:
        print(f"0x{off:x}  region={range_label(off)}")
        nearby = nearest_labels(off, labels, args.near)
        if not nearby:
            print("  nearest: none within window")
            continue
        for known_off, label, delta in nearby:
            sign = "+" if delta >= 0 else "-"
            print(f"  nearest: 0x{known_off:x} {label} ({sign}0x{abs(delta):x})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
