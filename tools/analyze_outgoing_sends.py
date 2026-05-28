#!/usr/bin/env python3
import argparse
import base64
import collections
import math
import re
from pathlib import Path


DEFAULT_DOCS = Path(
    "/Users/michalwitkowski/Library/Containers/"
    "769CB1D2-EC10-4142-A5D6-1354CD879091/Data/Documents"
)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    total = len(data)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def parse_pairs(line: str) -> dict[str, str]:
    out = {}
    for key, value in re.findall(r"(\w+)=([^ ]+)", line):
        out[key] = value
    return out


def load_payloads(path: Path) -> list[dict]:
    rows = []
    if not path.exists():
        return rows
    for line in path.read_text(errors="replace").splitlines():
        if " op=send" not in line:
            continue
        fields = parse_pairs(line)
        payload_b64 = fields.get("payload_base64")
        if not payload_b64:
            continue
        try:
            payload = base64.b64decode(payload_b64, validate=False)
        except Exception:
            continue
        rows.append(
            {
                "t": float(fields.get("t", "0")),
                "op": fields.get("op", "?"),
                "fd": fields.get("fd", "?"),
                "peer": fields.get("peer", "?"),
                "len": int(fields.get("payload_len", fields.get("result", "0"))),
                "hash": fields.get("hash", "?"),
                "payload": payload,
            }
        )
    return rows


def load_stack_signatures(path: Path) -> dict[str, collections.Counter]:
    by_hash: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    if not path.exists():
        return by_hash
    pattern = re.compile(r"hash=(0x[0-9a-fA-F]+).*?keyOffsets=([^ ]+)")
    for line in path.read_text(errors="replace").splitlines():
        if "op=send" not in line or "key-stack" not in line:
            continue
        match = pattern.search(line)
        if not match:
            continue
        packet_hash = match.group(1)
        sig = match.group(2)
        by_hash[packet_hash][sig] += 1
    return by_hash


def prefix_key(payload: bytes, n: int = 8) -> str:
    return payload[:n].hex() if payload else ""


def main() -> int:
    parser = argparse.ArgumentParser(description="Summarize outgoing Fortnite UDP sends from FnMacTweak logs.")
    parser.add_argument("--docs", type=Path, default=DEFAULT_DOCS)
    parser.add_argument("--top", type=int, default=20)
    parser.add_argument("--samples", type=int, default=3)
    args = parser.parse_args()

    rows = load_payloads(args.docs / "FnMacTweak-uenet-payloads.log")
    stack_by_hash = load_stack_signatures(args.docs / "FnMacTweak-uenet-stack.log")
    if not rows:
        print("No outgoing payload rows found.")
        return 1

    by_len = collections.defaultdict(list)
    by_prefix = collections.defaultdict(list)
    for row in rows:
        by_len[row["len"]].append(row)
        by_prefix[prefix_key(row["payload"])].append(row)

    print(f"outgoing_payloads={len(rows)} peers={len({row['peer'] for row in rows})}")
    print("\nlengths:")
    for length, items in sorted(by_len.items(), key=lambda kv: (-len(kv[1]), kv[0]))[: args.top]:
        ent = sum(entropy(item["payload"]) for item in items) / len(items)
        print(f"  len={length:<4} count={len(items):<4} avg_entropy={ent:.2f}")

    print("\nprefixes:")
    for pref, items in sorted(by_prefix.items(), key=lambda kv: (-len(kv[1]), kv[0]))[: args.top]:
        lengths = collections.Counter(item["len"] for item in items).most_common(5)
        lengths_text = ",".join(f"{length}x{count}" for length, count in lengths)
        print(f"  prefix={pref:<16} count={len(items):<4} lengths={lengths_text}")

    print("\nsamples:")
    for row in rows[-args.samples :]:
        payload = row["payload"]
        stack_sig = stack_by_hash.get(row["hash"], collections.Counter()).most_common(1)
        stack_text = stack_sig[0][0] if stack_sig else "?"
        print(
            f"  t={row['t']:.6f} {row['op']} {row['peer']} len={row['len']} "
            f"hash={row['hash']} first16={payload[:16].hex()} entropy={entropy(payload):.2f}"
        )
        print(f"    stack={stack_text}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
