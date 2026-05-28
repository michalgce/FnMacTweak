#!/usr/bin/env python3
import argparse
import base64
import json
import re
from pathlib import Path


DEFAULT_DOCS = Path("/Users/michalwitkowski/Library/Containers/769CB1D2-EC10-4142-A5D6-1354CD879091/Data/Documents")
FNV_OFFSET = 1469598103934665603
FNV_PRIME = 1099511628211


def fnv1a64(data):
    value = FNV_OFFSET
    for byte in data:
        value ^= byte
        value = (value * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return f"0x{value:016x}"


def ascii_preview(data, limit=96):
    out = []
    for byte in data[:limit]:
        out.append(chr(byte) if 0x20 <= byte <= 0x7E else ".")
    suffix = "..." if len(data) > limit else ""
    return "".join(out) + suffix


def hex_preview(data, limit=96):
    suffix = " ..." if len(data) > limit else ""
    return " ".join(f"{byte:02x}" for byte in data[:limit]) + suffix


def parse_payload_log(path):
    records = []
    if not path.exists():
        return records

    pattern = re.compile(
        r"t=(?P<t>[0-9.]+) op=(?P<op>\S+) fd=(?P<fd>-?\d+) peer=(?P<peer>\S+) "
        r"port=(?P<port>\d+)(?: recvfromOrdinal=(?P<recvfromOrdinal>\d+))? "
        r"requested=(?P<requested>\d+) result=(?P<result>-?\d+) errno=(?P<errno>\d+) "
        r"(?:(?:hash=(?P<hash>0x[0-9a-fA-F]+) )?)payload_len=(?P<payload_len>\d+) "
        r"payload_base64=(?P<payload_base64>\S+)"
    )

    for line in path.read_text(errors="replace").splitlines():
        match = pattern.search(line)
        if not match:
            continue
        item = match.groupdict()
        payload = base64.b64decode(item["payload_base64"], validate=False)
        item["time"] = float(item["t"])
        item["fd"] = int(item["fd"])
        item["port"] = int(item["port"])
        item["recvfromOrdinal"] = int(item["recvfromOrdinal"] or 0)
        item["requested"] = int(item["requested"])
        item["result"] = int(item["result"])
        item["errno"] = int(item["errno"])
        item["payload_len"] = int(item["payload_len"])
        item["payload"] = payload
        item["hash"] = (item["hash"] or fnv1a64(payload)).lower()
        records.append(item)
    return records


def latest_snapshot(network_dir, reason):
    files = sorted(network_dir.glob("uenet-flight-*.json"), key=lambda path: path.stat().st_mtime, reverse=True)
    if not reason:
        return files[0] if files else None
    reason_lower = reason.lower()
    for path in files:
        if reason_lower in path.name.lower():
            return path
    return None


def docs_for_snapshot(snapshot_path, fallback_docs):
    if not snapshot_path:
        return fallback_docs
    parent = snapshot_path.parent
    if parent.name == "FnMacTweak-network":
        return parent.parent
    return fallback_docs


def build_payload_index(records):
    by_hash = {}
    for record in records:
        by_hash.setdefault(record["hash"], []).append(record)
    return by_hash


def best_payload_match(packet, by_hash):
    matches = by_hash.get(str(packet.get("hash", "")).lower(), [])
    if not matches:
        return None

    packet_time = float(packet.get("time", 0))
    peer = packet.get("peer")
    result = int(packet.get("result", -1))
    op = packet.get("op")

    def score(record):
        return (
            0 if record["peer"] == peer else 1,
            0 if record["result"] == result else 1,
            0 if record["op"] == op else 1,
            abs(record["time"] - packet_time),
        )

    return sorted(matches, key=score)[0]


def main():
    parser = argparse.ArgumentParser(description="Correlate UENet flight snapshots with full payload logs.")
    parser.add_argument("--docs", type=Path, default=DEFAULT_DOCS)
    parser.add_argument("--snapshot", type=Path)
    parser.add_argument("--reason", default="Core")
    parser.add_argument("--last", type=int, default=40)
    parser.add_argument("--min-age", type=float, default=None, help="Only show packets this many seconds or newer before snapshot.")
    parser.add_argument("--send-window", type=float, default=2.0, help="Show outgoing payloads within this many seconds before snapshot.")
    args = parser.parse_args()

    network_dir = args.docs / "FnMacTweak-network"
    snapshot_path = args.snapshot or latest_snapshot(network_dir, args.reason)
    if not snapshot_path:
        raise SystemExit("No flight snapshot found.")

    docs_dir = docs_for_snapshot(snapshot_path, args.docs)
    payload_log = docs_dir / "FnMacTweak-uenet-payloads.log"
    payloads = parse_payload_log(payload_log)
    payload_index = build_payload_index(payloads)

    snapshot = json.loads(snapshot_path.read_text())
    packets = snapshot.get("packets", [])
    event_time = None
    if packets:
        event_time = max(float(packet.get("time", 0)) + float(packet.get("ageSeconds", 0)) for packet in packets)
    if args.min_age is not None:
        packets = [packet for packet in packets if float(packet.get("ageSeconds", 999999)) <= args.min_age]
    packets = packets[-args.last:]

    print(f"snapshot={snapshot_path}")
    print(f"reason={snapshot.get('reason')} packetCount={snapshot.get('packetCount')} shown={len(packets)} payloadRecords={len(payloads)}")
    print()

    for packet in packets:
        match = best_payload_match(packet, payload_index)
        payload = match["payload"] if match else base64.b64decode(packet.get("previewBase64", "") or b"", validate=False)
        full_marker = "full" if match else "preview"
        recvfrom_ordinal = packet.get("recvfromOrdinal", 0)
        print(
            f"seq={packet.get('seq')} recvfromOrdinal={recvfrom_ordinal} age={float(packet.get('ageSeconds', 0)):.3f}s "
            f"op={packet.get('op')} len={packet.get('result')} hash={packet.get('hash')} payload={full_marker}"
        )
        print(f"  ascii={ascii_preview(payload)}")
        print(f"  hex={hex_preview(payload)}")
        if match:
            print(f"  payload_base64={match['payload_base64']}")
        else:
            print(f"  preview_base64={packet.get('previewBase64', '')}")
        print()

    if event_time is None or args.send_window <= 0:
        return

    outgoing = [
        record for record in payloads
        if record["op"] in {"send", "sendto", "sendmsg"} and 0 <= event_time - record["time"] <= args.send_window
    ]
    if not outgoing:
        print(f"outgoingWithin={args.send_window:.3f}s none")
        return

    print(f"outgoingWithin={args.send_window:.3f}s count={len(outgoing)}")
    print()
    for record in outgoing:
        age = event_time - record["time"]
        payload = record["payload"]
        print(
            f"send age={age:.3f}s op={record['op']} fd={record['fd']} peer={record['peer']} "
            f"len={record['result']} hash={record['hash']}"
        )
        print(f"  ascii={ascii_preview(payload)}")
        print(f"  hex={hex_preview(payload)}")
        print(f"  payload_base64={record['payload_base64']}")
        print()


if __name__ == "__main__":
    main()
