#!/usr/bin/env python3
import argparse
import collections
import json
import os
import re
import sys
from pathlib import Path


DEFAULT_NETWORK_DIR = (
    "/Users/michalwitkowski/Library/Containers/"
    "769CB1D2-EC10-4142-A5D6-1354CD879091/Data/Documents/FnMacTweak-network"
)

SUSPECT_RE = re.compile(
    r"kick|violation|pak|integrity|anti.?cheat|jail|debug|simulator|"
    r"receipt|storekit|marketplace|platform|device|provision|entitlement|"
    r"signature|bundle|patch|install|download|content|risk|attest|"
    r"devicecheck|dyld|dylib|hook|inject|frida|substrate|cydia|altstore|"
    r"sideload|proxy|mac|ios|store|catalog|manifest|encryption|key",
    re.IGNORECASE,
)

HIGHLIGHT_KEYS = {
    "EventName",
    "DateOffset",
    "GameSessionID",
    "SessionId",
    "JoinId",
    "Status",
    "Result",
    "OriginalResult",
    "ErrorCode",
    "ErrorMessage",
    "Reason",
    "KickReason",
    "BundleName",
    "BundleSource",
    "InstallState",
    "InstallStateAtLaunch",
    "DidInstall",
    "PatchRequired",
    "ServiceCheckSucceeded",
    "PlatformCheckEnabled",
    "EnvironmentDetectionEnabled",
    "MarketSource",
    "DeviceType",
    "CPU",
    "OS",
    "Platform",
    "AppStore",
    "Storefront",
}


def iter_json_files(paths):
    for raw in paths:
        path = Path(raw).expanduser()
        if path.is_dir():
            yield from sorted(path.glob("*datarouter*.json"))
            continue
        if path.is_file():
            yield path


def load_events(path):
    try:
        with path.open("rb") as handle:
            payload = json.load(handle)
    except Exception as exc:
        print(f"WARN: cannot parse {path}: {exc}", file=sys.stderr)
        return []

    if isinstance(payload, dict) and isinstance(payload.get("Events"), list):
        return [event for event in payload["Events"] if isinstance(event, dict)]
    if isinstance(payload, list):
        return [event for event in payload if isinstance(event, dict)]
    if isinstance(payload, dict):
        return [payload]
    return []


def compact(value, limit=180):
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    else:
        text = "" if value is None else str(value)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text


def flatten(value, prefix=""):
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{prefix}.{key}" if prefix else str(key)
            yield from flatten(child, child_path)
    elif isinstance(value, list):
        for idx, child in enumerate(value):
            child_path = f"{prefix}[{idx}]"
            yield from flatten(child, child_path)
    else:
        yield prefix, value


def event_name(event):
    return str(event.get("EventName") or event.get("eventName") or "(no EventName)")


def summarize(paths, grep=None, limit=120):
    files = list(iter_json_files(paths))
    total_events = 0
    counts = collections.Counter()
    key_counts = collections.Counter()
    first_seen = {}
    highlights = collections.defaultdict(dict)
    suspect_hits = []

    grep_re = re.compile(grep, re.IGNORECASE) if grep else None

    for path in files:
        events = load_events(path)
        for event in events:
            name = event_name(event)
            event_text = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
            if grep_re and not grep_re.search(name) and not grep_re.search(event_text):
                continue

            total_events += 1
            counts[name] += 1
            first_seen.setdefault(name, path)

            for key in event.keys():
                key_counts[key] += 1

            for key in HIGHLIGHT_KEYS:
                if key in event and key not in highlights[name]:
                    highlights[name][key] = compact(event[key])

            for flat_key, value in flatten(event):
                value_text = compact(value, 240)
                if SUSPECT_RE.search(flat_key) or SUSPECT_RE.search(value_text):
                    suspect_hits.append((name, flat_key, value_text, path))

    print(f"files={len(files)} events={total_events}")
    if not files:
        print(f"no datarouter json files found under: {', '.join(paths)}")
        return 0

    print("\n== Event counts ==")
    for name, count in counts.most_common(limit):
        print(f"{count:5d}  {name}  first={first_seen[name].name}")

    print("\n== Highlight fields ==")
    for name, _count in counts.most_common(limit):
        values = highlights.get(name) or {}
        if not values:
            continue
        parts = [f"{key}={values[key]}" for key in sorted(values) if values[key] != ""]
        if parts:
            print(f"{name}: " + " | ".join(parts[:24]))

    print("\n== Suspect fields ==")
    seen = set()
    emitted = 0
    for name, key, value, path in suspect_hits:
        marker = (name, key, value)
        if marker in seen:
            continue
        seen.add(marker)
        print(f"{name}: {key}={value}  file={path.name}")
        emitted += 1
        if emitted >= limit:
            break
    if emitted == 0:
        print("(none)")

    print("\n== Top keys ==")
    for key, count in key_counts.most_common(limit):
        print(f"{count:5d}  {key}")

    return 0


def main():
    parser = argparse.ArgumentParser(
        description="Summarize Fortnite datarouter JSON dumps captured by FnMacTweak."
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=[os.environ.get("FN_NETWORK_DIR", DEFAULT_NETWORK_DIR)],
        help="FnMacTweak-network directory or datarouter JSON files",
    )
    parser.add_argument(
        "--grep",
        help="Only include events whose name or JSON contains this regex",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=120,
        help="Maximum rows per section",
    )
    args = parser.parse_args()
    return summarize(args.paths, grep=args.grep, limit=args.limit)


if __name__ == "__main__":
    raise SystemExit(main())
