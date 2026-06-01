#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import frida


DEFAULT_OUTPUT = Path("out/frida-lobby-metadata-probe.json")

TERMS = [
    "EMatchmakingV2Fork_ContentBeacon",
    "EActivePreTravelSetupStepsMask",
    "WaitingForDownloadableContent",
    "WaitingForContentBeaconDisconnect",
    "WaitingForSecondContentBeacon",
    "V2_OnContentBeaconErrorFailed",
    "V2_OnClientReadinessChangedFailed",
    "V2_OnClientReadinessChangedSuccess",
    "ContentGatingCheckFailed",
    "KickPlayerPakFileViolation",
    "PakFile",
    "ContentBeaconError",
    "FailedToAcquireContent",
    "FailedToConnectToContentBeacon",
]

OFFSETS = [
    ["EActivePreTravelSetupStepsMask::WaitingForDownloadableContent", 0xBF5050D],
    ["EActivePreTravelSetupStepsMask::WaitingForContentBeaconDisconnect", 0xBF5058A],
    ["EActivePreTravelSetupStepsMask::WaitingForSecondContentBeacon", 0xBF505CC],
    ["EMatchmakingV2Fork_ContentBeacon::Begin", 0xBF52254],
    ["EMatchmakingV2Fork_ContentBeacon::Completed", 0xBF522A3],
    ["EMatchmakingV2Fork_ContentBeacon::Failed", 0xBF522CF],
    ["EMatchmakingV2Fork_ContentBeacon::V2_OnContentBeaconErrorFailed", 0xBF52394],
    ["EMatchmakingV2Fork_ContentBeacon::V2_OnClientReadinessChangedFailed", 0xBF52415],
    ["EMatchmakingV2Fork_ContentBeacon::V2_OnClientReadinessChangedSuccess", 0xBF52459],
    ["EMatchmakingErrorV2::ContentBeaconError", 0xBF50C41],
    ["EMatchmakingErrorV2::ContentGatingCheckFailed", 0xBF50F20],
    ["FortContentBeaconClientV2", 0xC0B1FB9],
    ["ServerRegisterClient", 0xC0B0BD3],
    ["ClientSetClientReadiness", 0xC0B0A54],
    ["ServerOnClientError", 0xC0B0B03],
]


JS = """
const terms = __TERMS__;
const offsets = __OFFSETS__;
const withPointerScan = __WITH_POINTER_SCAN__;
const withGlobalScan = __WITH_GLOBAL_SCAN__;

function asciiPattern(s) {
  return s.split('').map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join(' ');
}

function readCString(address, limit) {
  try {
    return address.readUtf8String(limit || 256);
  } catch (e) {
    return null;
  }
}

function collectCStringWindow(base, centerOffset, before, after) {
  const start = Math.max(0, centerOffset - before);
  const end = centerOffset + after;
  const out = [];
  const seen = {};
  let cursor = start;
  while (cursor < end) {
    const address = base.add(cursor);
    const text = readCString(address, 220);
    if (text !== null && text.length >= 4 && /[A-Za-z]/.test(text)) {
      const printable = text.split('').filter(c => {
        const n = c.charCodeAt(0);
        return n === 9 || n === 10 || n === 13 || (n >= 32 && n < 127);
      }).length;
      if (printable >= Math.floor(text.length * 0.9) && !seen[cursor]) {
        out.push({ offset: '0x' + cursor.toString(16), address: String(address), text });
        seen[cursor] = true;
        cursor += Math.max(text.length, 1) + 1;
        continue;
      }
    }
    cursor += 1;
  }
  return out;
}

function pointerScanToTargets(ranges, targets) {
  const targetByU64 = {};
  for (const t of targets) {
    targetByU64[t.address] = t;
  }
  const refs = [];
  for (const r of ranges) {
    let cursor = r.base;
    const end = r.base.add(r.size);
    while (cursor.add(8).compare(end) <= 0) {
      let value = null;
      try {
        value = cursor.readPointer();
      } catch (e) {
        break;
      }
      const key = String(value);
      if (targetByU64[key] !== undefined) {
        refs.push({
          refAddress: String(cursor),
          refOffset: String(cursor.sub(Process.getModuleByName('FortniteClient-IOS-Shipping').base)),
          targetLabel: targetByU64[key].label,
          targetOffset: targetByU64[key].offset,
          rangeProtection: r.protection,
          rangeFile: r.file ? r.file.path : null
        });
        if (refs.length >= 256) return refs;
      }
      cursor = cursor.add(8);
    }
  }
  return refs;
}

const main = Process.getModuleByName('FortniteClient-IOS-Shipping');
const scanResults = [];
if (withGlobalScan) {
  for (const term of terms) {
    try {
      const hits = Memory.scanSync(main.base, main.size, asciiPattern(term))
        .slice(0, 64)
        .map(h => ({ address: String(h.address), offset: String(h.address.sub(main.base)), size: h.size }));
      scanResults.push({ term, hits });
    } catch (e) {
      scanResults.push({ term, error: e.message });
    }
  }
}

const offsetReads = offsets.map(([label, offset]) => {
  const address = main.base.add(offset);
  return { label, offset: '0x' + offset.toString(16), address: String(address), text: readCString(address, 260) };
});

const windows = offsets.map(([label, offset]) => ({
  label,
  centerOffset: '0x' + offset.toString(16),
  strings: collectCStringWindow(main.base, offset, 0x180, 0x300).slice(0, 120)
}));

const pointerTargets = offsetReads.map(x => ({ label: x.label, offset: x.offset, address: x.address }));
const ranges = withPointerScan ? Process.enumerateRanges({ protection: 'rw-', coalesce: true })
  .filter(r => r.file !== undefined && r.file !== null &&
               r.file.path !== undefined &&
               r.file.path.indexOf('FortniteClient-IOS-Shipping') !== -1)
  .slice(0, 8) : [];
const pointerRefs = withPointerScan ? pointerScanToTargets(ranges, pointerTargets) : [];

send({
  type: 'lobby_metadata_probe',
  main: { base: String(main.base), size: main.size, path: main.path },
  terms,
  scanResults,
  offsetReads,
  windows,
  pointerRefs,
  writableMainRanges: ranges.map(r => ({ base: String(r.base), size: r.size, protection: r.protection, file: r.file ? r.file.path : null }))
});
"""


def wait_device(host: str, timeout: float) -> Any:
    manager = frida.get_device_manager()
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            device = manager.add_remote_device(host)
            device.enumerate_processes()
            return device
        except Exception as exc:
            last_error = exc
            time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for Frida Gadget at {host}: {last_error}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Passive lobby metadata probe for Fortnite Frida Gadget.")
    parser.add_argument("--host", default="127.0.0.1:27042")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--with-global-scan", action="store_true")
    parser.add_argument("--with-pointer-scan", action="store_true")
    args = parser.parse_args()

    device = wait_device(args.host, args.timeout)
    session = device.attach("Gadget")
    messages: list[dict[str, Any]] = []

    script = session.create_script(
        JS.replace("__TERMS__", json.dumps(TERMS))
        .replace("__OFFSETS__", json.dumps(OFFSETS))
        .replace("__WITH_POINTER_SCAN__", "true" if args.with_pointer_scan else "false")
        .replace("__WITH_GLOBAL_SCAN__", "true" if args.with_global_scan else "false")
    )
    script.on("message", lambda message, _data: messages.append(message))
    script.load()
    script.unload()
    session.detach()

    report = {
        "captured_at": datetime.now().isoformat(timespec="seconds"),
        "host": args.host,
        "messages": messages,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
