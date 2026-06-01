#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import frida


DEFAULT_OUTPUT = Path("out/frida-offset-window-probe.json")

OFFSETS = [
    ("EActivePreTravelSetupStepsMask::WaitingForDownloadableContent", 0xBF5050D),
    ("EActivePreTravelSetupStepsMask::WaitingForContentBeaconDisconnect", 0xBF5058A),
    ("EActivePreTravelSetupStepsMask::WaitingForSecondContentBeacon", 0xBF505CC),
    ("EMatchmakingV2Fork_ContentBeacon::Begin", 0xBF52254),
    ("EMatchmakingV2Fork_ContentBeacon::Completed", 0xBF522A3),
    ("EMatchmakingV2Fork_ContentBeacon::Failed", 0xBF522CF),
    ("EMatchmakingV2Fork_ContentBeacon::V2_OnContentBeaconErrorFailed", 0xBF52394),
    ("EMatchmakingV2Fork_ContentBeacon::V2_OnClientReadinessChangedFailed", 0xBF52415),
    ("EMatchmakingV2Fork_ContentBeacon::V2_OnClientReadinessChangedSuccess", 0xBF52459),
    ("EMatchmakingErrorV2::ContentBeaconError", 0xBF50C41),
    ("EMatchmakingErrorV2::ContentGatingCheckFailed", 0xBF50F20),
    ("FortContentBeaconClientV2", 0xC0B1FB9),
    ("ServerRegisterClient", 0xC0B0BD3),
    ("ClientSetClientReadiness", 0xC0B0A54),
    ("ServerOnClientError", 0xC0B0B03),
]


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


def build_js(offsets: list[tuple[str, int]], window: int) -> str:
    return f"""
const offsets = {json.dumps(offsets)};
const windowSize = {int(window)};
const main = Process.getModuleByName('FortniteClient-IOS-Shipping');
function safeString(address, limit) {{
  try {{ return address.readUtf8String(); }} catch (e) {{ return null; }}
}}
function readWindow(center) {{
  const start = Math.max(0, center - windowSize);
  const end = center + windowSize;
  const out = [];
  let p = start;
  while (p < end && out.length < 80) {{
    const s = safeString(main.base.add(p), 180);
    if (s !== null && s.length >= 4 && /[A-Za-z]/.test(s)) {{
      out.push({{ offset: '0x' + p.toString(16), address: String(main.base.add(p)), text: s }});
      p += Math.max(1, s.length) + 1;
    }} else {{
      p++;
    }}
  }}
  return out;
}}
const reads = offsets.map(([label, offset]) => ({{
  label,
  offset: '0x' + offset.toString(16),
  address: String(main.base.add(offset)),
  text: safeString(main.base.add(offset), 220),
  window: readWindow(offset)
}}));
send({{ type: 'offset_window_probe', main: {{ base: String(main.base), size: main.size, path: main.path }}, reads }});
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Tiny Frida offset/window reader.")
    parser.add_argument("--host", default="127.0.0.1:27042")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--window", type=lambda value: int(value, 0), default=0x260)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    device = wait_device(args.host, args.timeout)
    session = device.attach("Gadget")
    messages: list[dict[str, Any]] = []
    script = session.create_script(build_js(OFFSETS, args.window))
    script.on("message", lambda message, _data: messages.append(message))
    script.load()
    script.unload()
    session.detach()

    report = {
        "captured_at": datetime.now().isoformat(timespec="seconds"),
        "messages": messages,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
