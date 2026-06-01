#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import frida


DEFAULT_OUTPUT = Path("out/frida-hook-capability-probe.json")

JS = r"""
const result = {
  type: 'hook_capability_probe',
  objcAvailable: typeof ObjC !== 'undefined' && ObjC.available,
  probes: [],
};

function addProbe(name, resolver) {
  const item = { name, address: null, installed: false, error: null };
  try {
    const address = resolver();
    item.address = address ? String(address) : null;
    if (!address) throw new Error('symbol not found');
    const listener = Interceptor.attach(address, {
      onEnter(args) {},
    });
    listener.detach();
    item.installed = true;
  } catch (e) {
    item.error = String(e);
  }
  result.probes.push(item);
}

function exportByName(name) {
  if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name);
  if (Module.findExportByName) return Module.findExportByName(null, name);
  return null;
}

addProbe('libSystem open', () => exportByName('open'));
addProbe('libSystem write', () => exportByName('write'));
addProbe('libSystem sendto', () => exportByName('sendto'));
addProbe('libobjc objc_msgSend', () => exportByName('objc_msgSend'));

try {
  const main = Process.getModuleByName('FortniteClient-IOS-Shipping');
  result.main = { base: String(main.base), size: main.size, path: main.path };
  addProbe('main IpConnection::SendToSocket', () => main.base.add(0x42ed290));
} catch (e) {
  result.mainError = String(e);
}

send(result);
"""


def now() -> str:
    return datetime.now().isoformat(timespec="milliseconds")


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
    parser = argparse.ArgumentParser(description="Check whether this Frida Gadget can install Interceptor hooks.")
    parser.add_argument("--host", default="127.0.0.1:27042")
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    device = wait_device(args.host, args.timeout)
    session = device.attach("Gadget")
    messages: list[dict[str, Any]] = []
    errors: list[str] = []

    def on_message(message: dict[str, Any], _data: bytes | None) -> None:
        message = dict(message)
        message["captured_at"] = now()
        messages.append(message)

    script = session.create_script(JS)
    script.on("message", on_message)
    script.load()
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and not messages:
        time.sleep(0.05)
    try:
        script.unload()
    except Exception as exc:
        errors.append(f"script.unload: {exc!r}")
    try:
        session.detach()
    except Exception as exc:
        errors.append(f"session.detach: {exc!r}")

    report = {"captured_at": now(), "host": args.host, "messages": messages, "errors": errors}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    payload = next((m.get("payload") for m in messages if m.get("type") == "send"), {})
    for probe in payload.get("probes", []):
        print(f"{probe['name']}: installed={probe['installed']} error={probe['error']}")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
