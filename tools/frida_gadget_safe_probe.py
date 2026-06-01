#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import frida


DEFAULT_OUTPUT = Path("out/frida-gadget-safe-probe.json")

JS_PROBE = r"""
function asciiPattern(s) {
  return s.split('').map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join(' ');
}

function readCStringAt(mod, imageOffset) {
  const address = mod.base.add(imageOffset);
  let text = null;
  try {
    text = address.readUtf8String();
  } catch (e) {
    text = 'ERR:' + e.message;
  }
  return {
    offset: '0x' + imageOffset.toString(16),
    address: String(address),
    text
  };
}

const main = Process.getModuleByName('FortniteClient-IOS-Shipping');
const interestingOffsets = [
  ['IpConnection::SendToSocket', 0x42ed290],
  ['UNetConnection::FlushNet', 0x366610c],
  ['UNetConnection::Tick', 0x0d734b8],
  ['NetDriver::TickFlush', 0x0d7aa44],
  ['UChannel::SendBunch candidate', 0x34f3554],
  ['ServerRegisterClient string', 0xc0b0bd3],
  ['ClientSetClientReadiness string', 0xc0b0a54],
  ['ServerOnClientError string', 0xc0b0b03],
  ['FortContentBeaconClientV2 string', 0xc0b1fb9],
];

const runtimeMap = interestingOffsets.map(([label, offset]) => {
  const address = main.base.add(offset);
  let symbol = null;
  let range = null;
  try {
    symbol = DebugSymbol.fromAddress(address).toString();
  } catch (e) {
    symbol = 'ERR:' + e.message;
  }
  try {
    const r = Process.findRangeByAddress(address);
    if (r !== null) {
      range = {
        base: String(r.base),
        size: r.size,
        protection: r.protection,
        file: r.file ? r.file.path : null
      };
    }
  } catch (e) {
    range = { error: e.message };
  }
  return {
    label,
    offset: '0x' + offset.toString(16),
    address: String(address),
    symbol,
    range
  };
});

const stringReads = [
  ['FortContentBeaconClientV2', 0xc0b1fb9],
  ['ServerRegisterClient', 0xc0b0bd3],
  ['ClientSetClientReadiness', 0xc0b0a54],
  ['ServerOnClientError', 0xc0b0b03],
  ['bIsClientInSync', 0xc0b0c2f],
  ['EContentBeaconErrorCode', 0xc0b1a55],
].map(([expected, offset]) => Object.assign({ expected }, readCStringAt(main, offset)));

const scans = [];
for (const needle of [
  'FortContentBeaconClientV2',
  'ServerOnClientError',
  'KickPlayerPakFileViolation',
  'PakFile',
  'ContentBeacon'
]) {
  try {
    const hits = Memory.scanSync(main.base, main.size, asciiPattern(needle))
      .slice(0, 32)
      .map(h => ({
        address: String(h.address),
        offset: String(h.address.sub(main.base)),
        size: h.size
      }));
    scans.push({ needle, hits });
  } catch (e) {
    scans.push({ needle, error: e.message });
  }
}

const modules = Process.enumerateModules()
  .filter(m => /Fortnite|Frida|FnMac|EOS|Cydia|Marketplace/i.test(m.name))
  .map(m => ({ name: m.name, base: String(m.base), size: m.size, path: m.path }));

let imports = [];
try {
  imports = main.enumerateImports()
    .filter(i => /send|recv|open|stat|rename|unlink|mmap|objc_msgSend|URL|NSLog/i.test(i.name))
    .slice(0, 200)
    .map(i => ({ name: i.name, module: i.module, type: i.type, address: String(i.address) }));
} catch (e) {
  imports = [{ error: e.message }];
}

const threads = Process.enumerateThreads()
  .slice(0, 80)
  .map(t => ({
    id: t.id,
    state: t.state,
    pc: String(t.context.pc),
    lr: t.context.lr ? String(t.context.lr) : null,
    sp: String(t.context.sp)
  }));

send({
  type: 'safe_probe',
  arch: Process.arch,
  platform: Process.platform,
  pointerSize: Process.pointerSize,
  objcAvailable: !!globalThis.ObjC,
  main: { base: String(main.base), size: main.size, path: main.path },
  modules,
  runtimeMap,
  stringReads,
  scans,
  imports,
  threads
});
"""


def wait_for_device(host: str, timeout: float) -> Any:
    manager = frida.get_device_manager()
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            device = manager.add_remote_device(host)
            device.enumerate_processes()
            return device
        except Exception as exc:  # Frida exposes several transient errors here.
            last_error = exc
            time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for Frida Gadget at {host}: {last_error}")


def run_probe(host: str, timeout: float) -> dict[str, Any]:
    device = wait_for_device(host, timeout)
    processes = [(process.pid, process.name) for process in device.enumerate_processes()]
    target = "Gadget"
    if not any(name == target for _pid, name in processes):
        if len(processes) == 1:
            target = processes[0][1]
        else:
            raise RuntimeError(f"Could not find Gadget process. Processes: {processes}")

    session = device.attach(target)
    messages: list[dict[str, Any]] = []

    def on_message(message: dict[str, Any], _data: bytes | None) -> None:
        messages.append(message)

    script = session.create_script(JS_PROBE)
    script.on("message", on_message)
    script.load()
    script.unload()
    session.detach()

    return {
        "captured_at": datetime.now().isoformat(timespec="seconds"),
        "host": host,
        "processes": processes,
        "messages": messages,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run a safe, non-hooking Frida Gadget probe against Fortnite."
    )
    parser.add_argument("--host", default="127.0.0.1:27042")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    report = run_probe(args.host, args.timeout)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
