#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import frida


DEFAULT_OUTPUT = Path("out/frida-async-package-probe.json")

OFFSETS = [
    ("AsyncLoading skipped-package reporter", 0x007DC06C),
    ("AsyncLoading ImportPackages registrar", 0x007CB620),
    ("AsyncLoading ImportPackages caller", 0x007CBF14),
    ("AsyncLoading failed-read reporter", 0x007DCE28),
    ("AsyncLoading failed-read registrar", 0x007C9A7C),
]

JS_TEMPLATE = r"""
const offsets = __OFFSETS__;
const maxHitsPerHook = __MAX_HITS__;
const main = Process.getModuleByName('FortniteClient-IOS-Shipping');
const counts = {};
const interestingNeedles = [
  '7E28834A4FFA6658',
  'EDCF033E3E527418',
  '26EFC9FE072D05C',
  'LoadErrors',
  'GetExplanationForUnavailablePackage',
  'Unable to identify a valid mount point',
  'skipped package',
  'package root is unknown',
];

function ptrFromValue(value) {
  try { return ptr(value); } catch (e) { return null; }
}

function safeRange(address) {
  try { return Process.findRangeByAddress(address); } catch (e) { return null; }
}

function safeHex(address, size) {
  try { return address.readByteArray(size); } catch (e) { return null; }
}

function bytesToHex(bytes) {
  if (bytes === null) return null;
  const arr = new Uint8Array(bytes);
  let out = '';
  const limit = Math.min(arr.length, 96);
  for (let i = 0; i < limit; i++) {
    out += ('0' + arr[i].toString(16)).slice(-2);
  }
  return out;
}

function safeUtf8(address, limit) {
  try {
    const value = address.readUtf8String(limit);
    if (value && /[A-Za-z0-9_:.\/-]/.test(value)) return value;
  } catch (e) {}
  return null;
}

function safeUtf16(address, limitChars) {
  try {
    const value = address.readUtf16String(limitChars);
    if (value && /[A-Za-z0-9_:.\/-]/.test(value)) return value;
  } catch (e) {}
  return null;
}

function safeU64(address) {
  try { return '0x' + address.readU64().toString(16); } catch (e) { return null; }
}

function previewPointer(value) {
  const address = ptrFromValue(value);
  if (address === null || address.isNull()) {
    return { value: String(value), null: address !== null && address.isNull() };
  }
  const range = safeRange(address);
  const out = {
    value: String(address),
    range: range ? {
      base: String(range.base),
      size: range.size,
      protection: range.protection,
      file: range.file ? range.file.path : null,
    } : null,
    u64: null,
    utf8: null,
    utf16: null,
    hex: null,
  };
  if (range && range.protection.indexOf('r') !== -1) {
    out.u64 = safeU64(address);
    out.utf8 = safeUtf8(address, 160);
    out.utf16 = safeUtf16(address, 120);
    out.hex = bytesToHex(safeHex(address, 64));
  }
  return out;
}

function backtrace(context) {
  try {
    return Thread.backtrace(context, Backtracer.ACCURATE)
      .slice(0, 16)
      .map(addr => {
        const symbol = DebugSymbol.fromAddress(addr);
        return {
          address: String(addr),
          module: symbol.moduleName || null,
          name: symbol.name || null,
        };
      });
  } catch (e) {
    return [{ error: String(e) }];
  }
}

function shouldEmit(label, hitIndex, args) {
  if (hitIndex <= maxHitsPerHook) return true;
  if (label.indexOf('reporter') !== -1) return true;
  const text = JSON.stringify(args);
  return interestingNeedles.some(needle => text.indexOf(needle) !== -1);
}

function installHook(label, offset) {
  const target = main.base.add(offset);
  counts[label] = 0;
  send({ type: 'hook_install', label, offset: '0x' + offset.toString(16), target: String(target) });
  Interceptor.attach(target, {
    onEnter(args) {
      counts[label] += 1;
      this.label = label;
      this.hitIndex = counts[label];
      this.emit = false;
      const regs = [];
      for (let i = 0; i < 8; i++) {
        const value = this.context['x' + i];
        regs.push(previewPointer(value));
      }
      this.regs = regs;
      if (!shouldEmit(label, this.hitIndex, regs)) return;
      this.emit = true;
      send({
        type: 'hook_enter',
        label,
        hit: this.hitIndex,
        target: String(target),
        lr: String(this.context.lr),
        pc: String(this.context.pc),
        regs,
        backtrace: backtrace(this.context),
      });
    },
    onLeave(retval) {
      if (!this.emit) return;
      send({
        type: 'hook_leave',
        label: this.label,
        hit: this.hitIndex,
        retval: previewPointer(retval),
      });
    }
  });
}

for (const [label, offset] of offsets) {
  try {
    installHook(label, offset);
  } catch (e) {
    send({ type: 'hook_error', label, offset: '0x' + offset.toString(16), error: String(e) });
  }
}

send({
  type: 'ready',
  main: { base: String(main.base), size: main.size, path: main.path },
  offsets: offsets.map(([label, offset]) => ({ label, offset: '0x' + offset.toString(16), address: String(main.base.add(offset)) })),
});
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


def build_js(max_hits: int) -> str:
    return (
        JS_TEMPLATE
        .replace("__OFFSETS__", json.dumps(OFFSETS))
        .replace("__MAX_HITS__", str(max_hits))
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Hook async package-load resolver offsets with Frida.")
    parser.add_argument("--host", default="127.0.0.1:27042")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--duration", type=float, default=90.0)
    parser.add_argument("--max-hits", type=int, default=40)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    device = wait_device(args.host, args.timeout)
    session = device.attach("Gadget")
    messages: list[dict[str, Any]] = []

    def on_message(message: dict[str, Any], _data: bytes | None) -> None:
        message = dict(message)
        message["captured_at"] = now()
        messages.append(message)
        payload = message.get("payload") or {}
        if message.get("type") == "send":
            kind = payload.get("type")
            label = payload.get("label", "")
            hit = payload.get("hit", "")
            if kind in {"ready", "hook_install", "hook_error", "hook_enter", "hook_leave"}:
                print(f"{now()} {kind} {label} {hit}", flush=True)
        else:
            print(f"{now()} {message.get('type')}: {message}", flush=True)

    script = session.create_script(build_js(args.max_hits))
    script.on("message", on_message)
    script.load()

    deadline = time.monotonic() + args.duration
    try:
        while time.monotonic() < deadline:
            time.sleep(0.25)
    finally:
        errors: list[str] = []
        try:
            script.unload()
        except Exception as exc:
            errors.append(f"script.unload: {exc!r}")
        try:
            session.detach()
        except Exception as exc:
            errors.append(f"session.detach: {exc!r}")

    report = {
        "captured_at": now(),
        "host": args.host,
        "duration": args.duration,
        "offsets": OFFSETS,
        "messages": messages,
        "errors": errors,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
