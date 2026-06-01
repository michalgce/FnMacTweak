#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import frida


DEFAULT_OUTPUT = Path("out/frida-network-ring-capture.json")

JS_TEMPLATE = r"""
const durationSec = __DURATION__;
const maxEvents = __MAX_EVENTS__;
const ring = [];
let dropped = 0;

function findExport(name) {
  if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name);
  if (Module.findExportByName) return Module.findExportByName(null, name);
  return null;
}

function bytesHex(p, n) {
  try {
    const len = Math.min(Number(n), 96);
    const arr = new Uint8Array(p.readByteArray(len));
    let out = '';
    for (let i = 0; i < arr.length; i++) out += ('0' + arr[i].toString(16)).slice(-2);
    return out;
  } catch (e) {
    return null;
  }
}

function bt(context) {
  try {
    return Thread.backtrace(context, Backtracer.ACCURATE).slice(0, 18).map(a => {
      const s = DebugSymbol.fromAddress(a);
      return { address: String(a), module: s.moduleName || null, name: s.name || null };
    });
  } catch (e) {
    return [{ error: String(e) }];
  }
}

function hasMain(frames) {
  return frames.some(f => f.module === 'FortniteClient-IOS-Shipping');
}

function push(ev) {
  if (ring.length >= maxEvents) {
    ring.shift();
    dropped++;
  }
  ring.push(ev);
}

function hookBufferFn(name, direction, bufIndex, lenIndex) {
  const addr = findExport(name);
  if (!addr) {
    send({ type: 'hook_error', symbol: name, error: 'not found' });
    return;
  }
  try {
    Interceptor.attach(addr, {
      onEnter(args) {
        const len = args[lenIndex].toUInt32 ? args[lenIndex].toUInt32() : Number(args[lenIndex]);
        if (len <= 0 || len > 65536) return;
        const frames = bt(this.context);
        if (onlyMain && !hasMain(frames)) return;
        push({
          type: name,
          direction,
          ts: Date.now(),
          fd: args[0].toInt32(),
          len,
          sampleHex: bytesHex(args[bufIndex], len),
          backtrace: frames,
        });
      }
    });
    send({ type: 'hook_installed', symbol: name, address: String(addr) });
  } catch (e) {
    send({ type: 'hook_error', symbol: name, address: String(addr), error: String(e) });
  }
}

function hookMsgFn(name, direction) {
  const addr = findExport(name);
  if (!addr) {
    send({ type: 'hook_error', symbol: name, error: 'not found' });
    return;
  }
  try {
    Interceptor.attach(addr, {
      onEnter(args) {
        const frames = bt(this.context);
        if (onlyMain && !hasMain(frames)) return;
        let total = 0;
        let firstHex = null;
        try {
          const msg = args[1];
          const iov = msg.add(Process.pointerSize * 2).readPointer();
          const iovlen = msg.add(Process.pointerSize * 3).readPointer().toUInt32();
          const count = Math.min(iovlen, 16);
          for (let i = 0; i < count; i++) {
            const base = iov.add(i * Process.pointerSize * 2).readPointer();
            const len = iov.add(i * Process.pointerSize * 2 + Process.pointerSize).readPointer().toUInt32();
            total += len;
            if (firstHex === null && len > 0) firstHex = bytesHex(base, len);
          }
        } catch (e) {}
        push({
          type: name,
          direction,
          ts: Date.now(),
          fd: args[0].toInt32(),
          len: total,
          sampleHex: firstHex,
          backtrace: frames,
        });
      }
    });
    send({ type: 'hook_installed', symbol: name, address: String(addr) });
  } catch (e) {
    send({ type: 'hook_error', symbol: name, address: String(addr), error: String(e) });
  }
}

function hookConnect() {
  const addr = findExport('connect');
  if (!addr) {
    send({ type: 'hook_error', symbol: 'connect', error: 'not found' });
    return;
  }
  try {
    Interceptor.attach(addr, {
      onEnter(args) {
        const frames = bt(this.context);
        if (onlyMain && !hasMain(frames)) return;
        push({ type: 'connect', direction: 'out', ts: Date.now(), fd: args[0].toInt32(), backtrace: frames });
      }
    });
    send({ type: 'hook_installed', symbol: 'connect', address: String(addr) });
  } catch (e) {
    send({ type: 'hook_error', symbol: 'connect', address: String(addr), error: String(e) });
  }
}

const onlyMain = __ONLY_MAIN__;
let main = null;
try { main = Process.getModuleByName('FortniteClient-IOS-Shipping'); } catch (e) {}
send({ type: 'ready', main: main ? { base: String(main.base), size: main.size, path: main.path } : null });

hookConnect();
hookBufferFn('send', 'out', 1, 2);
hookBufferFn('sendto', 'out', 1, 2);
hookMsgFn('sendmsg', 'out');
hookBufferFn('recv', 'in', 1, 2);
hookBufferFn('recvfrom', 'in', 1, 2);
hookMsgFn('recvmsg', 'in');

setTimeout(() => {
  send({ type: 'summary', events: ring, dropped });
}, Math.max(1000, durationSec * 1000 - 250));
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
    parser = argparse.ArgumentParser(description="Capture network syscall ring with Frida backtraces.")
    parser.add_argument("--host", default="127.0.0.1:27042")
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--duration", type=float, default=120.0)
    parser.add_argument("--max-events", type=int, default=240)
    parser.add_argument("--all-stacks", action="store_true", help="Do not require a Fortnite frame in syscall backtraces.")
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
        payload = message.get("payload") or {}
        if message.get("type") == "send" and payload.get("type") in {"ready", "hook_installed", "hook_error", "summary"}:
            if payload.get("type") == "summary":
                print(f"{now()} summary events={len(payload.get('events', []))} dropped={payload.get('dropped')}", flush=True)
            else:
                print(f"{now()} {payload.get('type')} {payload}", flush=True)

    script = session.create_script(
        JS_TEMPLATE
        .replace("__DURATION__", str(float(args.duration)))
        .replace("__MAX_EVENTS__", str(int(args.max_events)))
        .replace("__ONLY_MAIN__", "false" if args.all_stacks else "true")
    )
    script.on("message", on_message)
    script.load()
    deadline = time.monotonic() + args.duration + 1.0
    try:
      while time.monotonic() < deadline:
        if any(
            m.get("type") == "send" and (m.get("payload") or {}).get("type") == "summary"
            for m in messages
        ):
            break
        time.sleep(0.1)
    finally:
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
        "messages": messages,
        "errors": errors,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
