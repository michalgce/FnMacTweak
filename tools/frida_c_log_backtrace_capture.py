#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import frida


DEFAULT_OUTPUT = Path("out/frida-c-log-backtrace-capture.json")

JS_TEMPLATE = r"""
const durationSec = __DURATION__;
const maxEvents = __MAX_EVENTS__;
const needles = __NEEDLES__;
const events = [];
let dropped = 0;

function nowMs() { return Date.now(); }

function findExport(name) {
  if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name);
  if (Module.findExportByName) return Module.findExportByName(null, name);
  return null;
}

function safeReadUtf8(ptrValue, size) {
  try {
    const n = Math.min(Number(size), 8192);
    if (n <= 0) return null;
    const bytes = ptrValue.readByteArray(n);
    if (bytes === null) return null;
    const arr = new Uint8Array(bytes);
    let out = '';
    for (let i = 0; i < arr.length; i++) {
      const c = arr[i];
      if (c === 0) out += ' ';
      else if (c >= 0x20 && c <= 0x7e) out += String.fromCharCode(c);
      else if (c === 0x0a || c === 0x0d || c === 0x09) out += ' ';
      else out += '.';
    }
    return out;
  } catch (e) {
    return null;
  }
}

function symbolBacktrace(context) {
  try {
    return Thread.backtrace(context, Backtracer.ACCURATE)
      .slice(0, 24)
      .map(addr => {
        const s = DebugSymbol.fromAddress(addr);
        return {
          address: String(addr),
          module: s.moduleName || null,
          name: s.name || null,
        };
      });
  } catch (e) {
    return [{ error: String(e) }];
  }
}

function interesting(text) {
  if (!text) return null;
  for (const needle of needles) {
    if (text.indexOf(needle) !== -1) return needle;
  }
  return null;
}

function pushEvent(event) {
  if (events.length >= maxEvents) {
    dropped += 1;
    return;
  }
  events.push(event);
  send({ type: 'event', event });
}

function hookWrite(symbolName) {
  const addr = findExport(symbolName);
  if (!addr) {
    send({ type: 'hook_error', symbol: symbolName, error: 'not found' });
    return;
  }
  try {
    Interceptor.attach(addr, {
      onEnter(args) {
        const fd = args[0].toInt32();
        const size = args[2].toUInt32 ? args[2].toUInt32() : Number(args[2]);
        const text = safeReadUtf8(args[1], size);
        const needle = interesting(text);
        if (!needle) return;
        pushEvent({
          kind: symbolName,
          ts: nowMs(),
          fd,
          size,
          needle,
          sample: text.slice(0, 2400),
          backtrace: symbolBacktrace(this.context),
        });
      }
    });
    send({ type: 'hook_installed', symbol: symbolName, address: String(addr) });
  } catch (e) {
    send({ type: 'hook_error', symbol: symbolName, address: String(addr), error: String(e) });
  }
}

function iovText(iov, iovcnt) {
  const parts = [];
  const count = Math.min(Number(iovcnt), 16);
  for (let i = 0; i < count; i++) {
    const base = iov.add(i * Process.pointerSize * 2).readPointer();
    const len = iov.add(i * Process.pointerSize * 2 + Process.pointerSize).readPointer().toUInt32();
    const text = safeReadUtf8(base, len);
    if (text) parts.push(text);
  }
  return parts.join('');
}

function hookWritev(symbolName) {
  const addr = findExport(symbolName);
  if (!addr) {
    send({ type: 'hook_error', symbol: symbolName, error: 'not found' });
    return;
  }
  try {
    Interceptor.attach(addr, {
      onEnter(args) {
        const fd = args[0].toInt32();
        const text = iovText(args[1], args[2].toInt32());
        const needle = interesting(text);
        if (!needle) return;
        pushEvent({
          kind: symbolName,
          ts: nowMs(),
          fd,
          size: text.length,
          needle,
          sample: text.slice(0, 2400),
          backtrace: symbolBacktrace(this.context),
        });
      }
    });
    send({ type: 'hook_installed', symbol: symbolName, address: String(addr) });
  } catch (e) {
    send({ type: 'hook_error', symbol: symbolName, address: String(addr), error: String(e) });
  }
}

function hookFwrite(symbolName) {
  const addr = findExport(symbolName);
  if (!addr) {
    send({ type: 'hook_error', symbol: symbolName, error: 'not found' });
    return;
  }
  try {
    Interceptor.attach(addr, {
      onEnter(args) {
        const size = args[1].toUInt32 ? args[1].toUInt32() : Number(args[1]);
        const count = args[2].toUInt32 ? args[2].toUInt32() : Number(args[2]);
        const total = Math.min(size * count, 8192);
        const text = safeReadUtf8(args[0], total);
        const needle = interesting(text);
        if (!needle) return;
        pushEvent({
          kind: symbolName,
          ts: nowMs(),
          size: total,
          needle,
          sample: text.slice(0, 2400),
          backtrace: symbolBacktrace(this.context),
        });
      }
    });
    send({ type: 'hook_installed', symbol: symbolName, address: String(addr) });
  } catch (e) {
    send({ type: 'hook_error', symbol: symbolName, address: String(addr), error: String(e) });
  }
}

function hookCStringWriter(symbolName) {
  const addr = findExport(symbolName);
  if (!addr) {
    send({ type: 'hook_error', symbol: symbolName, error: 'not found' });
    return;
  }
  try {
    Interceptor.attach(addr, {
      onEnter(args) {
        let text = null;
        try { text = args[0].readUtf8String(8192); } catch (e) {}
        const needle = interesting(text);
        if (!needle) return;
        pushEvent({
          kind: symbolName,
          ts: nowMs(),
          size: text.length,
          needle,
          sample: text.slice(0, 2400),
          backtrace: symbolBacktrace(this.context),
        });
      }
    });
    send({ type: 'hook_installed', symbol: symbolName, address: String(addr) });
  } catch (e) {
    send({ type: 'hook_error', symbol: symbolName, address: String(addr), error: String(e) });
  }
}

function hookSendto() {
  const addr = findExport('sendto');
  if (!addr) {
    send({ type: 'hook_error', symbol: 'sendto', error: 'not found' });
    return;
  }
  try {
    Interceptor.attach(addr, {
      onEnter(args) {
        this.size = args[2].toUInt32 ? args[2].toUInt32() : Number(args[2]);
        if (this.size < 8 || this.size > 4096) return;
        const bt = symbolBacktrace(this.context);
        const hasMain = bt.some(f => f.module === 'FortniteClient-IOS-Shipping');
        if (!hasMain) return;
        if (events.length < 12) {
          pushEvent({
            kind: 'sendto',
            ts: nowMs(),
            size: this.size,
            backtrace: bt,
          });
        }
      }
    });
    send({ type: 'hook_installed', symbol: 'sendto', address: String(addr) });
  } catch (e) {
    send({ type: 'hook_error', symbol: 'sendto', address: String(addr), error: String(e) });
  }
}

let main = null;
try {
  main = Process.getModuleByName('FortniteClient-IOS-Shipping');
} catch (e) {}

send({
  type: 'ready',
  main: main ? { base: String(main.base), size: main.size, path: main.path } : null,
  objcAvailable: typeof ObjC !== 'undefined' && ObjC.available,
  needles,
});

hookWrite('write');
hookWrite('__write');
hookWrite('__write_nocancel');
hookWrite('pwrite');
hookWrite('__pwrite');
hookWrite('__pwrite_nocancel');
hookWritev('writev');
hookWritev('__writev');
hookWritev('__writev_nocancel');
hookFwrite('fwrite');
hookFwrite('fwrite_unlocked');
hookCStringWriter('fputs');
hookCStringWriter('puts');
hookSendto();

setTimeout(() => {
  send({ type: 'summary', events, dropped });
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


def build_js(duration: float, max_events: int, needles: list[str]) -> str:
    return (
        JS_TEMPLATE
        .replace("__DURATION__", str(float(duration)))
        .replace("__MAX_EVENTS__", str(int(max_events)))
        .replace("__NEEDLES__", json.dumps(needles))
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Hook C write/sendto with Frida and capture backtraces when Fortnite logs interesting terms."
    )
    parser.add_argument("--host", default="127.0.0.1:27042")
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--duration", type=float, default=90.0)
    parser.add_argument("--max-events", type=int, default=80)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--needle",
        action="append",
        default=[],
        help="Substring to capture from write buffers. May be passed multiple times.",
    )
    args = parser.parse_args()

    needles = args.needle or [
        "LoadErrors",
        "7E28834A4FFA6658",
        "EDCF033E3E527418",
        "26EFC9FE072D05C",
        "KickPlayerPakFileViolation",
        "ClientWasKicked",
        "NMT_CloseReason",
        "ControlChannelClose",
        "LogFilePackageStore",
    ]

    device = wait_device(args.host, args.timeout)
    session = device.attach("Gadget")
    messages: list[dict[str, Any]] = []
    errors: list[str] = []

    def on_message(message: dict[str, Any], _data: bytes | None) -> None:
        message = dict(message)
        message["captured_at"] = now()
        messages.append(message)
        payload = message.get("payload") or {}
        if message.get("type") == "send":
            kind = payload.get("type")
            if kind in {"ready", "hook_installed", "hook_error"}:
                print(f"{now()} {kind} {payload}", flush=True)
            elif kind == "event":
                event = payload.get("event", {})
                print(
                    f"{now()} event {event.get('kind')} needle={event.get('needle')} size={event.get('size')}",
                    flush=True,
                )
            elif kind == "summary":
                print(f"{now()} summary events={len(payload.get('events', []))} dropped={payload.get('dropped')}", flush=True)
        else:
            print(f"{now()} {message.get('type')} {message}", flush=True)

    script = session.create_script(build_js(args.duration, args.max_events, needles))
    script.on("message", on_message)
    script.load()

    deadline = time.monotonic() + args.duration + 1.0
    try:
        while time.monotonic() < deadline:
            if any(
                message.get("type") == "send"
                and (message.get("payload") or {}).get("type") == "summary"
                for message in messages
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
        "needles": needles,
        "messages": messages,
        "errors": errors,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
