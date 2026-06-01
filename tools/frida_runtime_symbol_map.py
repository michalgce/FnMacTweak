#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import frida


DEFAULT_OUTPUT = Path("out/frida-runtime-symbol-map.json")

DEFAULT_PATTERNS = [
    "Package",
    "PackageStore",
    "Pak",
    "IoStore",
    "OnDemand",
    "InstallBundle",
    "ContentBeacon",
    "Download",
    "NetConnection",
    "ControlChannel",
    "CloseReason",
    "Kick",
    "URLSession",
    "NSURLSession",
]

JS_TEMPLATE = r"""
const patterns = __PATTERNS__.map(p => new RegExp(p, 'i'));
const maxPerBucket = __MAX_PER_BUCKET__;

function matches(text) {
  if (!text) return false;
  return patterns.some(re => re.test(text));
}

function safeString(value) {
  try { return String(value); } catch (e) { return null; }
}

function pushLimited(bucket, item) {
  if (bucket.length < maxPerBucket) bucket.push(item);
}

const result = {
  type: 'runtime_symbol_map',
  process: {
    arch: Process.arch,
    platform: Process.platform,
    pointerSize: Process.pointerSize,
  },
  modules: [],
  objc: {
    available: typeof ObjC !== 'undefined' && ObjC.available,
    classes: [],
    methods: [],
    errors: [],
  },
  imports: [],
  exports: [],
  errors: [],
};

try {
  result.modules = Process.enumerateModules()
    .filter(m => matches(m.name) || /Fortnite|EOS|Marketplace|Foundation|CFNetwork|Network|FnMac|Substrate|Frida/i.test(m.name))
    .map(m => ({ name: m.name, base: String(m.base), size: m.size, path: m.path }));
} catch (e) {
  result.errors.push({ where: 'modules', error: String(e) });
}

try {
  for (const module of Process.enumerateModules()) {
    let imports = [];
    try {
      if (typeof module.enumerateImports === 'function') imports = module.enumerateImports();
    } catch (e) {}
    for (const imp of imports) {
      const name = imp.name || '';
      if (!matches(name)) continue;
      pushLimited(result.imports, {
        module: module.name,
        name,
        type: imp.type || null,
        address: imp.address ? String(imp.address) : null,
        slot: imp.slot ? String(imp.slot) : null,
      });
    }

    let exports = [];
    try {
      if (typeof module.enumerateExports === 'function') exports = module.enumerateExports();
    } catch (e) {}
    for (const exp of exports) {
      const name = exp.name || '';
      if (!matches(name)) continue;
      pushLimited(result.exports, {
        module: module.name,
        name,
        type: exp.type || null,
        address: exp.address ? String(exp.address) : null,
      });
    }
  }
} catch (e) {
  result.errors.push({ where: 'imports_exports', error: String(e) });
}

if (typeof ObjC !== 'undefined' && ObjC.available) {
  try {
    const classNames = Object.keys(ObjC.classes).sort();
    for (const className of classNames) {
      const classMatches = matches(className);
      let klass = null;
      try { klass = ObjC.classes[className]; } catch (e) { continue; }
      let ownMethods = [];
      try { ownMethods = klass.$ownMethods || []; } catch (e) {}
      let emittedClass = false;
      if (classMatches) {
        pushLimited(result.objc.classes, {
          name: className,
          module: safeString(klass.$moduleName),
          methodCount: ownMethods.length,
        });
        emittedClass = true;
      }
      for (const methodName of ownMethods) {
        const fullName = className + ' ' + methodName;
        if (!classMatches && !matches(methodName) && !matches(fullName)) continue;
        let impl = null;
        try { impl = klass[methodName].implementation; } catch (e) {}
        pushLimited(result.objc.methods, {
          className,
          methodName,
          fullName,
          module: safeString(klass.$moduleName),
          implementation: impl ? String(impl) : null,
        });
        emittedClass = true;
      }
      if (emittedClass && result.objc.classes.length >= maxPerBucket && result.objc.methods.length >= maxPerBucket) {
        break;
      }
    }
  } catch (e) {
    result.objc.errors.push(String(e));
  }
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


def build_js(patterns: list[str], max_per_bucket: int) -> str:
    return (
        JS_TEMPLATE
        .replace("__PATTERNS__", json.dumps(patterns))
        .replace("__MAX_PER_BUCKET__", str(max_per_bucket))
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Read-only Frida runtime map for ObjC methods and symbols related to Fortnite package/content/network flow."
    )
    parser.add_argument("--host", default="127.0.0.1:27042")
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--max-per-bucket", type=int, default=600)
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Only enumerate modules and ObjC metadata; skip import/export scans.",
    )
    parser.add_argument("--pattern", action="append", default=[])
    args = parser.parse_args()

    patterns = args.pattern or DEFAULT_PATTERNS
    js_source = build_js(patterns, args.max_per_bucket)
    if args.quick:
        js_source = js_source.replace(
            "try {\n  for (const module of Process.enumerateModules()) {",
            "if (false) {\ntry {\n  for (const module of Process.enumerateModules()) {",
        ).replace(
            "} catch (e) {\n  result.errors.push({ where: 'imports_exports', error: String(e) });\n}\n\nif (typeof ObjC",
            "} catch (e) {\n  result.errors.push({ where: 'imports_exports', error: String(e) });\n}\n}\n\nif (typeof ObjC",
        )
    device = wait_device(args.host, args.timeout)
    session = device.attach("Gadget")
    messages: list[dict[str, Any]] = []
    errors: list[str] = []

    def on_message(message: dict[str, Any], _data: bytes | None) -> None:
        message = dict(message)
        message["captured_at"] = now()
        messages.append(message)

    script = session.create_script(js_source)
    script.on("message", on_message)
    script.load()
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if messages:
            break
        time.sleep(0.05)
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
        "patterns": patterns,
        "messages": messages,
        "errors": errors,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")

    payload = next(
        (
            message.get("payload")
            for message in messages
            if message.get("type") == "send" and isinstance(message.get("payload"), dict)
        ),
        {},
    )
    objc = payload.get("objc", {}) if isinstance(payload, dict) else {}
    print(
        "Wrote {path} modules={modules} objc_classes={classes} objc_methods={methods} imports={imports} exports={exports}".format(
            path=args.output,
            modules=len(payload.get("modules", [])) if isinstance(payload, dict) else 0,
            classes=len(objc.get("classes", [])) if isinstance(objc, dict) else 0,
            methods=len(objc.get("methods", [])) if isinstance(objc, dict) else 0,
            imports=len(payload.get("imports", [])) if isinstance(payload, dict) else 0,
            exports=len(payload.get("exports", [])) if isinstance(payload, dict) else 0,
        )
    )


if __name__ == "__main__":
    main()
