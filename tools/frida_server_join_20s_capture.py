#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import frida


DEFAULT_CONTAINER = Path(
    "/Users/michalwitkowski/Library/Containers/"
    "A53AAE18-D882-4EF4-A999-FC135D74A510"
)
DEFAULT_GAME_LOG = (
    DEFAULT_CONTAINER
    / "Data/Documents/FortniteGame/Saved/Logs/FortniteGame.log"
)
DEFAULT_OUTPUT = Path("out/frida-server-join-20s-capture.json")

TRIGGER_PATTERNS = (
    "Welcomed by server",
    "Welcomed by game server",
)
STOP_PATTERNS = (
    "KickPlayerPakFileViolation",
    "ClientWasKicked",
    "NMT_CloseReason",
    "ControlChannelClose",
)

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
    ("EMatchmakingV2Fork_ContentBeacon::V2_CancelRequested", 0xBF5249E),
    ("EMatchmakingV2Fork_ContentBeacon::V1_ReadinessCallbackFailed", 0xBF526A7),
    ("EMatchmakingErrorV2::ContentBeaconError", 0xBF50C41),
    ("EMatchmakingErrorV2::FailedToAcquireContent", 0xBF50CCF),
    ("EMatchmakingErrorV2::FailedToConnectToContentBeacon", 0xBF50D8A),
    ("EMatchmakingErrorV2::FailedToAcquireServerInitializationState", 0xBF50DBE),
    ("EMatchmakingErrorV2::ContentGatingCheckFailed", 0xBF50F20),
    ("FortContentBeaconClientV2", 0xC0B1FB9),
    ("ServerRegisterClient", 0xC0B0BD3),
    ("ClientSetClientReadiness", 0xC0B0A54),
    ("ServerOnClientError", 0xC0B0B03),
]


JS_CAPTURE = f"""
const offsets = {json.dumps(OFFSETS)};
const main = Process.getModuleByName('FortniteClient-IOS-Shipping');
function safeString(address) {{
  try {{ return address.readUtf8String(); }} catch (e) {{ return null; }}
}}
function readOffset(label, offset) {{
  const address = main.base.add(offset);
  return {{
    label,
    offset: '0x' + offset.toString(16),
    address: String(address),
    text: safeString(address)
  }};
}}
const reads = offsets.map(([label, offset]) => readOffset(label, offset));
const threads = Process.enumerateThreads().slice(0, 40).map(t => ({{
  id: t.id,
  state: t.state,
  pc: String(t.context.pc),
  lr: t.context.lr ? String(t.context.lr) : null,
  sp: String(t.context.sp)
}}));
send({{
  type: 'join_tick',
  main: {{ base: String(main.base), size: main.size, path: main.path }},
  reads,
  threads
}});
"""

JS_PERSISTENT_CAPTURE = f"""
const offsets = {json.dumps(OFFSETS)};
const intervalMs = __INTERVAL_MS__;
const maxTicks = __MAX_TICKS__;
const main = Process.getModuleByName('FortniteClient-IOS-Shipping');
let tick = 0;

function safeString(address) {{
  try {{ return address.readUtf8String(); }} catch (e) {{ return null; }}
}}

function sample() {{
  const reads = offsets.map(([label, offset]) => {{
    const address = main.base.add(offset);
    return {{
      label,
      offset: '0x' + offset.toString(16),
      address: String(address),
      text: safeString(address)
    }};
  }});
  const threads = Process.enumerateThreads().slice(0, 40).map(t => ({{
    id: t.id,
    state: t.state,
    pc: String(t.context.pc),
    lr: t.context.lr ? String(t.context.lr) : null,
    sp: String(t.context.sp)
  }}));
  send({{
    type: 'join_tick',
    tick,
    main: {{ base: String(main.base), size: main.size, path: main.path }},
    reads,
    threads
  }});
  tick++;
  if (tick >= maxTicks) {{
    clearInterval(timer);
    send({{ type: 'join_capture_done', tick }});
  }}
}}

sample();
const timer = setInterval(sample, intervalMs);
"""


def now() -> str:
    return datetime.now().isoformat(timespec="milliseconds")


def wait_for_device(host: str, timeout: float) -> Any:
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
            time.sleep(0.2)
    raise RuntimeError(f"Timed out waiting for Frida Gadget at {host}: {last_error}")


def frida_tick(host: str, timeout: float) -> dict[str, Any]:
    device = wait_for_device(host, timeout)
    session = device.attach("Gadget")
    messages: list[dict[str, Any]] = []
    script = session.create_script(JS_CAPTURE)
    script.on("message", lambda message, _data: messages.append(message))
    script.load()
    script.unload()
    session.detach()
    return {"captured_at": now(), "messages": messages}


def frida_persistent_capture(host: str, timeout: float, duration: float, interval: float) -> dict[str, Any]:
    device = wait_for_device(host, timeout)
    session = device.attach("Gadget")
    messages: list[dict[str, Any]] = []
    errors: list[str] = []
    max_ticks = max(1, int(duration / interval) + 1)
    source = (
        JS_PERSISTENT_CAPTURE
        .replace("__INTERVAL_MS__", str(int(interval * 1000)))
        .replace("__MAX_TICKS__", str(max_ticks))
    )
    script = session.create_script(source)
    script.on("message", lambda message, _data: messages.append(message))
    script.load()
    deadline = time.monotonic() + duration + max(2.0, interval * 2)
    while time.monotonic() < deadline:
        if any(
            message.get("type") == "send"
            and (message.get("payload") or {}).get("type") == "join_capture_done"
            for message in messages
        ):
            break
        time.sleep(0.1)
    try:
        script.unload()
    except Exception as exc:
        errors.append(f"script.unload: {exc!r}")
    try:
        session.detach()
    except Exception as exc:
        errors.append(f"session.detach: {exc!r}")
    return {"captured_at": now(), "messages": messages, "errors": errors}


def read_new_lines(path: Path, offset: int) -> tuple[int, list[str]]:
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return offset, []
    if size < offset:
        offset = 0
    if size == offset:
        return offset, []
    with path.open("rb") as handle:
        handle.seek(offset)
        data = handle.read()
        offset = handle.tell()
    text = data.decode("utf-8", "replace")
    return offset, [line for line in text.splitlines() if line]


def tail_lines(path: Path, max_lines: int) -> list[str]:
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return []
    tail = data[-512 * 1024 :]
    return tail.decode("utf-8", "replace").splitlines()[-max_lines:]


def wait_for_trigger(log_path: Path, timeout: float, from_end: bool) -> dict[str, Any]:
    start = time.monotonic()
    offset = 0
    if from_end and log_path.exists():
        offset = log_path.stat().st_size
    seen: list[str] = []
    while time.monotonic() - start < timeout:
        offset, lines = read_new_lines(log_path, offset)
        for line in lines:
            seen.append(line)
            if any(pattern in line for pattern in TRIGGER_PATTERNS):
                return {"triggered_at": now(), "line": line, "seen_tail": seen[-60:]}
        time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for trigger in {log_path}")


def collect_after_trigger(
    log_path: Path,
    host: str,
    duration: float,
    interval: float,
    attach_timeout: float,
) -> list[dict[str, Any]]:
    captures: list[dict[str, Any]] = []
    start = time.monotonic()
    next_tick = start
    log_offset = log_path.stat().st_size if log_path.exists() else 0

    while time.monotonic() - start <= duration:
        now_mono = time.monotonic()
        if now_mono >= next_tick:
            entry: dict[str, Any] = {"tick_at": now(), "elapsed": round(now_mono - start, 3)}
            try:
                entry["frida"] = frida_tick(host, attach_timeout)
            except Exception as exc:
                entry["frida_error"] = repr(exc)
            log_offset, lines = read_new_lines(log_path, log_offset)
            entry["new_log_lines"] = lines[-120:]
            captures.append(entry)
            if any(any(pattern in line for pattern in STOP_PATTERNS) for line in lines):
                break
            next_tick += interval
        time.sleep(0.1)
    return captures


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Wait for Fortnite server welcome, then run a passive 20s Frida capture."
    )
    parser.add_argument("--log", type=Path, default=DEFAULT_GAME_LOG)
    parser.add_argument("--host", default="127.0.0.1:27042")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--wait-timeout", type=float, default=180.0)
    parser.add_argument("--duration", type=float, default=22.0)
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--attach-timeout", type=float, default=3.0)
    parser.add_argument("--from-start", action="store_true")
    parser.add_argument("--legacy-reattach", action="store_true")
    args = parser.parse_args()

    trigger = wait_for_trigger(args.log, args.wait_timeout, from_end=not args.from_start)
    if args.legacy_reattach:
        captures = collect_after_trigger(
            args.log,
            args.host,
            args.duration,
            args.interval,
            args.attach_timeout,
        )
        frida_capture = None
    else:
        log_offset = args.log.stat().st_size if args.log.exists() else 0
        try:
            frida_capture = frida_persistent_capture(
                args.host,
                args.attach_timeout,
                args.duration,
                args.interval,
            )
        except Exception as exc:
            frida_capture = {"captured_at": now(), "error": repr(exc)}
        _offset, lines = read_new_lines(args.log, log_offset)
        captures = [
            {
                "tick_at": now(),
                "elapsed": args.duration,
                "new_log_lines": lines,
            }
        ]
    report = {
        "started_at": now(),
        "log_path": str(args.log),
        "host": args.host,
        "trigger": trigger,
        "frida_capture": frida_capture,
        "captures": captures,
        "final_log_tail": tail_lines(args.log, 240),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
