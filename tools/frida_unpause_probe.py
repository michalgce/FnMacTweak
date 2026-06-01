#!/usr/bin/env python3
import argparse
import re
import subprocess
import time

import frida


SCRIPT = r"""
const pausePtr = Module.findGlobalExportByName("pause");
const sigsuspendPtr = Module.findGlobalExportByName("__sigsuspend");

function bt(context) {
  return Thread.backtrace(context, Backtracer.ACCURATE)
    .map(DebugSymbol.fromAddress)
    .join("\n");
}

if (pausePtr) {
  Interceptor.replace(pausePtr, new NativeCallback(function () {
    console.log("[unpause] pause() bypassed\n" + bt(this.context));
    return -1;
  }, "int", []));
  console.log("[unpause] replaced pause");
}

if (sigsuspendPtr) {
  Interceptor.replace(sigsuspendPtr, new NativeCallback(function (mask) {
    console.log("[unpause] __sigsuspend() bypassed\n" + bt(this.context));
    return -1;
  }, "int", ["pointer"]));
  console.log("[unpause] replaced __sigsuspend");
}
"""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1:27042")
    parser.add_argument("--pid", type=int)
    parser.add_argument(
        "--process-regex",
        default=r"com\.epicgames\.FortniteGame\.5DMCGG9GP6\.app/FortniteClient-IOS-Shipping",
    )
    parser.add_argument("--wait", action="store_true")
    parser.add_argument("--seconds", type=float, default=30)
    args = parser.parse_args()

    device = None
    session = None
    def find_pid():
        if args.pid is not None:
            return args.pid
        out = subprocess.check_output(["ps", "ax", "-o", "pid=,command="], text=True)
        pattern = re.compile(args.process_regex)
        for line in out.splitlines():
            line = line.strip()
            if not pattern.search(line):
                continue
            pid_text, _command = line.split(None, 1)
            return int(pid_text)
        return None

    target = args.pid
    deadline = time.time() + (args.seconds if args.wait else 5)
    last_error = None
    while time.time() < deadline:
        try:
            device = frida.get_device_manager().add_remote_device(args.host)
            target = find_pid()
            if target is None:
                raise RuntimeError("process not visible in ps yet")
            session = device.attach(target)
            break
        except Exception as exc:
            last_error = exc
            if not args.wait:
                raise
            time.sleep(0.1)
    if session is None:
        raise RuntimeError(f"Unable to attach to {target}: {last_error}")
    script = session.create_script(SCRIPT)

    def on_message(message, data):
        print(message)

    script.on("message", on_message)
    script.load()
    print(f"Loaded unpause probe for {args.seconds:.0f}s")
    time.sleep(args.seconds)
    session.detach()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
