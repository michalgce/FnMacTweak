#!/usr/bin/env python3
import argparse
import re
import subprocess
import time

import frida


SCRIPT = r"""
const moduleName = "FortniteClient-IOS-Shipping";
const m = Process.getModuleByName(moduleName);
const flag = m.base.add(0x0f86196c);
Memory.protect(flag, 4, "rw-");
flag.writeS32(1);
console.log("[allocator-guard] base=" + m.base + " flag=" + flag + " value=" + flag.readS32());

const fatal = m.base.add(0x29bb898);
Interceptor.attach(fatal, {
  onEnter(args) {
    console.log("[allocator-guard] fatal allocator loop reached anyway from:\n" +
      Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join("\n"));
  }
});
"""


def find_pid(process_regex: str) -> int | None:
    out = subprocess.check_output(["ps", "ax", "-o", "pid=,command="], text=True)
    pattern = re.compile(process_regex)
    for line in out.splitlines():
        line = line.strip()
        if not pattern.search(line):
            continue
        pid_text, _command = line.split(None, 1)
        return int(pid_text)
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1:27042")
    parser.add_argument("--seconds", type=float, default=90)
    parser.add_argument("--frida-target", default="Gadget")
    parser.add_argument(
        "--process-regex",
        default=r"com\.epicgames\.FortniteGame\.5DMCGG9GP6\.app/FortniteClient-IOS-Shipping",
    )
    args = parser.parse_args()

    deadline = time.time() + args.seconds
    last_error = None
    session = None
    while time.time() < deadline:
        try:
            pid = find_pid(args.process_regex)
            if pid is None:
                raise RuntimeError("process not visible in ps yet")
            device = frida.get_device_manager().add_remote_device(args.host)
            session = device.attach(args.frida_target)
            break
        except Exception as exc:
            last_error = exc
            time.sleep(0.05)
    if session is None:
        raise RuntimeError(f"Unable to attach: {last_error}")

    script = session.create_script(SCRIPT)

    def on_message(message, data):
        print(message)

    script.on("message", on_message)
    script.load()
    print(f"Loaded allocator guard bypass for {args.seconds:.0f}s")
    time.sleep(args.seconds)
    session.detach()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
