#!/usr/bin/env python3
import argparse
import re
import subprocess
import time

import frida


SCRIPT = r"""
const m = Process.getModuleByName("FortniteClient-IOS-Shipping");

function patchNop(offset, label) {
  const addr = m.base.add(offset);
  Memory.patchCode(addr, 4, code => {
    const cw = new Arm64Writer(code, { pc: addr });
    cw.putNop();
    cw.flush();
  });
  console.log("[guard-branch] nop " + label + " at " + addr);
}

// 0x29bb798: b.eq 0x29bb814, which enters the fatal allocator pause loop.
patchNop(0x29bb798, "allocator guard b.eq -> fatal");

const fatal = m.base.add(0x29bb898);
Interceptor.attach(fatal, {
  onEnter(args) {
    console.log("[guard-branch] fatal loop still reached:\n" +
      Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join("\n"));
  }
});

console.log("[guard-branch] base=" + m.base);
"""


def process_visible(process_regex: str) -> bool:
    out = subprocess.check_output(["ps", "ax", "-o", "command="], text=True)
    return re.search(process_regex, out) is not None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1:27042")
    parser.add_argument("--target", default="Gadget")
    parser.add_argument("--seconds", type=float, default=90)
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
            if not process_visible(args.process_regex):
                raise RuntimeError("process not visible in ps yet")
            device = frida.get_device_manager().add_remote_device(args.host)
            session = device.attach(args.target)
            break
        except Exception as exc:
            last_error = exc
            time.sleep(0.05)
    if session is None:
        raise RuntimeError(f"Unable to attach: {last_error}")

    script = session.create_script(SCRIPT)
    script.on("message", lambda message, data: print(message))
    script.load()
    print(f"Loaded guard branch patch for {args.seconds:.0f}s")
    time.sleep(args.seconds)
    session.detach()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
