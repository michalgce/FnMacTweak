#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

from analyze_fortnite_static_context import load_main_macho
from scan_fortnite_offsets import MAIN_IMAGE_OFFSET_BASE


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Disassemble a main Mach-O image-offset range.")
    parser.add_argument("ipa", help="Path to IPA")
    parser.add_argument("--start", required=True, help="Main image offset start")
    parser.add_argument("--size", default="0x200", help="Bytes to disassemble")
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    macho = load_main_macho(Path(args.ipa).expanduser())
    start = int(args.start, 0)
    size = int(args.size, 0)
    vmaddr = MAIN_IMAGE_OFFSET_BASE + start
    file_offset = macho.vm_to_file(vmaddr)
    if file_offset is None:
        raise SystemExit(f"cannot map image offset 0x{start:x}")

    code = macho.data[file_offset : file_offset + size]
    dis = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for insn in dis.disasm(code, vmaddr):
        print(f"0x{insn.address - MAIN_IMAGE_OFFSET_BASE:08x}: {insn.mnemonic:<8} {insn.op_str}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
