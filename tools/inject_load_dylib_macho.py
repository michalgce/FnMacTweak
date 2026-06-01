#!/usr/bin/env python3
import argparse
import os
import struct
import sys

MH_MAGIC_64 = 0xfeedfacf
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C


def align(value, alignment):
    return (value + alignment - 1) & ~(alignment - 1)


def read_u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def write_u32(data, offset, value):
    struct.pack_into("<I", data, offset, value)


def inject(path, dylib_path):
    with open(path, "rb") as f:
        data = bytearray(f.read())

    if len(data) < 32 or read_u32(data, 0) != MH_MAGIC_64:
        raise SystemExit(f"{path}: not a little-endian 64-bit Mach-O")

    ncmds = read_u32(data, 16)
    sizeofcmds = read_u32(data, 20)
    commands_start = 32
    commands_end = commands_start + sizeofcmds

    first_section_or_data = len(data)
    off = commands_start
    already_loaded = False

    for _ in range(ncmds):
        cmd = read_u32(data, off)
        cmdsize = read_u32(data, off + 4)
        if cmdsize < 8:
            raise SystemExit(f"{path}: invalid load command size at {off}")

        if cmd == LC_LOAD_DYLIB:
            name_off = read_u32(data, off + 8)
            name_start = off + name_off
            name_end = data.find(b"\0", name_start, off + cmdsize)
            if name_end != -1 and data[name_start:name_end].decode("utf-8", "replace") == dylib_path:
                already_loaded = True

        if cmd == LC_SEGMENT_64:
            fileoff = struct.unpack_from("<Q", data, off + 40)[0]
            filesize = struct.unpack_from("<Q", data, off + 48)[0]
            nsects = read_u32(data, off + 64)
            if fileoff and filesize:
                first_section_or_data = min(first_section_or_data, fileoff)
            section_table = off + 72
            for index in range(nsects):
                sect = section_table + index * 80
                section_offset = read_u32(data, sect + 48)
                section_size = struct.unpack_from("<Q", data, sect + 40)[0]
                if section_offset and section_size:
                    first_section_or_data = min(first_section_or_data, section_offset)

        off += cmdsize

    if already_loaded:
        print(f"already loaded: {dylib_path}")
        return False

    if off != commands_end:
        raise SystemExit(f"{path}: load command table ended unexpectedly")

    name = dylib_path.encode("utf-8") + b"\0"
    name_offset = 24
    cmdsize = align(name_offset + len(name), 8)
    new_end = commands_end + cmdsize
    slack = first_section_or_data - commands_end
    if slack < cmdsize:
        raise SystemExit(
            f"{path}: not enough Mach-O header slack for load command "
            f"(need {cmdsize}, have {slack})"
        )

    command = bytearray(cmdsize)
    write_u32(command, 0, LC_LOAD_DYLIB)
    write_u32(command, 4, cmdsize)
    write_u32(command, 8, name_offset)
    write_u32(command, 12, 2)  # timestamp
    write_u32(command, 16, 0)  # current_version
    write_u32(command, 20, 0)  # compatibility_version
    command[name_offset:name_offset + len(name)] = name

    data[commands_end:new_end] = command
    write_u32(data, 16, ncmds + 1)
    write_u32(data, 20, sizeofcmds + cmdsize)

    with open(path, "wb") as f:
        f.write(data)

    print(f"injected: {dylib_path}")
    print(f"load commands: {ncmds} -> {ncmds + 1}")
    print(f"sizeofcmds: {sizeofcmds} -> {sizeofcmds + cmdsize}")
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("macho")
    parser.add_argument("dylib")
    args = parser.parse_args()

    if not os.path.exists(args.macho):
        raise SystemExit(f"missing Mach-O: {args.macho}")
    inject(args.macho, args.dylib)


if __name__ == "__main__":
    main()
