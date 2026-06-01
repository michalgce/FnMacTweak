#!/usr/bin/env python3
from __future__ import annotations

import argparse
import shutil
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path


NOP = bytes.fromhex("1f2003d5")
RET = bytes.fromhex("c0035fd6")


@dataclass(frozen=True)
class Patch:
    name: str
    file_offset: int
    expected: bytes
    replacement: bytes


PATCHES = [
    Patch(
        "force UE4_FORCE_MALLOC_ANSI check true",
        0x2992898,
        bytes.fromhex("f44fbea9fd7b01a9"),
        bytes.fromhex("20008052c0035fd6"),
    ),
    Patch("allocator guard conditional branch", 0x29BB798, bytes.fromhex("e0030054"), NOP),
    Patch("allocator fatal-loop function entry", 0x29BB898, bytes.fromhex("fd7bbfa9"), RET),
    Patch("allocator fatal-loop pause call", 0x29BB8A0, bytes.fromhex("80634a95"), RET),
    Patch("allocator fatal-loop back branch", 0x29BB8A4, bytes.fromhex("ffffff17"), RET),
]


def patch_binary(binary: Path, dry_run: bool) -> int:
    data = bytearray(binary.read_bytes())
    patched = 0

    for patch in PATCHES:
        current = bytes(data[patch.file_offset : patch.file_offset + len(patch.expected)])
        if current == patch.replacement:
            print(f"already patched: {patch.name} @ 0x{patch.file_offset:x}")
            continue
        if current != patch.expected:
            raise SystemExit(
                f"unexpected bytes for {patch.name} @ 0x{patch.file_offset:x}: "
                f"got {current.hex()} expected {patch.expected.hex()}"
            )
        print(
            f"{'would patch' if dry_run else 'patching'}: {patch.name} "
            f"@ 0x{patch.file_offset:x} {current.hex()} -> {patch.replacement.hex()}"
        )
        if not dry_run:
            data[patch.file_offset : patch.file_offset + len(patch.replacement)] = patch.replacement
        patched += 1

    if not dry_run and patched:
        binary.write_bytes(data)
    return patched


def zip_dir(root: Path, output: Path) -> None:
    tmp_output = output.with_suffix(output.suffix + ".tmp")
    if tmp_output.exists():
        tmp_output.unlink()
    with zipfile.ZipFile(tmp_output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as out_zip:
        for path in sorted(root.rglob("*")):
            if path.is_file() or path.is_symlink():
                out_zip.write(path, path.relative_to(root))
    shutil.move(tmp_output, output)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Patch Fortnite 40.41 allocator fatal loop inside an IPA."
    )
    parser.add_argument("ipa", type=Path, help="Input IPA")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Output IPA. Defaults to *_allocatorguard.ipa next to the input.",
    )
    parser.add_argument("--dry-run", action="store_true", help="Validate patch only")
    args = parser.parse_args()

    input_ipa = args.ipa.expanduser().resolve()
    output_ipa = (
        args.output.expanduser().resolve()
        if args.output
        else input_ipa.with_name(input_ipa.stem + "_allocatorguard.ipa")
    )

    with tempfile.TemporaryDirectory(prefix="fn-allocatorguard-ipa-") as tmp:
        workdir = Path(tmp)
        with zipfile.ZipFile(input_ipa) as ipa_zip:
            ipa_zip.extractall(workdir)

        matches = list(workdir.glob("Payload/*.app/FortniteClient-IOS-Shipping"))
        if len(matches) != 1:
            raise SystemExit(
                f"expected exactly one FortniteClient-IOS-Shipping, found {len(matches)}"
            )

        binary = matches[0]
        patched = patch_binary(binary, args.dry_run)
        if args.dry_run:
            print(f"dry-run complete for {input_ipa}; patchable instructions: {patched}")
            return 0

        output_ipa.parent.mkdir(parents=True, exist_ok=True)
        zip_dir(workdir, output_ipa)
        print(f"wrote {output_ipa}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
