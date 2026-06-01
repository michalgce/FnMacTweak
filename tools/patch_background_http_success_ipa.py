#!/usr/bin/env python3
from __future__ import annotations

import argparse
import shutil
import tempfile
import zipfile
from pathlib import Path

from patch_background_http_success import patch_binary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Patch Fortnite 40.41 BackgroundHttp success propagation inside an IPA."
    )
    parser.add_argument("ipa", type=Path, help="Input IPA")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Output IPA. Defaults to *_bgsuccess2.ipa next to the input.",
    )
    parser.add_argument("--dry-run", action="store_true", help="Validate patch only")
    args = parser.parse_args()

    input_ipa = args.ipa.expanduser().resolve()
    output_ipa = (
        args.output.expanduser().resolve()
        if args.output
        else input_ipa.with_name(input_ipa.stem + "_bgsuccess2.ipa")
    )

    with tempfile.TemporaryDirectory(prefix="fn-bgsuccess-ipa-") as tmp:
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
            print(f"dry-run complete for {input_ipa}; patchable slices: {patched}")
            return 0

        for backup in binary.parent.glob("*.background-http-success.bak"):
            backup.unlink()

        output_ipa.parent.mkdir(parents=True, exist_ok=True)
        tmp_output = output_ipa.with_suffix(output_ipa.suffix + ".tmp")
        if tmp_output.exists():
            tmp_output.unlink()

        with zipfile.ZipFile(tmp_output, "w", compression=zipfile.ZIP_DEFLATED) as out_zip:
            for path in sorted(workdir.rglob("*")):
                if path.is_file():
                    out_zip.write(path, path.relative_to(workdir))

        shutil.move(tmp_output, output_ipa)
        print(f"wrote {output_ipa}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
