#!/usr/bin/env python3
import argparse
import os
import plistlib
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path


def run(cmd: list[str]) -> None:
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)


def zip_dir(root: Path, output: Path) -> None:
    tmp_output = output.with_suffix(output.suffix + ".tmp")
    if tmp_output.exists():
        tmp_output.unlink()
    with zipfile.ZipFile(tmp_output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for path in sorted(root.rglob("*")):
            if path.is_file() or path.is_symlink():
                zf.write(path, path.relative_to(root))
    tmp_output.replace(output)


def chmod_exec(path: Path) -> None:
    mode = path.stat().st_mode
    path.chmod(mode | 0o755)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ipa", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--identity", required=True)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--entitlements", required=True, type=Path)
    parser.add_argument("--bundle-id", required=True)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="resign-ipa-") as tmp:
        workdir = Path(tmp)
        with zipfile.ZipFile(args.ipa, "r") as zf:
            zf.extractall(workdir)

        apps = list((workdir / "Payload").glob("*.app"))
        if len(apps) != 1:
            raise RuntimeError(f"Expected one .app in Payload, found {len(apps)}")
        app = apps[0]

        info_path = app / "Info.plist"
        info = plistlib.loads(info_path.read_bytes())
        info["CFBundleIdentifier"] = args.bundle_id
        info_path.write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY))

        shutil.copy2(args.profile, app / "embedded.mobileprovision")

        for code_sig in app.rglob("_CodeSignature"):
            if code_sig.is_dir():
                shutil.rmtree(code_sig)

        for sc_info in app.rglob("SC_Info"):
            if sc_info.is_dir():
                shutil.rmtree(sc_info)

        for executable in [
            app / "FortniteClient-IOS-Shipping",
            app / "Frameworks" / "FridaGadget.dylib",
        ]:
            if executable.exists():
                chmod_exec(executable)

        sign_targets: list[Path] = []
        sign_targets.extend(sorted(app.glob("Frameworks/*.dylib")))
        sign_targets.extend(sorted(app.glob("Frameworks/*.framework")))
        sign_targets.extend(sorted(app.glob("PlugIns/*.appex")))
        sign_targets.extend(sorted(app.glob("Extensions/*.appex")))

        for target in sign_targets:
            run([
                "codesign",
                "-f",
                "-s",
                args.identity,
                "--timestamp=none",
                str(target),
            ])

        run([
            "codesign",
            "-f",
            "-s",
            args.identity,
            "--entitlements",
            str(args.entitlements),
            "--timestamp=none",
            str(app),
        ])

        run(["codesign", "--verify", "--deep", "--strict", "--verbose=2", str(app)])
        args.output.parent.mkdir(parents=True, exist_ok=True)
        zip_dir(workdir, args.output)
        print(f"Wrote {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
