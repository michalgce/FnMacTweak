#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import lzma
import plistlib
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path


DEFAULT_CONFIG = {
    "interaction": {
        "type": "listen",
        "address": "127.0.0.1",
        "port": 27042,
        "on_port_conflict": "pick-next",
        "on_load": "resume",
    },
    "teardown": "minimal",
    "runtime": "qjs",
    "code_signing": "optional",
}


def extract_gadget(gadget: Path, destination: Path) -> None:
    if gadget.suffix == ".xz":
        with lzma.open(gadget, "rb") as source:
            destination.write_bytes(source.read())
        return
    shutil.copyfile(gadget, destination)


def app_directory(workdir: Path) -> Path:
    payload = workdir / "Payload"
    apps = sorted(path for path in payload.iterdir() if path.suffix == ".app")
    if len(apps) != 1:
        raise RuntimeError(f"Expected exactly one .app in Payload, found {len(apps)}")
    return apps[0]


def executable_path(app: Path) -> Path:
    info_path = app / "Info.plist"
    with info_path.open("rb") as handle:
        info = plistlib.load(handle)
    executable = info.get("CFBundleExecutable")
    if not executable:
        raise RuntimeError("Info.plist does not contain CFBundleExecutable")
    path = app / executable
    if not path.exists():
        raise RuntimeError(f"Executable does not exist: {path}")
    return path


def zip_payload(workdir: Path, output: Path) -> None:
    payload = workdir / "Payload"
    if output.exists():
        output.unlink()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(payload.rglob("*")):
            if path.is_file() or path.is_symlink():
                archive.write(path, path.relative_to(workdir))


def run_insert_dylib(insert_dylib: Path, executable: Path) -> str:
    command = [
        str(insert_dylib),
        "--strip-codesig",
        "--inplace",
        "@executable_path/Frameworks/FridaGadget.dylib",
        str(executable),
    ]
    result = subprocess.run(command, check=False, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(
            "insert_dylib failed\n"
            f"stdout:\n{result.stdout}\n"
            f"stderr:\n{result.stderr}"
        )
    return (result.stdout or "") + (result.stderr or "")


def run_otool(executable: Path) -> str:
    result = subprocess.run(
        ["otool", "-L", str(executable)],
        check=False,
        capture_output=True,
        text=True,
    )
    return (result.stdout or "") + (result.stderr or "")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Inject FridaGadget into an IPA without final code signing."
    )
    parser.add_argument("--ipa", required=True, type=Path)
    parser.add_argument("--gadget", required=True, type=Path)
    parser.add_argument("--insert-dylib", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--keep-workdir", action="store_true")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    ipa = args.ipa.expanduser().resolve()
    gadget = args.gadget.expanduser().resolve()
    insert_dylib = args.insert_dylib.expanduser().resolve()
    output = args.output.expanduser().resolve()

    if not ipa.exists():
        raise RuntimeError(f"IPA does not exist: {ipa}")
    if not gadget.exists():
        raise RuntimeError(f"Frida Gadget does not exist: {gadget}")
    if not insert_dylib.exists():
        raise RuntimeError(f"insert_dylib does not exist: {insert_dylib}")

    temp = Path(tempfile.mkdtemp(prefix="frida-gadget-ipa-", dir="/private/tmp"))
    try:
        with zipfile.ZipFile(ipa, "r") as archive:
            archive.extractall(temp)

        app = app_directory(temp)
        frameworks = app / "Frameworks"
        frameworks.mkdir(exist_ok=True)

        gadget_out = frameworks / "FridaGadget.dylib"
        extract_gadget(gadget, gadget_out)

        config_out = frameworks / "FridaGadget.config"
        if args.config:
            shutil.copyfile(args.config.expanduser().resolve(), config_out)
        else:
            config_out.write_text(json.dumps(DEFAULT_CONFIG, indent=2), encoding="utf-8")

        executable = executable_path(app)
        insert_output = run_insert_dylib(insert_dylib, executable)
        zip_payload(temp, output)

        report = {
            "input_ipa": str(ipa),
            "output_ipa": str(output),
            "workdir": str(temp),
            "app": str(app),
            "executable": str(executable),
            "gadget": str(gadget_out),
            "config": str(config_out),
            "insert_dylib_output": insert_output.strip(),
            "otool": run_otool(executable),
            "final_signing": "not performed",
        }
        print(json.dumps(report, indent=2))
    finally:
        if not args.keep_workdir:
            shutil.rmtree(temp, ignore_errors=True)


if __name__ == "__main__":
    main()
