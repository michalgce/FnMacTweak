#!/usr/bin/env python3
"""Re-sign the installed Fortnite executable with required memory entitlements."""

from __future__ import annotations

import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


APP_EXECUTABLE = Path(
    "/Applications/Fortnite.app/Wrapper/FortniteClient-IOS-Shipping.app/"
    "FortniteClient-IOS-Shipping"
)
LDID_CANDIDATES = (
    Path("/opt/homebrew/bin/ldid"),
    Path("/usr/local/bin/ldid"),
)
REQUIRED_ENTITLEMENTS = {
    "com.apple.developer.kernel.extended-virtual-addressing": True,
    "com.apple.developer.kernel.increased-memory-limit": True,
}


def run(command: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def find_ldid() -> Path:
    for candidate in LDID_CANDIDATES:
        if candidate.is_file():
            return candidate
    resolved = shutil.which("ldid")
    if resolved:
        return Path(resolved)
    raise FileNotFoundError("ldid not found; install it with Homebrew first")


def read_entitlements(executable: Path) -> dict:
    result = run(["codesign", "-d", "--entitlements", "-", str(executable)], capture=True)
    marker = b"<?xml"
    raw = result.stdout.encode()
    start = raw.find(marker)
    if start < 0:
        return parse_text_entitlements(result.stdout)
    return plistlib.loads(raw[start:])


def parse_text_entitlements(output: str) -> dict:
    application_id = find_text_value(output, "application-identifier")
    team_id = find_text_value(output, "com.apple.developer.team-identifier")
    if not application_id or not team_id:
        raise RuntimeError("codesign did not return parseable entitlements")

    return {
        "application-identifier": application_id,
        "com.apple.developer.team-identifier": team_id,
        "get-task-allow": "get-task-allow" in output and "[Bool] true" in output,
        "keychain-access-groups": [f"{team_id}.*"],
    }


def find_text_value(output: str, key: str) -> str | None:
    pattern = (
        rf"\[Key\]\s+{re.escape(key)}\s+"
        rf"\[Value\]\s+\[String\]\s+([^\n]+)"
    )
    match = re.search(pattern, output)
    return match.group(1).strip() if match else None


def print_entitlement_state(executable: Path) -> None:
    result = run(["codesign", "-d", "--entitlements", "-", str(executable)], capture=True)
    print(result.stdout)


def main() -> int:
    if not APP_EXECUTABLE.is_file():
        print(f"Missing Fortnite executable: {APP_EXECUTABLE}", file=sys.stderr)
        return 1

    ldid = find_ldid()
    with tempfile.TemporaryDirectory(prefix="fn-resign-") as temp_dir:
        temp_dir_path = Path(temp_dir)
        work_executable = temp_dir_path / APP_EXECUTABLE.name
        entitlements_path = temp_dir_path / "entitlements.plist"

        entitlements = read_entitlements(APP_EXECUTABLE)
        entitlements.update(REQUIRED_ENTITLEMENTS)
        with entitlements_path.open("wb") as handle:
            plistlib.dump(entitlements, handle, fmt=plistlib.FMT_XML)

        shutil.copy2(APP_EXECUTABLE, work_executable)
        run([str(ldid), f"-S{entitlements_path}", str(work_executable)])
        shutil.copy2(work_executable, APP_EXECUTABLE)

    print("Re-signed Fortnite executable. Current entitlements:")
    print_entitlement_state(APP_EXECUTABLE)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
