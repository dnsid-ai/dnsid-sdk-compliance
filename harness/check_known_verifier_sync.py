#!/usr/bin/env python3
"""Check byte-for-byte parity between canonical known-verifier.json and vendored SDK copies.

Intentionally kept out of ``unittest discover`` (``test_*.py``) so that
``ci/run-one.sh``'s base-ref compliance ratchet does not deadlock when a
canonical fixture update lands before SDK PRs sync their vendored copies.

Usage:
    DNSID_GO_DIR=../dnsid-go DNSID_TS_DIR=../dnsid-ts DNSID_PY_DIR=../dnsid-py \\
        python3 harness/check_known_verifier_sync.py
"""

from __future__ import annotations

import os
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CANONICAL = REPO_ROOT / "docs" / "sdk-design" / "conformance" / "known-verifier.json"

VENDORED_LOCATIONS = (
    ("go", "DNSID_GO_DIR", pathlib.Path("testdata") / "knownverify" / "known-verifier.json"),
    ("ts", "DNSID_TS_DIR", pathlib.Path("test") / "vectors" / "known-verifier.json"),
    ("py", "DNSID_PY_DIR", pathlib.Path("tests") / "vectors" / "known-verifier.json"),
)


def main() -> int:
    canonical_bytes = CANONICAL.read_bytes()
    checked = 0
    mismatches: list[str] = []

    for sdk, env_var, rel_path in VENDORED_LOCATIONS:
        sdk_dir = os.environ.get(env_var)
        if not sdk_dir:
            default_dir = REPO_ROOT / "sdks" / f"dnsid-{sdk}"
            if default_dir.is_dir():
                sdk_dir = str(default_dir)
        if not sdk_dir:
            continue
        vendored = pathlib.Path(sdk_dir) / rel_path
        if not vendored.is_file():
            continue
        checked += 1
        if vendored.read_bytes() != canonical_bytes:
            mismatches.append(f"{sdk}: {vendored} differs from canonical {CANONICAL}")
        else:
            print(f"OK   {sdk}: {vendored} matches canonical")

    if mismatches:
        for line in mismatches:
            print(f"FAIL {line}", file=sys.stderr)
        return 1

    print(f"Checked {checked} vendored copy/copies; all matched canonical.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
