#!/usr/bin/env python3
"""Refuse a release when a crate one of saw's lockfiles pins has a known advisory.

Runs the installed `saw` on each lockfile, once it has shown its advisory database reports a crate
with a published advisory. Exits non-zero on any advisory, on a database that reports none for that
crate, on a lockfile that is missing, and on a scan that gives no report. Run it from the
repository's root.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

KNOWN_ADVISORY = ('version = 4\n\n[[package]]\nname = "serde_yml"\nversion = "0.0.12"\n'
                  'source = "registry+https://github.com/rust-lang/crates.io-index"\n')


def advisories(lockfile_text: str) -> list[str]:
    """Scan one lockfile with saw and list the evidence of each advisory it reports."""
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "Cargo.lock").write_text(lockfile_text)
        done = subprocess.run(["saw", "scan", folder, "--json", "--no-stream"], capture_output=True, text=True, check=False)
    report = json.loads(done.stdout)
    return [advisory["evidence"] for target in report["results"] for advisory in target["advisories"]]


def lockfiles(root: Path) -> list[Path]:
    """List the workspace lockfile and the lockfile of each crate the workspace leaves out."""
    with (root / "Cargo.toml").open("rb") as handle:
        excluded = tomllib.load(handle)["workspace"].get("exclude", [])
    return [root / "Cargo.lock", *(root / folder / "Cargo.lock" for folder in excluded)]


def main() -> int:
    root = Path.cwd()
    if not advisories(KNOWN_ADVISORY):
        print("saw's advisory database reports nothing for a crate with a published advisory, so it cannot clear this release")
        return 1
    status = 0
    for lockfile in lockfiles(root):
        name = lockfile.relative_to(root)
        if not lockfile.is_file():
            print(f"{name} is missing")
            status = 1
            continue
        for evidence in advisories(lockfile.read_text()):
            print(f"{name}: {evidence}")
            status = 1
    if status == 0:
        print("no locked crate has a known advisory")
    return status


if __name__ == "__main__":
    sys.exit(main())
