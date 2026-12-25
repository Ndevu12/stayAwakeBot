"""No outside crate saw locks has a known security advisory."""

import json
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

from tests.support.rust_probe import REPO_ROOT, built_program


def _saw(*args: str) -> subprocess.CompletedProcess:
    """Run the Rust saw in this checkout. Takes its arguments. Returns the finished run."""
    return subprocess.run([str(built_program("saw-cli", "saw")), *args], capture_output=True, text=True, check=False)


def _lockfiles() -> list[Path]:
    with (REPO_ROOT / "Cargo.toml").open("rb") as handle:
        excluded = tomllib.load(handle)["workspace"].get("exclude", [])
    return [REPO_ROOT / "Cargo.lock", *(REPO_ROOT / folder / "Cargo.lock" for folder in excluded)]


def advisories_in(lockfile_text: str) -> list[str]:
    """Return the evidence of each advisory saw's scan reports for one Cargo.lock."""
    with tempfile.TemporaryDirectory() as scratch:
        (Path(scratch) / "Cargo.lock").write_text(lockfile_text)
        result = _saw("scan", scratch, "--json", "--no-stream")
    report = json.loads(result.stdout)
    return [advisory["evidence"] for target in report["results"] for advisory in target["advisories"]]


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class LockedCratesHaveNoKnownAdvisory(unittest.TestCase):

    def setUp(self):
        status = _saw("db", "status", "--json")
        try:
            report = json.loads(status.stdout)
        except ValueError:
            self.skipTest(f"saw could not read its advisory database: {status.stderr.strip()[-300:]}")
        if "cargo" not in (report.get("ecosystems") or {}):
            self.skipTest("saw's advisory database has no cargo records; run `saw db update -e cargo` first")

    def test_no_locked_crate_has_a_known_advisory(self):
        for lockfile in _lockfiles():
            with self.subTest(lockfile=str(lockfile.relative_to(REPO_ROOT))):
                self.assertEqual(advisories_in(lockfile.read_text()), [])

    def test_a_crate_with_a_known_advisory_is_reported(self):
        withdrawn = ('version = 4\n\n[[package]]\nname = "serde_yml"\nversion = "0.0.12"\n'
                     'source = "registry+https://github.com/rust-lang/crates.io-index"\n')
        found = advisories_in(withdrawn)
        self.assertTrue(found)
        self.assertTrue(all("serde_yml@0.0.12" in evidence for evidence in found), found)


if __name__ == "__main__":
    unittest.main()
