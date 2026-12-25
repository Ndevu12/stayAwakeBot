"""Sends requests to a Rust crate's probe and reads its answers."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TARGET_DIR = REPO_ROOT / (os.environ.get("CARGO_TARGET_DIR") or "target")


def built_example(package: str, example: str) -> Path:
    """Build one example of a crate. Takes the package and the example. Returns the built program's path."""
    subprocess.run(["cargo", "build", "-q", "-p", package, "--example", example], cwd=REPO_ROOT, check=True)
    return TARGET_DIR / "debug" / "examples" / example


def built_program(package: str, program: str) -> Path:
    """Build a crate's program. Takes the package and the program's name. Returns the built program's path."""
    subprocess.run(["cargo", "build", "-q", "-p", package], cwd=REPO_ROOT, check=True)
    return TARGET_DIR / "debug" / program


class ProbeCase(unittest.TestCase):
    """A test case that sends requests to one crate's probe and reads its answers."""

    package = "saw-detect"
    example = "matchers_probe"

    @classmethod
    def setUpClass(cls):
        cls.tool = built_example(cls.package, cls.example)

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="matchers-")).resolve()
        self.addCleanup(shutil.rmtree, self.work, True)

    def probe(self, requests: list[dict]) -> list:
        lines = subprocess.run([str(self.tool)], input="\n".join(json.dumps(r) for r in requests), capture_output=True,
                               text=True, encoding="utf-8", check=True).stdout.split("\n")[:-1]
        self.assertEqual(len(lines), len(requests))
        return [json.loads(line) for line in lines]
