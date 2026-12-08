"""Sends requests to saw-detect's probe and reads the Rust engine's answers."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TARGET_DIR = Path(os.environ.get("CARGO_TARGET_DIR") or REPO_ROOT / "target")
NOT_EXPRESSIBLE = {"loader-require-escapes-esm"}


class DetectProbeCase(unittest.TestCase):
    """A test case that sends requests to saw-detect's probe and reads its answers."""

    @classmethod
    def setUpClass(cls):
        subprocess.run(["cargo", "build", "-q", "-p", "saw-detect", "--example", "matchers_probe"], cwd=REPO_ROOT,
                       check=True)
        cls.tool = TARGET_DIR / "debug" / "examples" / "matchers_probe"

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="matchers-")).resolve()
        self.addCleanup(shutil.rmtree, self.work, True)

    def probe(self, requests: list[dict]) -> list:
        lines = subprocess.run([str(self.tool)], input="\n".join(json.dumps(r) for r in requests), capture_output=True,
                               text=True, check=True).stdout.split("\n")[:-1]
        self.assertEqual(len(lines), len(requests))
        return [json.loads(line) for line in lines]
