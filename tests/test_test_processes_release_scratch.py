"""A test process leaves no saw-run folder behind when it exits."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from stayawake.utils import scratch

REPO_ROOT = Path(__file__).resolve().parents[1]
MODULES_THAT_MAKE_MAINS_SCRATCH = ("tests.lib.test_git_runs_no_repository_code", "tests.utils.test_scratch")
"""A module whose git calls make main's scratch, then one that swaps in a scratch of its own."""


class TestProcessesReleaseScratch(unittest.TestCase):
    def test_a_test_run_leaves_no_saw_run_folder(self):
        temp = Path(tempfile.mkdtemp(prefix="release-scratch-")).resolve()
        self.addCleanup(shutil.rmtree, temp, True)
        environment = {**os.environ, "TMPDIR": str(temp),
                       "PYTHONPATH": os.pathsep.join([str(REPO_ROOT / "src"), str(REPO_ROOT)])}
        done = subprocess.run([sys.executable, "-m", "unittest", *MODULES_THAT_MAKE_MAINS_SCRATCH], cwd=REPO_ROOT,
                              env=environment, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        left = sorted(path.name for path in temp.iterdir() if path.name.startswith(scratch.ROOT_PREFIX))
        self.assertEqual(left, [])


if __name__ == "__main__":
    unittest.main()
