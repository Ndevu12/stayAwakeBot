"""Runs one live-output request through main and through saw-present's probe, each with its
standard streams on terminals or pipes, and returns the bytes each wrote."""
import json
import os
import shutil
import sys
import unittest
from pathlib import Path

from tests.support.rust_probe import REPO_ROOT, built_example
from tests.support.terminal_capture import run_attached

MAIN_DRIVER = Path(__file__).resolve().parent / "live_output_main.py"
ANSWER_CHANGING = ("NO_COLOR", "CLICOLOR_FORCE", "FORCE_COLOR", "CI", "TERM", "COLORTERM", "STAYAWAKE_NO_STREAM",
                   "NO_STREAM", "STAYAWAKE_STREAM")
PIPES = {"stdout_terminal": False, "stderr_terminal": False}
OUTPUT_ON_A_TERMINAL = {"stdout_terminal": True, "stderr_terminal": False}
ERROR_ON_A_TERMINAL = {"stdout_terminal": False, "stderr_terminal": True}
BOTH_ON_TERMINALS = {"stdout_terminal": True, "stderr_terminal": True}


def environment(variables: dict[str, str]) -> dict[str, str]:
    """Build a run's environment from the suite's own, without the variables that change the
    answer, and with main's source importable. Takes the variables the case sets. Returns it."""
    kept = {name: value for name, value in os.environ.items() if name not in ANSWER_CHANGING}
    kept["PYTHONPATH"] = str(REPO_ROOT / "src")
    kept.update(variables)
    return kept


@unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
class LiveOutputParity(unittest.TestCase):
    """Runs each request through main and the probe."""

    @classmethod
    def setUpClass(cls):
        cls.probe = built_example("saw-present", "live_output_probe")

    def both(self, request: dict, variables: dict[str, str], streams: dict[str, bool]):
        """Run a request through main and the probe. Takes the request, the variables the case sets,
        and which streams are terminals. Returns main's and the probe's output, error output and
        status."""
        if (streams["stdout_terminal"] or streams["stderr_terminal"]) and os.name != "posix":
            self.skipTest("a terminal is opened only on POSIX")
        env, text = environment(variables), json.dumps(request)
        return (run_attached([sys.executable, str(MAIN_DRIVER), text], env, **streams),
                run_attached([str(self.probe), text], env, **streams))
