"""The Rust saw prints a command's help exactly as main's saw does."""
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from stayawake.cli import dispatch
from stayawake.utils import env

REPO_ROOT = Path(__file__).resolve().parents[1]
COMMANDS = ["scan"]
COLUMNS = [20, 40, 60, 79, 80, 100, 120, 200]


def main_help(command: str, columns: int) -> str:
    parser = dispatch.build_parser()
    sub = next(action for action in parser._actions if action.dest == "command").choices[command]
    with env.running_in({**os.environ, "COLUMNS": str(columns), "NO_COLOR": "1", "PYTHON_COLORS": "0"}):
        return sub.format_help()


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
@unittest.skipUnless(sys.version_info >= (3, 13), "help is compared with the layout Python 3.13 introduced")
class HelpIsPrintedAsMainPrintsIt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["cargo", "build", "-q", "-p", "saw-cli", "--example", "help_probe"], cwd=REPO_ROOT, check=True)
        cls.tool = REPO_ROOT / "target" / "debug" / "examples" / "help_probe"

    def test_every_command_help_matches_main_at_every_width(self):
        cases = [{"command": command, "columns": columns} for command in COMMANDS for columns in COLUMNS]
        lines = "".join(json.dumps(case) + "\n" for case in cases)
        done = subprocess.run([str(self.tool)], input=lines, capture_output=True, text=True, check=True)
        rust = [json.loads(line)["help"] for line in done.stdout.splitlines()]
        self.assertEqual(len(rust), len(cases))
        for case, ours in zip(cases, rust):
            with self.subTest(**case):
                self.assertEqual(ours, main_help(case["command"], case["columns"]))


if __name__ == "__main__":
    unittest.main()
