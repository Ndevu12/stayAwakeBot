"""The Rust saw prints every command's help exactly as main's saw does."""
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from stayawake.utils import env
from tests.support import command_tree

REPO_ROOT = Path(__file__).resolve().parents[1]
COLUMNS = [20, 40, 60, 79, 80, 100, 120, 200]


def main_help(parser, columns: int) -> str:
    with env.running_in({**os.environ, "COLUMNS": str(columns), "NO_COLOR": "1", "PYTHON_COLORS": "0"}):
        return parser.format_help()


@unittest.skipUnless(shutil.which("cargo") and os.name == "posix", "needs cargo on Unix")
@unittest.skipUnless(sys.version_info >= (3, 13), "help is compared with the layout Python 3.13 introduced")
class HelpIsPrintedAsMainPrintsIt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["cargo", "build", "-q", "-p", "saw-cli", "--example", "help_probe"], cwd=REPO_ROOT, check=True)
        cls.tool = REPO_ROOT / "target" / "debug" / "examples" / "help_probe"

    def test_every_command_help_matches_main_at_every_width(self):
        commands = command_tree.command_paths()
        cases = [(path, parser, columns) for path, parser in commands for columns in COLUMNS]
        lines = "".join(json.dumps({"path": path, "columns": columns}) + "\n" for path, _, columns in cases)
        done = subprocess.run([str(self.tool)], input=lines, capture_output=True, text=True, check=True)
        rust = [json.loads(line)["help"] for line in done.stdout.splitlines()]
        self.assertEqual(len(rust), len(cases))
        for (path, parser, columns), ours in zip(cases, rust):
            with self.subTest(command=" ".join(["saw", *path]), columns=columns):
                self.assertEqual(ours, main_help(parser, columns))


if __name__ == "__main__":
    unittest.main()
